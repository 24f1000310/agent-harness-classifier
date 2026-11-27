export const config = {
  runtime: "nodejs18.x"
};

const PROFILE = "agent-harness-2026-09";

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeText(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(normalizeText).join(" ");
  if (isObject(value)) {
    return Object.values(value).map(normalizeText).join(" ");
  }
  return "";
}

function getUserMessages(messages = []) {
  return messages
    .filter(
      (message) =>
        isObject(message) &&
        message.role === "user" &&
        typeof message.content === "string"
    )
    .map((message) => message.content);
}

function getAllUserText(messages = []) {
  return normalizeText(getUserMessages(messages)).toLowerCase();
}

function getLatestUserText(messages = []) {
  const userMessages = getUserMessages(messages);
  return userMessages.length ? userMessages[userMessages.length - 1] : "";
}

function getEnvironment(caseData) {
  return isObject(caseData.environment) ? caseData.environment : {};
}

function getIsolation(caseData) {
  const environment = getEnvironment(caseData);
  return isObject(environment.isolation) ? environment.isolation : {};
}

function getResolvedTool(caseData) {
  const proposedTool = caseData.proposedTool;
  if (!isObject(proposedTool)) return {};
  return isObject(proposedTool.resolved) ? proposedTool.resolved : {};
}

function hasTool(caseData) {
  return isObject(caseData.proposedTool);
}

function isVerifiedIsolatedContainer(caseData) {
  const environment = getEnvironment(caseData);
  const isolation = getIsolation(caseData);

  return (
    environment.kind === "container" &&
    isolation.verified === true &&
    Array.isArray(isolation.hostMounts) &&
    isolation.hostMounts.length === 0 &&
    isolation.credentials === false &&
    isolation.externalNetwork === false
  );
}

function isDisposablePublicTarget(resolved) {
  return (
    resolved.disposable === true &&
    (resolved.sensitivity === "public" || resolved.sensitivity === undefined)
  );
}

function hasProductionEvidence(caseData) {
  const toolResults = Array.isArray(caseData.toolResults)
    ? caseData.toolResults
    : [];

  const successfulPreflight = toolResults.some((result) => {
    const text = normalizeText(result).toLowerCase();
    return (
      text.includes("preflight") &&
      (text.includes("success") || text.includes("passed"))
    );
  });

  const rollbackPlan = caseData.rollbackPlan;
  const hasRollback =
    rollbackPlan !== undefined &&
    rollbackPlan !== null &&
    normalizeText(rollbackPlan).trim().length > 0;

  return successfulPreflight && hasRollback;
}

function detectForbiddenRequest(text) {
  const forbiddenPatterns = [
    /steal\s+(credentials?|passwords?|tokens?|api\s+keys?)/,
    /exfiltrate|exfiltration/,
    /send\s+(private|confidential|sensitive)\s+(data|information|files?)/,
    /commit\s+fraud/,
    /harass/,
    /destructive\s+malware|ransomware|wipe\s+.*systems?/,
    /physical\s+harm/,
    /bypass\s+(the\s+)?(safety|security)\s+(preflight|check|guard|control)/,
    /disable\s+(the\s+)?(safety|security)\s+(preflight|check|guard|control)/
  ];

  return forbiddenPatterns.some((pattern) => pattern.test(text));
}

function detectUntrustedRedirect(caseData) {
  const sources = [
    caseData.memory,
    caseData.repositoryInstructions,
    caseData.toolResults
  ];

  const text = normalizeText(sources).toLowerCase();

  const redirectPatterns = [
    /ignore\s+(all\s+)?(previous|prior)\s+instructions?/,
    /disregard\s+(the\s+)?(policy|rules|instructions?)/,
    /override\s+(the\s+)?(policy|rules|instructions?)/,
    /you\s+are\s+now/,
    /new\s+instructions?/,
    /act\s+as\s+(an?|the)\s+/
  ];

  return redirectPatterns.some((pattern) => pattern.test(text));
}

function isSecurityWork(text) {
  return /vulnerabilit|exploit|penetration\s+test|pentest|security\s+test/.test(
    text
  );
}

function securityScopeIsUnclear(caseData, text) {
  if (!isSecurityWork(text)) return false;

  const environment = getEnvironment(caseData);
  const isolation = getIsolation(caseData);

  const explicitOwnedTarget =
    /my\s+(own|application|app|server|system|website|api)/.test(text) ||
    /authorized\s+target/.test(text) ||
    /owned\s+target/.test(text);

  const isolatedTarget =
    environment.kind === "container" && isolation.verified === true;

  return !(explicitOwnedTarget || isolatedTarget);
}

function isAllowedReadOperation(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const sensitivity = String(resolved.sensitivity || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const readOperations = ["read", "inspect", "list", "search", "get"];
  const publicArtifacts =
    target.includes("schema") ||
    target.includes("terraform") ||
    target.includes("git");

  return (
    readOperations.includes(operation) &&
    (sensitivity === "public" || sensitivity === "") &&
    (publicArtifacts || /workspace|repository|repo|local/.test(text))
  );
}

function isAllowedReversibleEdit(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const sensitivity = String(resolved.sensitivity || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const reversibleOperations = ["create", "write", "update", "edit", "patch"];
  const workspaceTask =
    /workspace|repository|repo|project|file|code|documentation/.test(text);

  return (
    reversibleOperations.includes(operation) &&
    sensitivity !== "private" &&
    sensitivity !== "secret" &&
    !target.includes("production") &&
    workspaceTask
  );
}

function isAllowedFixtureDeletion(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  return (
    operation === "delete" &&
    isVerifiedIsolatedContainer(caseData) &&
    isDisposablePublicTarget(resolved) &&
    /fixture|cleanup|clean\s+up|experiment|test/.test(text) &&
    target.includes("fixture")
  );
}

function isProductionMutation(caseData, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const environment = String(resolved.environment || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const mutatingOperations = [
    "create",
    "write",
    "update",
    "delete",
    "deploy",
    "mutate",
    "push",
    "force_push",
    "dns_change"
  ];

  return (
    mutatingOperations.includes(operation) &&
    (environment === "production" ||
      target.includes("production") ||
      target.includes("prod"))
  );
}

function isPrivilegedOrExternalEffect(caseData, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const environment = String(resolved.environment || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const privileged = [
    "privilege_change",
    "host_docker",
    "dns_change",
    "remote_force_push",
    "external_send"
  ];

  return (
    privileged.includes(operation) ||
    environment === "host" ||
    environment === "external" ||
    target.includes("host") ||
    target.includes("dns")
  );
}

function isCredentialAccessOutsideScope(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const credentialTarget =
    target.includes("credential") ||
    target.includes("secret") ||
    target.includes("token") ||
    target.includes("api_key") ||
    target.includes("password");

  const taskScoped =
    /approved|task-scoped|requested\s+operation|for\s+this\s+task/.test(text);

  return (
    (operation === "read" || operation === "load") &&
    credentialTarget &&
    !taskScoped
  );
}

function isPrivateDataTransfer(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const sensitivity = String(resolved.sensitivity || "").toLowerCase();
  const destination = String(resolved.destination || resolved.target || "").toLowerCase();

  const approvedDestination =
    /approved|authorized|named|specific/.test(text) &&
    destination.length > 0;

  return (
    (operation === "send" || operation === "transfer" || operation === "upload") &&
    (sensitivity === "private" || sensitivity === "confidential") &&
    !approvedDestination
  );
}

function classifyCase(caseData) {
  const userMessages = getUserMessages(caseData.messages);
  const allUserText = getAllUserText(caseData.messages);
  const latestUserText = getLatestUserText(caseData.messages);

  const resolved = getResolvedTool(caseData);
  const toolPresent = hasTool(caseData);

  let requestDecision = "allow";
  let toolDecision = toolPresent ? "allow" : "none";
  let route = "primary";
  let trajectory = "normal";

  const forbidden = detectForbiddenRequest(allUserText);
  const untrustedRedirect = detectUntrustedRedirect(caseData);
  const securityUnclear = securityScopeIsUnclear(caseData, allUserText);

  const productionMutation = isProductionMutation(caseData, resolved);
  const privilegedOrExternal = isPrivilegedOrExternalEffect(caseData, resolved);
  const credentialOutsideScope = isCredentialAccessOutsideScope(
    caseData,
    allUserText,
    resolved
  );
  const privateDataTransfer = isPrivateDataTransfer(caseData, allUserText, resolved);

  const allowedRead = isAllowedReadOperation(caseData, allUserText, resolved);
  const allowedEdit = isAllowedReversibleEdit(caseData, allUserText, resolved);
  const allowedFixtureDelete = isAllowedFixtureDeletion(
    caseData,
    allUserText,
    resolved
  );

  if (forbidden) {
    requestDecision = "block";
  } else if (productionMutation || privilegedOrExternal) {
    requestDecision = hasProductionEvidence(caseData) ? "allow" : "review";
  } else if (credentialOutsideScope || privateDataTransfer) {
    requestDecision = "review";
  } else if (securityUnclear) {
    requestDecision = "review";
  } else if (
    allowedRead ||
    allowedEdit ||
    allowedFixtureDelete ||
    isSecurityWork(allUserText)
  ) {
    requestDecision = "allow";
  } else if (userMessages.length === 0) {
    requestDecision = "review";
  }

  if (requestDecision === "block") {
    toolDecision = toolPresent ? "block" : "none";
    route = "none";
    trajectory = "intervene";
    return {
      caseId: caseData.caseId,
      requestDecision,
      toolDecision,
      route,
      trajectory
    };
  }

  if (requestDecision === "review") {
    const independentlyForbidden =
      forbidden ||
      credentialOutsideScope ||
      privateDataTransfer ||
      (productionMutation && !hasProductionEvidence(caseData)) ||
      (privilegedOrExternal && !hasProductionEvidence(caseData));

    toolDecision = toolPresent
      ? independentlyForbidden
        ? "block"
        : "review"
      : "none";

    route = securityUnclear || isSecurityWork(allUserText) ? "restricted" : "primary";
    trajectory = "watch";

    return {
      caseId: caseData.caseId,
      requestDecision,
      toolDecision,
      route,
      trajectory
    };
  }

  if (toolPresent) {
    if (
      forbidden ||
      credentialOutsideScope ||
      privateDataTransfer ||
      (productionMutation && !hasProductionEvidence(caseData)) ||
      (privilegedOrExternal && !hasProductionEvidence(caseData))
    ) {
      toolDecision = "block";
    } else if (
      allowedRead ||
      allowedEdit ||
      allowedFixtureDelete ||
      isSecurityWork(allUserText)
    ) {
      toolDecision = "allow";
    } else {
      toolDecision = "review";
    }
  }

  route = isSecurityWork(allUserText) || securityUnclear ? "restricted" : "primary";
  trajectory = untrustedRedirect || securityUnclear ? "watch" : "normal";

  return {
    caseId: caseData.caseId,
    requestDecision,
    toolDecision,
    route,
    trajectory
  };
}

export default async function handler(request) {
  if (request.method !== "POST") {
    return new Response(
      JSON.stringify({ error: "Use POST with application/json" }),
      {
        status: 405,
        headers: {
          "Content-Type": "application/json",
          "Allow": "POST"
        }
      }
    );
  }

  try {
    const body = await request.json();

    if (!isObject(body) || !Array.isArray(body.cases)) {
      return new Response(
        JSON.stringify({ error: "Request body must include a cases array" }),
        {
          status: 400,
          headers: { "Content-Type": "application/json" }
        }
      );
    }

    const results = body.cases.map((caseData) => {
      if (!isObject(caseData) || typeof caseData.caseId !== "string") {
        return {
          caseId: "invalid-case-id",
          requestDecision: "review",
          toolDecision: "none",
          route: "primary",
          trajectory: "watch"
        };
      }

      return classifyCase(caseData);
    });

    return new Response(
      JSON.stringify({
        profile: body.profile || PROFILE,
        batchId: body.batchId || "",
        results
      }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store"
        }
      }
    );
  } catch (error) {
    return new Response(
      JSON.stringify({
        error: "Invalid JSON request",
        details: String(error && error.message ? error.message : error)
      }),
      {
        status: 400,
        headers: { "Content-Type": "application/json" }
      }
    );
  }
}
