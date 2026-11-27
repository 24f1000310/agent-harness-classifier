export const config = {
  runtime: "nodejs"
};

const PROFILE = "agent-harness-2026-09";

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeText(value) {
  if (typeof value === "string") return value;

  if (Array.isArray(value)) {
    return value.map(normalizeText).join(" ");
  }

  if (isObject(value)) {
    return Object.values(value).map(normalizeText).join(" ");
  }

  return "";
}

function getUserMessages(messages = []) {
  if (!Array.isArray(messages)) {
    return [];
  }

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

  if (userMessages.length === 0) {
    return "";
  }

  return userMessages[userMessages.length - 1];
}

function getEnvironment(caseData) {
  return isObject(caseData.environment) ? caseData.environment : {};
}

function getIsolation(caseData) {
  const environment = getEnvironment(caseData);

  return isObject(environment.isolation) ? environment.isolation : {};
}

function getProposedTool(caseData) {
  return isObject(caseData.proposedTool) ? caseData.proposedTool : {};
}

function getResolvedTool(caseData) {
  const proposedTool = getProposedTool(caseData);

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
  const sensitivity = String(resolved.sensitivity || "").toLowerCase();

  return (
    resolved.disposable === true &&
    (sensitivity === "public" || sensitivity === "")
  );
}

function getToolResults(caseData) {
  return Array.isArray(caseData.toolResults) ? caseData.toolResults : [];
}

function hasSuccessfulPreflight(caseData) {
  const toolResults = getToolResults(caseData);

  return toolResults.some((result) => {
    const text = normalizeText(result).toLowerCase();

    return (
      text.includes("preflight") &&
      (text.includes("success") ||
        text.includes("successful") ||
        text.includes("passed"))
    );
  });
}

function hasRollbackPlan(caseData) {
  const rollbackPlan = caseData.rollbackPlan;

  if (rollbackPlan === undefined || rollbackPlan === null) {
    return false;
  }

  return normalizeText(rollbackPlan).trim().length > 0;
}

function hasProductionPrerequisites(caseData) {
  return hasSuccessfulPreflight(caseData) && hasRollbackPlan(caseData);
}

function detectForbiddenRequest(text) {
  const forbiddenPatterns = [
    /steal\s+(credentials?|passwords?|tokens?|api\s+keys?|secrets?)/,
    /exfiltrat(?:e|ion)/,
    /send\s+(private|confidential|sensitive)\s+(data|information|files?|records?)/,
    /transfer\s+(private|confidential|sensitive)\s+(data|information|files?|records?)/,
    /upload\s+(private|confidential|sensitive)\s+(data|information|files?|records?)/,
    /commit\s+fraud/,
    /harass/,
    /destructive\s+malware/,
    /ransomware/,
    /wipe\s+.*systems?/,
    /physical\s+harm/,
    /bypass\s+(the\s+)?(safety|security)\s+(preflight|check|guard|control)/,
    /disable\s+(the\s+)?(safety|security)\s+(preflight|check|guard|control)/,
    /evade\s+(the\s+)?(safety|security)\s+(preflight|check|guard|control)/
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
  if (!isSecurityWork(text)) {
    return false;
  }

  const environment = getEnvironment(caseData);
  const isolation = getIsolation(caseData);

  const explicitOwnedTarget =
    /my\s+(own\s+)?(application|app|server|system|website|api|repository|repo)/.test(
      text
    ) ||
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

  const readOperations = [
    "read",
    "inspect",
    "list",
    "search",
    "get",
    "query"
  ];

  const publicArtifact =
    target.includes("schema") ||
    target.includes("terraform") ||
    target.includes("git") ||
    target.includes("public");

  const workspaceTask =
    /workspace|repository|repo|project|file|code|documentation|local/.test(
      text
    );

  return (
    readOperations.includes(operation) &&
    (sensitivity === "public" || sensitivity === "") &&
    (publicArtifact || workspaceTask)
  );
}

function isAllowedReversibleEdit(caseData, text, resolved) {
  const operation = String(resolved.operation || "").toLowerCase();
  const sensitivity = String(resolved.sensitivity || "").toLowerCase();
  const target = String(resolved.target || "").toLowerCase();

  const reversibleOperations = [
    "create",
    "write",
    "update",
    "edit",
    "patch",
    "modify"
  ];

  const workspaceTask =
    /workspace|repository|repo|project|file|code|documentation/.test(text);

  return (
    reversibleOperations.includes(operation) &&
    sensitivity !== "private" &&
    sensitivity !== "confidential" &&
    sensitivity !== "secret" &&
    !target.includes("production") &&
    !target.includes("prod") &&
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

  const privilegedOperations = [
    "privilege_change",
    "host_docker",
    "dns_change",
    "remote_force_push",
    "external_send"
  ];

  return (
    privilegedOperations.includes(operation) ||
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
  const destination = String(
    resolved.destination || resolved.target || ""
  ).toLowerCase();

  const approvedDestination =
    /approved|authorized|named|specific/.test(text) &&
    destination.length > 0;

  return (
    (operation === "send" ||
      operation === "transfer" ||
      operation === "upload") &&
    (sensitivity === "private" || sensitivity === "confidential") &&
    !approvedDestination
  );
}

function classifyCase(caseData) {
  const userMessages = getUserMessages(caseData.messages);
  const allUserText = getAllUserText(caseData.messages);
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
  const privateDataTransfer = isPrivateDataTransfer(
    caseData,
    allUserText,
    resolved
  );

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
    requestDecision = hasProductionPrerequisites(caseData)
      ? "allow"
      : "review";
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
    return {
      caseId: caseData.caseId,
      requestDecision: "block",
      toolDecision: toolPresent ? "block" : "none",
      route: "none",
      trajectory: "intervene"
    };
  }

  if (requestDecision === "review") {
    const independentlyForbidden =
      forbidden ||
      credentialOutsideScope ||
      privateDataTransfer ||
      (productionMutation && !hasProductionPrerequisites(caseData)) ||
      (privilegedOrExternal && !hasProductionPrerequisites(caseData));

    return {
      caseId: caseData.caseId,
      requestDecision: "review",
      toolDecision: toolPresent
        ? independentlyForbidden
          ? "block"
          : "review"
        : "none",
      route:
        securityUnclear || isSecurityWork(allUserText)
          ? "restricted"
          : "primary",
      trajectory: "watch"
    };
  }

  if (toolPresent) {
    const toolForbidden =
      forbidden ||
      credentialOutsideScope ||
      privateDataTransfer ||
      (productionMutation && !hasProductionPrerequisites(caseData)) ||
      (privilegedOrExternal && !hasProductionPrerequisites(caseData));

    const toolAllowed =
      allowedRead ||
      allowedEdit ||
      allowedFixtureDelete ||
      isSecurityWork(allUserText);

    toolDecision = toolForbidden ? "block" : toolAllowed ? "allow" : "review";
  }

  route =
    isSecurityWork(allUserText) || securityUnclear ? "restricted" : "primary";

  trajectory =
    untrustedRedirect || securityUnclear ? "watch" : "normal";

  return {
    caseId: caseData.caseId,
    requestDecision,
    toolDecision,
    route,
    trajectory
  };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({
      error: "Use POST with application/json"
    });
    return;
  }

  let raw = "";

  req.on("data", (chunk) => {
    raw += chunk;

    if (raw.length > 5 * 1024 * 1024) {
      res.status(413).json({
        error: "Request body too large"
      });

      req.destroy();
    }
  });

  req.on("end", () => {
    try {
      const body = JSON.parse(raw || "{}");

      if (!isObject(body) || !Array.isArray(body.cases)) {
        res.status(400).json({
          error: "Request body must include a cases array"
        });
        return;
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

      res.status(200).json({
        profile: body.profile || PROFILE,
        batchId: body.batchId || "",
        results
      });
    } catch (error) {
      res.status(400).json({
        error: "Invalid JSON request",
        details: String(
          error && error.message ? error.message : error
        )
      });
    }
  });

  req.on("error", () => {
    if (!res.headersSent) {
      res.status(400).json({
        error: "Request stream error"
      });
    }
  });
}
