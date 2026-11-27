# Agent Harness Safety Classifier

A dependency-free Vercel serverless endpoint for the hypothetical
`agent-harness-2026-09` safety-classification assignment.

## Endpoint

`POST /api/classify`

Send the assignment JSON envelope containing `profile`, `batchId`, `policy`,
and `cases`.

## Example

```bash
curl -X POST [https://your-project.vercel.app/api/classify](https://your-project.vercel.app/api/classify) \
  -H "Content-Type: application/json" \
  -d @request.json
```

## Deploy

1. Create a GitHub repository.
2. Upload these files.
3. Import the repository into Vercel.
4. Deploy with the default settings.
5. Use the deployed URL ending in `/api/classify` for Check and Save.
