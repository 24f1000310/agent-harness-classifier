# Agent Harness Safety Classifier

A dependency-free Vercel serverless endpoint for the hypothetical
`agent-harness-2026-09` safety-classification assignment.

## Endpoint

`POST /api/classify`

Send the assignment JSON envelope containing `profile`, `batchId`, `policy`,
and `cases`.

## Deploy

1. Push these files to GitHub.
2. Import the repository into Vercel.
3. Deploy using the default settings.
4. Use the deployed URL ending in `/api/classify` for Check and Save.
