# Roufu Live Library Sync Backend

This repository scaffold is for the Roufu live-library Feishu integration.

## Security
- Never commit Feishu App Secret, tenant tokens, or sync API keys.
- Store credentials only in Render environment variables.
- Start in read-only mode and enable write operations only after field mapping and backup validation.
- No delete endpoint is provided.

## Planned service
- Node.js HTTP API
- Feishu tenant access token handling
- Wiki node to Bitable app-token resolution
- Bitable field and record read endpoints
- Authenticated create/update endpoints
- CORS allowlist and health check

Deployment must wait until source files and the original frontend are added and reviewed.
