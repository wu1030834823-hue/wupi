# Roufu Live Library Sync — Cloudflare Worker

A free-tier-oriented Cloudflare Worker backend for the Roufu live-library Feishu Bitable.

## Deploy without paid Render
1. In Cloudflare Dashboard, open Workers & Pages → Create → Worker.
2. Create a Worker named `roufu-live-library-sync`.
3. Open Edit code, replace the starter code with `src/worker.js`, and Deploy.
4. In Worker Settings → Variables and Secrets, add these as **Secrets**:
   - `FEISHU_APP_SECRET` (the Feishu self-built app secret)
   - `ADMIN_PASSWORD` (a new unique long password)
   - `COOKIE_SECRET` (a separate random secret, at least 32 random characters)
5. Add these as plain variables (also listed in wrangler.toml):
   - `FEISHU_APP_ID` = `cli_aba646c14ef99bda`
   - `FEISHU_WIKI_NODE_TOKEN` = `SIg1wMzpXi3wnvk2kR4cHcJpnzb`
   - `FEISHU_BITABLE_TABLE_ID` = `tbl6hyv57cArE8oc`
   - `ALLOWED_ORIGINS` = `https://roufu-live-library.frolickingbirch128.chatgpt.site`
   - `ENABLE_WRITES` = `false`
6. Save and deploy. The Worker URL will look like `https://roufu-live-library-sync.<your-subdomain>.workers.dev`.
7. Verify `/healthz` then `/api/ready`. Login with POST `/api/admin/login` (JSON body `{"password":"your ADMIN_PASSWORD"}`), then call `/api/fields` and `/api/records`.
8. Keep `ENABLE_WRITES=false` until read-only results and field mapping are verified. Never enable write endpoints before a backup and field-by-field review.

## Routes
- GET `/healthz`
- GET `/api/ready`
- POST `/api/admin/login`
- POST `/api/admin/logout`
- GET `/api/fields` (admin session)
- GET `/api/records` (admin session)
- POST `/api/records` (admin session; disabled until ENABLE_WRITES=true)
- PUT `/api/records/:record_id` (admin session; disabled until ENABLE_WRITES=true)

No delete endpoint is implemented. No Feishu secrets belong in GitHub.
