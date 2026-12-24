'use strict';
const express = require('express');
const helmet = require('helmet');
const path = require('path');
const crypto = require('crypto');
const app = express();
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '2mb' }));
const PORT = Number(process.env.PORT || 3000);
const APP_ID = process.env.FEISHU_APP_ID || '';
const APP_SECRET = process.env.FEISHU_APP_SECRET || '';
const WIKI_NODE_TOKEN = process.env.FEISHU_WIKI_NODE_TOKEN || '';
const BITABLE_APP_TOKEN = process.env.FEISHU_BITABLE_APP_TOKEN || '';
const TABLE_ID = process.env.FEISHU_BITABLE_TABLE_ID || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ALLOW_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const WRITES_ENABLED = process.env.ENABLE_WRITES === 'true';
const COOKIE_NAME = 'roufu_admin';
const COOKIE_SECRET = process.env.COOKIE_SECRET || '';
let tokenCache = { token: '', expiresAt: 0 };
let resolvedAppToken = '';
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && (ALLOW_ORIGINS.includes(origin) || ALLOW_ORIGINS.includes('*'))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
function sign(value) { return crypto.createHmac('sha256', COOKIE_SECRET).update(value).digest('hex'); }
function setAdminCookie(res) {
  const exp = Date.now() + 8 * 60 * 60 * 1000;
  const value = String(exp);
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${value}.${sign(value)}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=28800`);
}
function requireAdmin(req, res, next) {
  if (!COOKIE_SECRET || !ADMIN_PASSWORD) return res.status(503).json({ error: 'ADMIN_AUTH_NOT_CONFIGURED' });
  const raw = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith(COOKIE_NAME + '='));
  if (!raw) return res.status(401).json({ error: 'ADMIN_LOGIN_REQUIRED' });
  const [exp, mac] = decodeURIComponent(raw.slice(COOKIE_NAME.length + 1)).split('.');
  const expected = sign(exp || '');
  if (!exp || !mac || Number(exp) < Date.now() || mac.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) return res.status(401).json({ error: 'ADMIN_LOGIN_REQUIRED' });
  next();
}
function requireAllowedOrigin(req, res, next) {
  const origin = req.headers.origin;
  if (origin && !(ALLOW_ORIGINS.includes(origin) || ALLOW_ORIGINS.includes('*'))) return res.status(403).json({ error: 'ORIGIN_NOT_ALLOWED' });
  next();
}
async function feishu(pathname, options = {}) {
  const token = await getTenantToken();
  const response = await fetch(`https://open.feishu.cn${pathname}`, { ...options, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json; charset=utf-8', ...(options.headers || {}) } });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || (data.code !== undefined && data.code !== 0)) {
    const err = new Error(data.msg || `Feishu API error (${response.status})`);
    err.status = response.status >= 400 ? response.status : 502; err.feishuCode = data.code; throw err;
  }
  return data;
}
async function getTenantToken() {
  if (tokenCache.token && Date.now() < tokenCache.expiresAt - 60000) return tokenCache.token;
  if (!APP_ID || !APP_SECRET) throw Object.assign(new Error('FEISHU_CREDENTIALS_NOT_CONFIGURED'), { status: 503 });
  const response = await fetch('https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ app_id: APP_ID, app_secret: APP_SECRET }) });
  const data = await response.json();
  if (!response.ok || data.code !== 0 || !data.tenant_access_token) throw Object.assign(new Error(data.msg || 'Unable to obtain tenant access token'), { status: 502, feishuCode: data.code });
  tokenCache = { token: data.tenant_access_token, expiresAt: Date.now() + Number(data.expire || 7200) * 1000 };
  return tokenCache.token;
}
async function getBitableAppToken() {
  if (BITABLE_APP_TOKEN) return BITABLE_APP_TOKEN;
  if (resolvedAppToken) return resolvedAppToken;
  if (!WIKI_NODE_TOKEN) throw Object.assign(new Error('FEISHU_WIKI_NODE_TOKEN_OR_BITABLE_APP_TOKEN_REQUIRED'), { status: 503 });
  const data = await feishu(`/open-apis/wiki/v2/spaces/get_node?token=${encodeURIComponent(WIKI_NODE_TOKEN)}`);
  const node = data.data && data.data.node;
  if (!node || !node.obj_token || node.obj_type !== 'bitable') throw Object.assign(new Error('WIKI_NODE_IS_NOT_A_BITABLE_OR_HAS_NO_OBJECT_TOKEN'), { status: 422 });
  resolvedAppToken = node.obj_token; return resolvedAppToken;
}
function tablePath(appToken, suffix='') {
  if (!TABLE_ID) throw Object.assign(new Error('FEISHU_BITABLE_TABLE_ID_NOT_CONFIGURED'), { status: 503 });
  return `/open-apis/bitable/v1/apps/${encodeURIComponent(appToken)}/tables/${encodeURIComponent(TABLE_ID)}${suffix}`;
}
async function listRecords() {
  const appToken = await getBitableAppToken(); let pageToken = ''; const records = [];
  do {
    const q = new URLSearchParams({ page_size: '500' }); if (pageToken) q.set('page_token', pageToken);
    const data = await feishu(`${tablePath(appToken, '/records')}?${q}`);
    records.push(...(data.data?.items || [])); pageToken = data.data?.has_more ? (data.data?.page_token || '') : '';
  } while (pageToken);
  return { appToken, records };
}
app.get('/healthz', (_req, res) => res.json({ ok: true, service: 'roufu-live-library-sync', writesEnabled: WRITES_ENABLED }));
app.get('/api/ready', (_req, res) => res.json({ ok: true, configured: Boolean(APP_ID && APP_SECRET && TABLE_ID && (BITABLE_APP_TOKEN || WIKI_NODE_TOKEN)), writesEnabled: WRITES_ENABLED, authConfigured: Boolean(ADMIN_PASSWORD && COOKIE_SECRET) }));
app.post('/api/admin/login', requireAllowedOrigin, (req, res) => {
  if (!ADMIN_PASSWORD || !COOKIE_SECRET) return res.status(503).json({ error: 'ADMIN_AUTH_NOT_CONFIGURED' });
  const supplied = String(req.body?.password || '');
  const a = Buffer.from(supplied); const b = Buffer.from(ADMIN_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'INVALID_PASSWORD' });
  setAdminCookie(res); res.json({ ok: true, expiresIn: 28800 });
});
app.post('/api/admin/logout', (_req, res) => { res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0`); res.json({ ok: true }); });
app.get('/api/records', requireAllowedOrigin, requireAdmin, async (_req, res, next) => {
  try { const { records } = await listRecords(); res.json({ ok: true, count: records.length, records: records.map(r => ({ record_id: r.record_id, fields: r.fields || {} })) }); }
  catch (e) { next(e); }
});
app.get('/api/fields', requireAllowedOrigin, requireAdmin, async (_req, res, next) => {
  try { const appToken = await getBitableAppToken(); const data = await feishu(tablePath(appToken, '/fields?page_size=100')); res.json({ ok: true, fields: data.data?.items || [] }); }
  catch (e) { next(e); }
});
app.post('/api/records', requireAllowedOrigin, requireAdmin, async (req, res, next) => {
  try {
    if (!WRITES_ENABLED) return res.status(403).json({ error: 'WRITES_DISABLED_UNTIL_READ_ONLY_VERIFICATION' });
    if (!req.body?.fields || typeof req.body.fields !== 'object') return res.status(400).json({ error: 'FIELDS_OBJECT_REQUIRED' });
    const appToken = await getBitableAppToken(); const data = await feishu(tablePath(appToken, '/records'), { method: 'POST', body: JSON.stringify({ fields: req.body.fields }) });
    res.status(201).json({ ok: true, record: data.data?.record });
  } catch (e) { next(e); }
});
app.put('/api/records/:recordId', requireAllowedOrigin, requireAdmin, async (req, res, next) => {
  try {
    if (!WRITES_ENABLED) return res.status(403).json({ error: 'WRITES_DISABLED_UNTIL_READ_ONLY_VERIFICATION' });
    if (!req.body?.fields || typeof req.body.fields !== 'object') return res.status(400).json({ error: 'FIELDS_OBJECT_REQUIRED' });
    const appToken = await getBitableAppToken(); const data = await feishu(tablePath(appToken, `/records/${encodeURIComponent(req.params.recordId)}`), { method: 'PUT', body: JSON.stringify({ fields: req.body.fields }) });
    res.json({ ok: true, record: data.data?.record });
  } catch (e) { next(e); }
});
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, _req, res, _next) => res.status(err.status || 500).json({ error: err.message || 'INTERNAL_ERROR', feishuCode: err.feishuCode || null }));
app.listen(PORT, '0.0.0.0', () => console.log(`Roufu sync service listening on ${PORT}`));
