const cors = (request, env) => {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
  const headers = new Headers({
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Credentials": "true"
  });
  if (allowed.includes(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
};
const json = (data, status=200, headers=new Headers()) => {
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(data), {status, headers});
};
const hmac = async (secret, value) => {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
};
async function tenantToken(env) {
  if (!env.FEISHU_APP_ID || !env.FEISHU_APP_SECRET) throw new Error("FEISHU_CREDENTIALS_NOT_CONFIGURED");
  const r = await fetch("https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", {
    method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify({app_id:env.FEISHU_APP_ID,app_secret:env.FEISHU_APP_SECRET})
  });
  const d = await r.json();
  if (!r.ok || d.code !== 0 || !d.tenant_access_token) throw new Error("FEISHU_TOKEN_ERROR:"+(d.msg || d.code || r.status));
  return d.tenant_access_token;
}
async function api(env, path, options={}) {
  const token = await tenantToken(env);
  const r = await fetch("https://open.feishu.cn"+path, { ...options, headers:{
    Authorization:"Bearer "+token, "Content-Type":"application/json; charset=utf-8", ...(options.headers||{})
  }});
  const d = await r.json().catch(()=>({}));
  if (!r.ok || (d.code !== undefined && d.code !== 0)) throw new Error("FEISHU_API_ERROR:"+(d.msg || d.code || r.status));
  return d;
}
async function appToken(env) {
  if (env.FEISHU_BITABLE_APP_TOKEN) return env.FEISHU_BITABLE_APP_TOKEN;
  const nodeToken = env.FEISHU_WIKI_NODE_TOKEN;
  if (!nodeToken) throw new Error("WIKI_NODE_TOKEN_OR_BITABLE_APP_TOKEN_REQUIRED");
  const d = await api(env, "/open-apis/wiki/v2/spaces/get_node?token="+encodeURIComponent(nodeToken));
  const node = d.data?.node;
  if (!node?.obj_token || node.obj_type !== "bitable") throw new Error("WIKI_NODE_NOT_BITABLE");
  return node.obj_token;
}
const tablePath = (app, env, suffix="") => {
  if (!env.FEISHU_BITABLE_TABLE_ID) throw new Error("TABLE_ID_NOT_CONFIGURED");
  return "/open-apis/bitable/v1/apps/"+encodeURIComponent(app)+"/tables/"+encodeURIComponent(env.FEISHU_BITABLE_TABLE_ID)+suffix;
};
async function isAdmin(request, env) {
  if (!env.ADMIN_PASSWORD || !env.COOKIE_SECRET) return false;
  const cookie = request.headers.get("Cookie") || "";
  const part = cookie.split(";").map(x=>x.trim()).find(x=>x.startsWith("roufu_admin="));
  if (!part) return false;
  const [exp, mac] = decodeURIComponent(part.slice("roufu_admin=".length)).split(".");
  if (!exp || !mac || Number(exp) < Date.now()) return false;
  const expected = await hmac(env.COOKIE_SECRET, exp);
  return mac === expected;
}
async function readRecords(env) {
  const app = await appToken(env), all=[];
  let pageToken="";
  do {
    const q = new URLSearchParams({page_size:"500"});
    if (pageToken) q.set("page_token",pageToken);
    const d=await api(env,tablePath(app,env,"/records")+"?"+q.toString());
    all.push(...(d.data?.items||[]));
    pageToken=d.data?.has_more ? (d.data?.page_token||"") : "";
  } while(pageToken);
  return all;
}
export default {
 async fetch(request, env) {
  const headers=cors(request,env), origin=request.headers.get("Origin")||"";
  const allowed=(env.ALLOWED_ORIGINS||"").split(",").map(x=>x.trim()).filter(Boolean);
  if (request.method==="OPTIONS") return new Response(null,{status:204,headers});
  if (origin && !allowed.includes(origin)) return json({error:"ORIGIN_NOT_ALLOWED"},403,headers);
  const url=new URL(request.url), p=url.pathname;
  try {
   if (p==="/healthz") return json({ok:true,service:"roufu-live-library-sync-worker",writesEnabled:env.ENABLE_WRITES==="true"},200,headers);
   if (p==="/api/ready") return json({ok:true,configured:Boolean(env.FEISHU_APP_ID&&env.FEISHU_APP_SECRET&&env.FEISHU_BITABLE_TABLE_ID&&(env.FEISHU_BITABLE_APP_TOKEN||env.FEISHU_WIKI_NODE_TOKEN)),writesEnabled:env.ENABLE_WRITES==="true",authConfigured:Boolean(env.ADMIN_PASSWORD&&env.COOKIE_SECRET)},200,headers);
   if (p==="/api/admin/login" && request.method==="POST") {
    const body=await request.json();
    if (!env.ADMIN_PASSWORD||!env.COOKIE_SECRET) return json({error:"ADMIN_AUTH_NOT_CONFIGURED"},503,headers);
    if (String(body.password||"")!==env.ADMIN_PASSWORD) return json({error:"INVALID_PASSWORD"},401,headers);
    const exp=String(Date.now()+8*60*60*1000), mac=await hmac(env.COOKIE_SECRET,exp);
    headers.append("Set-Cookie","roufu_admin="+encodeURIComponent(exp+"."+mac)+"; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=28800");
    return json({ok:true,expiresIn:28800},200,headers);
   }
   if (p==="/api/admin/logout" && request.method==="POST") {
    headers.append("Set-Cookie","roufu_admin=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0");
    return json({ok:true},200,headers);
   }
   if (p.startsWith("/api/") && !(await isAdmin(request,env))) return json({error:"ADMIN_LOGIN_REQUIRED"},401,headers);
   if (p==="/api/fields" && request.method==="GET") {
    const app=await appToken(env), d=await api(env,tablePath(app,env,"/fields?page_size=100"));
    return json({ok:true,fields:d.data?.items||[]},200,headers);
   }
   if (p==="/api/records" && request.method==="GET") {
    const records=await readRecords(env);
    return json({ok:true,count:records.length,records:records.map(r=>({record_id:r.record_id,fields:r.fields||{}}))},200,headers);
   }
   if (p==="/api/records" && request.method==="POST") {
    if (env.ENABLE_WRITES!=="true") return json({error:"WRITES_DISABLED_UNTIL_READ_ONLY_VERIFICATION"},403,headers);
    const body=await request.json();
    if (!body.fields || typeof body.fields!=="object") return json({error:"FIELDS_OBJECT_REQUIRED"},400,headers);
    const app=await appToken(env), d=await api(env,tablePath(app,env,"/records"),{method:"POST",body:JSON.stringify({fields:body.fields})});
    return json({ok:true,record:d.data?.record},201,headers);
   }
   const match=p.match(/^\/api\/records\/([^/]+)$/);
   if (match && request.method==="PUT") {
    if (env.ENABLE_WRITES!=="true") return json({error:"WRITES_DISABLED_UNTIL_READ_ONLY_VERIFICATION"},403,headers);
    const body=await request.json();
    if (!body.fields || typeof body.fields!=="object") return json({error:"FIELDS_OBJECT_REQUIRED"},400,headers);
    const app=await appToken(env), d=await api(env,tablePath(app,env,"/records/"+encodeURIComponent(match[1])),{method:"PUT",body:JSON.stringify({fields:body.fields})});
    return json({ok:true,record:d.data?.record},200,headers);
   }
   return json({error:"NOT_FOUND"},404,headers);
  } catch(e) { return json({error:e.message||"INTERNAL_ERROR"},500,headers); }
 }
};