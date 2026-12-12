const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const fail = (message, status = 400) => json({ error: message }, status);
const now = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
async function digest(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
async function passwordHash(password, salt = hex(crypto.getRandomValues(new Uint8Array(16)))) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return salt + ":" + hex(bits);
}
async function passwordOk(password, stored) {
  const [salt, expected] = String(stored || "").split(":");
  if (!salt || !expected) return false;
  const actual = (await passwordHash(password, salt)).split(":")[1];
  return actual === expected;
}
function normalizePhone(v) {
  let s = String(v || "").replace(/[\s()-]/g, "");
  if (s.startsWith("0")) s = "+256" + s.slice(1);
  if (s.startsWith("256")) s = "+" + s;
  return /^\+256[0-9]{9}$/.test(s) ? s : null;
}
async function body(req) { try { return await req.json(); } catch { return null; } }
async function auth(req, env) {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) return null;
  return await env.DB.prepare("SELECT u.id,u.username,u.phone_e164,u.referral_code,u.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'").bind(await digest(token), now()).first();
}
function cors(response, origin) {
  const h = new Headers(response.headers);
  h.set("access-control-allow-origin", origin || "*");
  h.set("access-control-allow-headers", "content-type,authorization");
  h.set("access-control-allow-methods", "GET,POST,OPTIONS");
  h.set("vary", "Origin");
  return new Response(response.body, { status: response.status, headers: h });
}
async function handle(req, env) {
  const url = new URL(req.url), path = url.pathname, method = req.method;
  // Send visitors from the Worker root to the public Reebok Pages website.
  // API routes such as /api/* and /health remain on this Worker.
  if (path === "/" && method === "GET") {
    return Response.redirect("https://reebok-41e.pages.dev/", 302);
  }
  if (method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": req.headers.get("origin") || "*", "access-control-allow-headers": "content-type,authorization", "access-control-allow-methods": "GET,POST,OPTIONS" } });
  if (path === "/health") return json({ service: "reebok-api", status: "ok", payments: env.MARZPAY_API_KEY && env.MARZPAY_API_SECRET && env.MARZPAY_WEBHOOK_SECRET ? "configured" : "not_configured" });
  if (path === "/admin/marzpay-check" && method === "GET") {
    const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Reebok · MarzPay check</title><style>
      *{box-sizing:border-box}body{margin:0;background:#f5f6f8;color:#171717;font:16px system-ui;padding:24px}.card{max-width:480px;margin:8vh auto;background:white;padding:24px;border:1px solid #e5e7eb;border-radius:16px}h1{font-size:22px;margin:0 0 8px}p{color:#555;line-height:1.45}label{display:block;font-weight:600;margin:18px 0 7px}input{width:100%;padding:13px;border:1px solid #bbb;border-radius:9px;font:inherit}button{width:100%;padding:14px;margin-top:20px;border:0;border-radius:9px;background:#171717;color:white;font:600 16px system-ui}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f4f6;padding:14px;border-radius:9px;margin-top:18px;min-height:40px}.note{font-size:13px}
    </style><main class="card"><h1>MarzPay transaction check</h1><p>Admin-only, read-only lookup. This page does not initiate payments or change Reebok balances.</p><form id="check"><label for="token">Diagnostic token</label><input id="token" type="password" autocomplete="off" required><label for="reference">MarzPay transaction reference</label><input id="reference" value="cae7342f-3f37-4622-b032-bff45e9846dd" required><button id="go">Check transaction</button></form><pre id="result" aria-live="polite">Enter your diagnostic token to continue.</pre><p class="note">Your token is used only for this request and is not saved in browser storage. Do not share it with anyone.</p></main><script>
      const form=document.getElementById('check'),out=document.getElementById('result'),btn=document.getElementById('go');
      form.addEventListener('submit',async e=>{e.preventDefault();const token=document.getElementById('token').value.trim(),reference=document.getElementById('reference').value.trim();btn.disabled=true;btn.textContent='Checking…';out.textContent='Contacting MarzPay securely…';try{const r=await fetch('/admin/marzpay/transaction-status?reference='+encodeURIComponent(reference),{headers:{Authorization:'Bearer '+token},cache:'no-store'});const data=await r.json();out.textContent=JSON.stringify(data,null,2);}catch(_){out.textContent='Could not complete the check. Please try again.';}finally{btn.disabled=false;btn.textContent='Check transaction';}});
    </script></html>`;
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" } });
  }

  if (path === "/api/products" && method === "GET") {
    const { results } = await env.DB.prepare("SELECT id,name,price_ugx,daily_claim_ugx,duration_days,active FROM products ORDER BY id").all();
    return json({ products: results, note: "Advertised figures are supplied by the operator, not independently verified. Daily earnings are not active or guaranteed." });
  }
  if (path === "/api/register" && method === "POST") {
    const b = await body(req);
    if (!b || typeof b.username !== "string" || b.username.trim().length < 3 || b.username.length > 40 || typeof b.password !== "string" || b.password.length < 10) return fail("Use a username of 3–40 characters and a password of at least 10 characters.");
    const phone = normalizePhone(b.phone);
    if (!phone) return fail("Enter a valid Uganda mobile number.");
    const exists = await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE OR phone_e164=?").bind(b.username.trim(), phone).first();
    if (exists) return fail("Username or telephone number already registered.", 409);
    const ref = typeof b.referralCode === "string" ? await env.DB.prepare("SELECT id FROM users WHERE referral_code=?").bind(b.referralCode.trim()).first() : null;
    const id = uuid(), code = "RB" + hex(crypto.getRandomValues(new Uint8Array(4))).toUpperCase(), created = now();
    const hash = await passwordHash(b.password);
    const welcomeBonusId = uuid();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO users(id,username,phone_e164,password_hash,referral_code,referred_by,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,b.username.trim(),phone,hash,code,ref?.id || null,created),
      env.DB.prepare("INSERT INTO wallets(user_id,balance_ugx,updated_at) VALUES(?,0,?)").bind(id,created),
      env.DB.prepare("INSERT INTO transactions(id,user_id,type,amount_ugx,status,provider,idempotency_key,description,created_at,completed_at) VALUES(?,?,'bonus',?,'completed',NULL,?,?,?,?)").bind(welcomeBonusId,id,2000,"welcome_bonus:"+id,"Reebok signup welcome bonus",created,created),
      env.DB.prepare("UPDATE wallets SET balance_ugx=balance_ugx+2000,updated_at=? WHERE user_id=?").bind(created,id),
      env.DB.prepare("INSERT INTO wallet_ledger(id,user_id,transaction_id,entry_type,amount_ugx,created_at) VALUES(?,?,?,'welcome_bonus',?,?)").bind(uuid(),id,welcomeBonusId,2000,created)
    ]);
    return await createSession(id, env);
  }
  if (path === "/api/login" && method === "POST") {
    const b = await body(req);
    if (!b || typeof b.login !== "string" || typeof b.password !== "string") return fail("Enter your username or phone and password.");
    const phone = normalizePhone(b.login);
    const user = await env.DB.prepare("SELECT id,password_hash FROM users WHERE username=? COLLATE NOCASE OR phone_e164=?").bind(b.login.trim(), phone || b.login.trim()).first();
    if (!user || !(await passwordOk(b.password, user.password_hash))) return fail("Login details are incorrect.", 401);
    return await createSession(user.id, env);
  }
  if (path === "/api/webhooks/marzpay" && method === "POST") return await marzWebhook(req, env);
  // Admin-only, read-only MarzPay diagnostic. Never changes Reebok records or balances.
  if (path === "/admin/marzpay/transaction-status" && method === "GET") {
    const expectedToken = env.REBOOK_DIAGNOSTIC_TOKEN;
    const suppliedToken = (req.headers.get("authorization") || "").replace(/^Bearer\\s+/i, "");
    if (!expectedToken) return fail("Diagnostic access is not configured.", 503);
    if (!suppliedToken || suppliedToken.length !== expectedToken.length) {
      return fail("Unauthorized.", 401);
    }
    const a = enc.encode(suppliedToken), b = enc.encode(expectedToken);
    let mismatch = a.length ^ b.length;
    for (let i = 0; i < Math.max(a.length, b.length); i++) mismatch |= (a[i] || 0) ^ (b[i] || 0);
    if (mismatch !== 0) return fail("Unauthorized.", 401);
    const reference = url.searchParams.get("reference") || "";
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(reference)) return fail("Enter a valid transaction UUID.");
    if (!env.MARZPAY_API_KEY || !env.MARZPAY_API_SECRET) return fail("MarzPay credentials are not configured.", 503);
    const credentials = btoa(env.MARZPAY_API_KEY + ":" + env.MARZPAY_API_SECRET);
    const response = await fetch("https://wallet.wearemarz.com/api/v1/transactions/" + encodeURIComponent(reference), {
      method: "GET",
      headers: { "Authorization": "Basic " + credentials, "Accept": "application/json" }
    });
    let result;
    try { result = await response.json(); } catch { return fail("MarzPay returned an unreadable response.", 502); }
    if (!response.ok) return json({ error: "MarzPay status lookup failed.", providerStatus: response.status }, 502);
    const transaction = result?.transaction || result?.data?.transaction || result?.data || result;
    const providerStatus = String(transaction?.status || "").toLowerCase();
    const amount = transaction?.amount?.raw ?? transaction?.amount;
    const currency = transaction?.amount?.currency || transaction?.currency || null;
    return json({
      found: true,
      providerStatus: ["pending","processing","completed","failed","cancelled"].includes(providerStatus) ? providerStatus : "unrecognized",
      amount: Number.isFinite(Number(amount)) ? Number(amount) : null,
      currency,
      walletCredited: false,
      note: "Read-only provider lookup. No Reebok transaction, wallet, earnings, or payout records were changed."
    });
  }
  const user = await auth(req, env);
  if (!user) return fail("Please log in.", 401);
  if (path === "/api/logout" && method === "POST") {
    const token = (req.headers.get("authorization") || "").replace(/^Bearer\\s+/i, "");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=? AND user_id=?").bind(await digest(token), user.id).run();
    return json({ message: "You have been logged out." });
  }
  if (path === "/api/password" && method === "POST") {
    const b = await body(req);
    if (!b || typeof b.currentPassword !== "string" || typeof b.newPassword !== "string") return fail("Enter your current and new password.");
    if (b.newPassword.length < 10) return fail("Use at least 10 characters for your new password.");
    const record = await env.DB.prepare("SELECT password_hash FROM users WHERE id=?").bind(user.id).first();
    if (!record || !(await passwordOk(b.currentPassword, record.password_hash))) return fail("Your current password is incorrect.", 401);
    const updatedHash = await passwordHash(b.newPassword);
    await env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(updatedHash, user.id).run();
    const currentToken = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND token_hash<>?").bind(user.id, await digest(currentToken)).run();
    return json({ message: "Password updated. Other active sessions have been signed out." });
  }
  if (path === "/api/me" && method === "GET") {
    const stats = await env.DB.prepare("SELECT w.balance_ugx balance, COALESCE(SUM(CASE WHEN t.type='deposit' AND t.status='completed' THEN t.amount_ugx ELSE 0 END),0) deposited, COALESCE(SUM(CASE WHEN t.type='withdrawal' AND t.status='completed' THEN t.amount_ugx ELSE 0 END),0) withdrawn FROM wallets w LEFT JOIN transactions t ON t.user_id=w.user_id WHERE w.user_id=? GROUP BY w.user_id").bind(user.id).first();
    const tx = await env.DB.prepare("SELECT id,type,amount_ugx,status,created_at FROM transactions WHERE user_id=? ORDER BY created_at DESC LIMIT 50").bind(user.id).all();
    const purchased = await env.DB.prepare("SELECT p.id,p.product_id,p.price_ugx,p.status,p.created_at,pr.name FROM purchases p JOIN products pr ON pr.id=p.product_id WHERE p.user_id=? ORDER BY p.created_at DESC LIMIT 30").bind(user.id).all();
    return json({ user, totals: stats, transactions: tx.results, purchases:purchased.results });
  }
  if (path.startsWith("/api/deposits/") && path.endsWith("/status") && method === "GET") {
    const depositId = decodeURIComponent(path.slice("/api/deposits/".length, -"/status".length));
    if (!depositId || depositId.length > 128) return fail("Invalid deposit reference.");
    const tx = await env.DB.prepare("SELECT id,amount_ugx,status,provider_reference FROM transactions WHERE id=? AND user_id=? AND type='deposit'").bind(depositId,user.id).first();
    if (!tx) return fail("Deposit record not found.",404);
    if (!tx.provider_reference) return fail("This deposit has no MarzPay transaction UUID to check yet.",409);
    if (!env.MARZPAY_API_KEY || !env.MARZPAY_API_SECRET) return fail("MarzPay credentials are not configured.",503);
    const credentials = btoa(env.MARZPAY_API_KEY + ":" + env.MARZPAY_API_SECRET);
    const response = await fetch("https://wallet.wearemarz.com/api/v1/transactions/" + encodeURIComponent(tx.provider_reference), {
      method: "GET",
      headers: { "Authorization": "Basic " + credentials, "Accept": "application/json" }
    });
    let result;
    try { result = await response.json(); } catch { return fail("MarzPay returned an unreadable response.",502); }
    if (!response.ok) return json({ error: "MarzPay status lookup failed.", providerStatus: response.status },502);
    const transaction = result?.transaction || result?.data?.transaction || result?.data || result;
    const providerStatus = String(transaction?.status || "").toLowerCase();
    if (!["pending","processing","completed","failed","cancelled"].includes(providerStatus)) return fail("MarzPay returned an unrecognized transaction status.",502);
    const amount = transaction?.amount?.raw ?? transaction?.amount;
    const currency = transaction?.amount?.currency || transaction?.currency || null;
    const amountMatches = Number(amount) === Number(tx.amount_ugx) && currency === "UGX";
    return json({
      depositId: tx.id,
      recordedStatus: tx.status,
      providerStatus,
      amountMatches,
      providerAmount: Number.isFinite(Number(amount)) ? Number(amount) : null,
      providerCurrency: currency,
      walletCredited: false,
      note: "Read-only status check. This endpoint does not credit wallets or activate investment earnings."
    });
  }
  if (path === "/api/deposits" && method === "POST") return fail("MarzPay deposits are temporarily disabled pending verification of genuine goods or services, clear customer terms, and the complete payment and refund process.", 403);
  if (path === "/api/purchases" && method === "POST") return fail("Package purchases are disabled until the underlying goods or services and customer terms are verified.", 403);
  if (path === "/api/withdrawals" && method === "POST") return fail("Withdrawals are disabled pending business, licensing, funds-flow and MarzPay payout approval.", 403);
  return fail("Not found.", 404);
}
async function createSession(userId, env) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32))), created = now(), expires = new Date(Date.now()+7*86400000).toISOString();
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(await digest(token),userId,expires,created).run();
  const user = await env.DB.prepare("SELECT id,username,phone_e164,referral_code,created_at FROM users WHERE id=?").bind(userId).first();
  return json({ token, user, expiresAt:expires });
}
async function marzWebhook(req, env) {
  if (!env.MARZPAY_WEBHOOK_SECRET) return fail("Webhook verification is not configured.",503);
  const raw = await req.text(), timestamp = req.headers.get("x-marzpay-timestamp") || "", header = req.headers.get("x-marzpay-signature") || "";
  const received = (header.match(/v1=([a-f0-9]+)/i) || [])[1] || "";
  if (!timestamp || !received || !/^\d+$/.test(timestamp) || Math.abs(Date.now()/1000-Number(timestamp)) > 300) return fail("Invalid webhook timestamp or signature.",401);
  const key = await crypto.subtle.importKey("raw",enc.encode(env.MARZPAY_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const expected = hex(await crypto.subtle.sign("HMAC",key,enc.encode(timestamp+"."+raw)));
  const a=enc.encode(expected.toLowerCase()), b=enc.encode(received.toLowerCase());
  let diff=a.length^b.length; for(let i=0;i<Math.max(a.length,b.length);i++) diff|=(a[i]||0)^(b[i]||0);
  if(diff!==0) return fail("Invalid webhook signature.",401);
  let parsed; try { parsed=JSON.parse(raw); } catch { return fail("Invalid webhook payload."); }
  const event = parsed?.data && parsed?.event_type ? {...parsed.data,event_type:parsed.event_type} : parsed;
  const ref=event?.transaction?.reference, status=event?.transaction?.status, type=event?.event_type;
  if (!ref || !type) return fail("Missing event reference or event type.");
  const dedupeKey=String(ref)+":"+String(type);
  const existing=await env.DB.prepare("SELECT id FROM webhook_events WHERE event_reference=?").bind(dedupeKey).first();
  if(existing) return json({received:true,duplicate:true});
  const stamp=now();
  if(type==="collection.completed" && status==="completed") {
    const tx=await env.DB.prepare("SELECT id,user_id,amount_ugx FROM transactions WHERE idempotency_key=? AND status IN ('processing','completed') AND type='deposit'").bind(ref).first();
    const paid=Number(event?.transaction?.amount?.raw), currency=event?.transaction?.amount?.currency;
    if(!tx || !Number.isSafeInteger(paid) || paid!==Number(tx.amount_ugx) || currency!=="UGX") return fail("Completed collection does not match a Reebok deposit.",409);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO webhook_events(id,provider,event_reference,payload_json,created_at,processed_at) VALUES(?,'marzpay',?,?,?,?)").bind(uuid(),dedupeKey,raw,stamp,stamp),
      env.DB.prepare("UPDATE transactions SET status='completed',completed_at=? WHERE id=? AND status='processing'").bind(stamp,tx.id),
      env.DB.prepare("UPDATE wallets SET balance_ugx=balance_ugx+?,updated_at=? WHERE user_id=? AND NOT EXISTS(SELECT 1 FROM wallet_ledger WHERE transaction_id=?)").bind(tx.amount_ugx,stamp,tx.user_id,tx.id),
      env.DB.prepare("INSERT INTO wallet_ledger(id,user_id,transaction_id,entry_type,amount_ugx,created_at) SELECT ?,?,?, 'deposit',?,? WHERE EXISTS(SELECT 1 FROM transactions WHERE id=? AND status='completed') AND NOT EXISTS(SELECT 1 FROM wallet_ledger WHERE transaction_id=?)").bind(uuid(),tx.user_id,tx.id,tx.amount_ugx,stamp,tx.id,tx.id)
    ]);
    return json({received:true});
  }
  if(type==="collection.failed" || type==="collection.cancelled") {
    await env.DB.batch([
      env.DB.prepare("INSERT INTO webhook_events(id,provider,event_reference,payload_json,created_at,processed_at) VALUES(?,'marzpay',?,?,?,?)").bind(uuid(),dedupeKey,raw,stamp,stamp),
      env.DB.prepare("UPDATE transactions SET status='failed',completed_at=? WHERE idempotency_key=? AND type='deposit' AND status='processing'").bind(stamp,ref)
    ]);
    return json({received:true});
  }
  await env.DB.prepare("INSERT INTO webhook_events(id,provider,event_reference,payload_json,created_at,processed_at) VALUES(?,'marzpay',?,?,?,?)").bind(uuid(),dedupeKey,raw,stamp,stamp).run();
  return json({received:true,ignored:true});
}
export default {
 async fetch(request, env) {
  const requestId = crypto.randomUUID();
  try { return cors(await handle(request,env), request.headers.get("origin")); }
  catch (e) {
   console.error(JSON.stringify({level:"error",requestId,path:new URL(request.url).pathname,message:String(e),stack:e?.stack || null}));
   return cors(json({error:"Internal server error.",requestId},500),request.headers.get("origin"));
  }
 }
};