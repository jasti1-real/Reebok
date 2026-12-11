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
    await env.DB.prepare("INSERT INTO users(id,username,phone_e164,password_hash,referral_code,referred_by,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,b.username.trim(),phone,hash,code,ref?.id || null,created).run();
    await env.DB.prepare("INSERT INTO wallets(user_id,balance_ugx,updated_at) VALUES(?,0,?)").bind(id,created).run();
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
  const user = await auth(req, env);
  if (!user) return fail("Please log in.", 401);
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
  if (path === "/api/deposits" && method === "POST") return fail("MarzPay deposits are temporarily disabled pending verification of genuine goods or services, clear customer terms, and the complete payment and refund process.", 403);
  if (path === "/api/deposits-live-disabled" && method === "POST") {
    const b = await body(req), amount = Number(b?.amount);
    if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 10000000) return fail("Minimum deposit is UGX 10,000; maximum is UGX 10,000,000.");
    if (!env.MARZPAY_API_KEY || !env.MARZPAY_API_SECRET || !env.MARZPAY_WEBHOOK_SECRET) return fail("MarzPay server credentials are not configured.",503);
    const reference = uuid(), transactionId = uuid(), stamp = now();
    const inserted = await env.DB.prepare("INSERT INTO transactions(id,user_id,type,amount_ugx,status,provider,idempotency_key,description,created_at) VALUES(?,?, 'deposit',?,'processing','marzpay',?,'Reebok wallet deposit',?)").bind(transactionId,user.id,amount,reference,stamp).run();
    if (!inserted?.meta?.changes) return fail("Could not create the deposit request. Please try again.",500);
    const basic = btoa(env.MARZPAY_API_KEY + ":" + env.MARZPAY_API_SECRET);
    let response, result;
    try {
      response = await fetch("https://wallet.wearemarz.com/api/v1/collect-money", {
        method:"POST",
        headers:{ "authorization":"Basic " + basic, "content-type":"application/json", "accept":"application/json" },
        body:JSON.stringify({ amount, phone_number:user.phone_e164, country:"UG", reference, description:"Reebok wallet deposit", callback_url:"https://reebok-api.investmentreal95.workers.dev/api/webhooks/marzpay", metadata:[{ reebokUserId:user.id }] })
      });
      result = await response.json();
    } catch (e) {
      await env.DB.prepare("UPDATE transactions SET status='failed',completed_at=? WHERE id=? AND status='processing'").bind(now(),transactionId).run();
      return fail("MarzPay could not be reached. No deposit was confirmed; please try again.",502);
    }
    const remoteTx = result?.data?.transaction || result?.transaction || {};
    if (!response.ok || !["success","processing","pending"].includes(String(result?.status || "").toLowerCase())) {
      await env.DB.prepare("UPDATE transactions SET status='failed',completed_at=?,description=? WHERE id=? AND status='processing'").bind(now(),"MarzPay rejected deposit request: "+String(result?.message || result?.error || response.status).slice(0,180),transactionId).run();
      return json({error:"MarzPay could not start this deposit.",details:String(result?.message || result?.error || "Payment request rejected")},502);
    }
    if (remoteTx.uuid) await env.DB.prepare("UPDATE transactions SET provider_reference=? WHERE id=?").bind(remoteTx.uuid,transactionId).run();
    return json({transactionId,reference,status:remoteTx.status || "processing",message:"Payment prompt requested from MarzPay. Approve it on your phone. Your Reebok wallet will update only after a verified successful callback."},202);
  }
  if (path === "/api/purchases" && method === "POST") return fail("Package purchases are disabled until the underlying goods or services and customer terms are verified.", 403);
  if (path === "/api/purchases-live-disabled" && method === "POST") {
    const b = await body(req), productId = Number(b?.productId);
    if (!Number.isSafeInteger(productId) || productId < 1) return fail("Choose a valid package.");
    const product = await env.DB.prepare("SELECT id,name,price_ugx,active FROM products WHERE id=?").bind(productId).first();
    if (!product || product.active !== 1) return fail("This package is not available for purchase.", 409);
    const existing = await env.DB.prepare("SELECT id,status FROM purchases WHERE user_id=? AND product_id=? AND status IN ('purchased','active') LIMIT 1").bind(user.id, productId).first();
    if (existing) return fail("You have already purchased this package.", 409);
    const wallet = await env.DB.prepare("SELECT balance_ugx FROM wallets WHERE user_id=?").bind(user.id).first();
    if (!wallet || Number(wallet.balance_ugx) < Number(product.price_ugx)) {
      return json({ error:"Your wallet balance is too low for this package.", code:"INSUFFICIENT_FUNDS", required:product.price_ugx, balance:wallet?.balance_ugx || 0 }, 409);
    }
    const purchaseId=uuid(), transactionId=uuid(), stamp=now();
    const results=await env.DB.batch([
      env.DB.prepare("UPDATE wallets SET balance_ugx=balance_ugx-?,updated_at=? WHERE user_id=? AND balance_ugx>=? AND NOT EXISTS(SELECT 1 FROM purchases WHERE user_id=? AND product_id=? AND status IN ('purchased','active'))").bind(product.price_ugx,stamp,user.id,product.price_ugx,user.id,product.id),
      env.DB.prepare("INSERT INTO transactions(id,user_id,type,amount_ugx,status,provider,idempotency_key,description,created_at,completed_at) SELECT ?,?,'purchase',?,'completed','wallet',?,?,?,? WHERE changes()=1").bind(transactionId,user.id,product.price_ugx,purchaseId,"Reebok package purchase: "+product.name,stamp,stamp),
      env.DB.prepare("INSERT INTO purchases(id,user_id,product_id,price_ugx,status,created_at) SELECT ?,?,?,?,'purchased',? WHERE EXISTS(SELECT 1 FROM transactions WHERE id=? AND user_id=?)").bind(purchaseId,user.id,product.id,product.price_ugx,stamp,transactionId,user.id),
      env.DB.prepare("INSERT INTO wallet_ledger(id,user_id,transaction_id,entry_type,amount_ugx,created_at) SELECT ?,?,?, 'purchase',?,? WHERE EXISTS(SELECT 1 FROM transactions WHERE id=? AND user_id=?)").bind(uuid(),user.id,transactionId,-Number(product.price_ugx),stamp,transactionId,user.id)
    ]);
    if (!results?.[0]?.meta?.changes) return fail("Your wallet balance changed. Refresh your balance and try again.",409);
    return json({ purchaseId, transactionId, status:"purchased", balance: Number(wallet.balance_ugx)-Number(product.price_ugx), message:"Package purchased successfully. The price was deducted from your Reebok wallet. This purchase does not activate daily earnings or guarantee returns." },201);
  }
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