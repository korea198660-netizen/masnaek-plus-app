const CATEGORIES = new Set(["حديد", "ألومنيوم", "خشب", "زجاج", "ستانلس ستيل"]);
const TYPES = new Set(["تصنيع", "صيانة", "توريد"]);
const DEFAULT_ORIGIN = "https://korea198660-netizen.github.io";

function json(data, status = 200, origin = DEFAULT_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-headers": "content-type, authorization, x-provider-token, x-admin-token, x-admin-session",
      "access-control-allow-methods": "GET, POST, PATCH, PUT, DELETE, OPTIONS",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}
function allowedOrigin(request, env) {
  const origin = request.headers.get("origin") || "";
  const allowed = new Set([env.ALLOWED_ORIGIN || DEFAULT_ORIGIN, "http://localhost:8787", "http://127.0.0.1:8787"]);
  return allowed.has(origin) ? origin : (env.ALLOWED_ORIGIN || DEFAULT_ORIGIN);
}
function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}
function requireFields(body, fields) {
  for (const field of fields) if (!clean(body[field])) throw new HttpError(400, `الحقل مطلوب: ${field}`);
}
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
async function bodyJson(request) {
  const text = await request.text();
  if (text.length > 1_200_000) throw new HttpError(413, "حجم الطلب كبير؛ صغّر الصورة وحاول مجدداً");
  try { return text ? JSON.parse(text) : {}; } catch { throw new HttpError(400, "JSON غير صالح"); }
}
function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function bearer(request) {
  const value = request.headers.get("authorization") || "";
  return value.startsWith("Bearer ") ? value.slice(7).trim() : "";
}
async function customerAuth(request, env) {
  const token = bearer(request);
  if (!token) throw new HttpError(401, "يلزم تسجيل العميل أولاً");
  const row = await env.DB.prepare("SELECT id,name,phone,is_demo FROM customers WHERE token_hash=?").bind(await sha256(token)).first();
  if (!row) throw new HttpError(401, "جلسة العميل غير صالحة");
  return row;
}
async function providerAuth(request, env) {
  const token = request.headers.get("x-provider-token") || "";
  if (!token) throw new HttpError(401, "يلزم تسجيل المزود أولاً");
  const row = await env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo FROM providers WHERE token_hash=?").bind(await sha256(token)).first();
  if (!row) throw new HttpError(401, "جلسة المزود غير صالحة");
  return row;
}
const ADMIN_PASSWORD_ITERATIONS = 120000;
const ADMIN_SESSION_HOURS = 12;
function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function timingSafeEqual(a, b) {
  const left = new TextEncoder().encode(String(a || ""));
  const right = new TextEncoder().encode(String(b || ""));
  let diff = left.length ^ right.length;
  const len = Math.max(left.length, right.length);
  for (let i = 0; i < len; i++) diff |= (left[i] || 0) ^ (right[i] || 0);
  return diff === 0;
}
function normalizeAdminUsername(value) {
  return clean(value, 40).toLowerCase();
}
function validateAdminCredentials(username, password) {
  if (!/^[a-z0-9][a-z0-9._-]{2,39}$/.test(username)) {
    throw new HttpError(400, "اسم حساب الإدارة يجب أن يكون 3 إلى 40 حرفاً إنجليزياً أو رقماً أو . _ -");
  }
  if (String(password || "").length < 12 || String(password || "").length > 200) {
    throw new HttpError(400, "كلمة سر الإدارة يجب أن تكون 12 حرفاً على الأقل");
  }
}
async function hashAdminPassword(password, saltHex = bytesToHex(crypto.getRandomValues(new Uint8Array(16))), iterations = ADMIN_PASSWORD_ITERATIONS) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations },
    key,
    256,
  );
  return { hash: bytesToHex(new Uint8Array(bits)), salt: saltHex, iterations };
}
async function verifyAdminPassword(password, account) {
  if (!account) {
    // Keep timing broadly similar for unknown usernames.
    await hashAdminPassword(password || "invalid-password", "00".repeat(16), ADMIN_PASSWORD_ITERATIONS);
    return false;
  }
  const candidate = await hashAdminPassword(password, account.password_salt, Number(account.password_iterations));
  return timingSafeEqual(candidate.hash, account.password_hash);
}
function recoveryTokenValid(request, env) {
  const token = request.headers.get("x-admin-token") || "";
  return !!env.ADMIN_TOKEN && timingSafeEqual(token, env.ADMIN_TOKEN);
}
async function adminAccountCount(env) {
  const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM admin_accounts").first();
  return Number(row?.n || 0);
}
async function createAdminSession(env, adminId) {
  const token = randomToken();
  const expiresAt = new Date(Date.now() + ADMIN_SESSION_HOURS * 60 * 60 * 1000).toISOString();
  await env.DB.prepare("INSERT INTO admin_sessions(id,admin_id,token_hash,expires_at) VALUES (?,?,?,?)")
    .bind(crypto.randomUUID(), adminId, await sha256(token), expiresAt).run();
  return { token, expiresAt };
}
async function adminSessionAuth(request, env) {
  const token = request.headers.get("x-admin-session") || "";
  if (!token) return null;
  const row = await env.DB.prepare(`
    SELECT s.id AS session_id,s.expires_at,a.id,a.username,a.username_norm,a.active
    FROM admin_sessions s JOIN admin_accounts a ON a.id=s.admin_id
    WHERE s.token_hash=? AND s.revoked_at IS NULL AND a.active=1`)
    .bind(await sha256(token)).first();
  if (!row || Date.parse(row.expires_at) <= Date.now()) return null;
  await env.DB.prepare("UPDATE admin_sessions SET last_seen_at=datetime('now') WHERE id=?").bind(row.session_id).run();
  return row;
}
async function adminAuth(request, env) {
  if (recoveryTokenValid(request, env)) return { recovery: true, username: "recovery" };
  let session = null;
  try { session = await adminSessionAuth(request, env); } catch { session = null; }
  if (!session) throw new HttpError(401, "يلزم تسجيل دخول الإدارة باسم الحساب وكلمة السر");
  return session;
}
async function recordAdminLoginAttempt(env, request, usernameNorm, success) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
  const ipHash = ip ? await sha256(ip) : "";
  await env.DB.prepare("INSERT INTO admin_login_attempts(id,username_norm,ip_hash,success) VALUES (?,?,?,?)")
    .bind(crypto.randomUUID(), usernameNorm, ipHash, success ? 1 : 0).run();
  return ipHash;
}
async function assertAdminLoginNotRateLimited(env, request, usernameNorm) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
  const ipHash = ip ? await sha256(ip) : "";
  const row = await env.DB.prepare(`
    SELECT COUNT(*) AS n FROM admin_login_attempts
    WHERE username_norm=? AND ip_hash=? AND success=0 AND created_at >= datetime('now','-15 minutes')`)
    .bind(usernameNorm, ipHash).first();
  if (Number(row?.n || 0) >= 5) throw new HttpError(429, "محاولات دخول كثيرة؛ انتظر 15 دقيقة وحاول مجدداً");
}
async function maxProviders(env) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key='max_providers'").first();
  const value = Number(row?.value || 6);
  return value === 12 ? 12 : 6;
}
async function inviteProviders(env, requestRow) {
  const limit = await maxProviders(env);
  const providers = await env.DB.prepare(
    "SELECT id FROM providers WHERE approved=1 AND category=? ORDER BY created_at ASC LIMIT ?"
  ).bind(requestRow.category, limit).all();
  const statements = (providers.results || []).map((p) =>
    env.DB.prepare("INSERT OR IGNORE INTO request_invitations(request_id,provider_id) VALUES (?,?)").bind(requestRow.id, p.id)
  );
  if (statements.length) await env.DB.batch(statements);
  return statements.length;
}
async function logAdmin(env, action, entityType = "", entityId = "", details = "") {
  await env.DB.prepare("INSERT INTO admin_actions(id,action,entity_type,entity_id,details) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(), action, entityType, entityId, clean(details, 500)).run();
}
function publicRequest(r) {
  return {
    id: r.id, code: r.code, type: r.request_type, category: r.category, description: r.description,
    dimensions: r.dimensions, district: r.district, photoDataUrl: r.photo_data_url || "",
    status: r.status, chosenQuoteId: r.chosen_quote_id, demo: !!r.is_demo, createdAt: r.created_at,
  };
}
async function customerRequests(env, customerId) {
  const requests = await env.DB.prepare("SELECT * FROM requests WHERE customer_id=? ORDER BY created_at DESC LIMIT 100").bind(customerId).all();
  const out = [];
  for (const r of requests.results || []) {
    const quotes = await env.DB.prepare(`
      SELECT q.id,q.price,q.duration,q.warranty,q.is_demo,q.created_at,
             CASE WHEN r.chosen_quote_id=q.id THEN p.name ELSE NULL END AS provider_name,
             CASE WHEN r.chosen_quote_id=q.id THEN p.phone ELSE NULL END AS provider_phone,
             CASE WHEN r.chosen_quote_id=q.id THEN p.district ELSE NULL END AS provider_district
      FROM quotes q JOIN requests r ON r.id=q.request_id JOIN providers p ON p.id=q.provider_id
      WHERE q.request_id=? ORDER BY q.created_at ASC`).bind(r.id).all();
    const rating = await env.DB.prepare("SELECT stars FROM ratings WHERE request_id=?").bind(r.id).first();
    out.push({ ...publicRequest(r), rating: rating?.stars || 0, quotes: (quotes.results || []).map((q) => ({
      id: q.id, price: q.price, duration: q.duration, warranty: q.warranty, demo: !!q.is_demo,
      providerName: q.provider_name, providerPhone: q.provider_phone, providerDistrict: q.provider_district,
    })) });
  }
  return out;
}
async function providerRequests(env, provider) {
  if (!provider.approved) return [];
  const rows = await env.DB.prepare(`
    SELECT r.id,r.code,r.request_type,r.category,r.description,r.dimensions,r.district,r.photo_data_url,r.status,r.is_demo,r.created_at,
           q.id AS my_quote_id,q.price AS my_price,q.duration AS my_duration,q.warranty AS my_warranty
    FROM request_invitations i
    JOIN requests r ON r.id=i.request_id
    LEFT JOIN quotes q ON q.request_id=r.id AND q.provider_id=i.provider_id
    WHERE i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض'
    ORDER BY r.created_at DESC LIMIT 100`).bind(provider.id).all();
  return (rows.results || []).map((r) => ({ ...publicRequest(r), myQuote: r.my_quote_id ? {
    id: r.my_quote_id, price: r.my_price, duration: r.my_duration, warranty: r.my_warranty,
  } : null }));
}

export default {
  async fetch(request, env) {
    const origin = allowedOrigin(request, env);
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    if (request.method === "OPTIONS") return json({ ok: true }, 200, origin);
    try {
      if (!env.DB) throw new HttpError(503, "قاعدة البيانات غير مربوطة بعد");
      if (request.method === "GET" && path === "/health") {
        const row = await env.DB.prepare("SELECT value FROM settings WHERE key='max_providers'").first();
        return json({ ok: true, service: "masnaek-plus-api", database: "connected", maxProviders: Number(row?.value || 6) }, 200, origin);
      }
      if (request.method === "GET" && path === "/api/bootstrap") {
        const result = { ok: true, maxProviders: await maxProviders(env), customer: null, provider: null, customerRequests: [], providerRequests: [] };
        if (bearer(request)) {
          result.customer = await customerAuth(request, env);
          result.customerRequests = await customerRequests(env, result.customer.id);
        }
        if (request.headers.get("x-provider-token")) {
          result.provider = await providerAuth(request, env);
          result.providerRequests = await providerRequests(env, result.provider);
        }
        return json(result, 200, origin);
      }
      if (request.method === "POST" && path === "/api/customers") {
        const body = await bodyJson(request); requireFields(body, ["name", "phone"]);
        const id = crypto.randomUUID(), token = randomToken();
        await env.DB.prepare("INSERT INTO customers(id,name,phone,token_hash) VALUES (?,?,?,?)")
          .bind(id, clean(body.name, 120), clean(body.phone, 40), await sha256(token)).run();
        return json({ ok: true, customer: { id, name: clean(body.name, 120), phone: clean(body.phone, 40) }, token }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/providers") {
        const body = await bodyJson(request); requireFields(body, ["name", "category", "phone"]);
        if (!CATEGORIES.has(body.category)) throw new HttpError(400, "تخصص غير صالح");
        const id = crypto.randomUUID(), token = randomToken();
        await env.DB.prepare("INSERT INTO providers(id,name,category,phone,district,token_hash) VALUES (?,?,?,?,?,?)")
          .bind(id, clean(body.name, 160), body.category, clean(body.phone, 40), clean(body.district, 120), await sha256(token)).run();
        return json({ ok: true, provider: { id, name: clean(body.name, 160), category: body.category, approved: 0 }, token }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/requests") {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request); requireFields(body, ["type", "category", "description"]);
        if (!TYPES.has(body.type) || !CATEGORIES.has(body.category)) throw new HttpError(400, "نوع الطلب أو التخصص غير صالح");
        const photo = clean(body.photoDataUrl, 900_000);
        if (photo && !/^data:image\/(png|jpeg|jpg|webp);base64,/.test(photo)) throw new HttpError(400, "صيغة الصورة غير مدعومة");
        const id = crypto.randomUUID();
        const code = "MP-" + Math.floor(1000 + Math.random() * 9000) + "-" + id.slice(0, 4).toUpperCase();
        await env.DB.prepare(`INSERT INTO requests(id,code,customer_id,request_type,category,description,dimensions,district,photo_data_url,is_demo)
          VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(id, code, customer.id, body.type, body.category, clean(body.description, 2000),
          clean(body.dimensions, 200), clean(body.district, 200), photo || null, customer.is_demo ? 1 : 0).run();
        const invited = await inviteProviders(env, { id, category: body.category });
        return json({ ok: true, request: { id, code, invited } }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/quotes") {
        const provider = await providerAuth(request, env);
        if (!provider.approved) throw new HttpError(403, "المزود بانتظار اعتماد الإدارة");
        const body = await bodyJson(request); requireFields(body, ["requestId"]);
        const price = Number(body.price);
        if (!Number.isFinite(price) || price <= 0) throw new HttpError(400, "اكتب سعراً صحيحاً");
        const invited = await env.DB.prepare(`SELECT r.id,r.is_demo FROM request_invitations i JOIN requests r ON r.id=i.request_id
          WHERE i.request_id=? AND i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض'`)
          .bind(body.requestId, provider.id).first();
        if (!invited) throw new HttpError(403, "هذا الطلب غير متاح لهذا المزود");
        const id = crypto.randomUUID();
        try {
          await env.DB.prepare("INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo) VALUES (?,?,?,?,?,?,?)")
            .bind(id, body.requestId, provider.id, price, clean(body.duration, 120), clean(body.warranty, 200), invited.is_demo || provider.is_demo ? 1 : 0).run();
        } catch (e) {
          if (String(e).includes("UNIQUE")) throw new HttpError(409, "قدمت عرضاً على هذا الطلب من قبل");
          throw e;
        }
        return json({ ok: true, quote: { id } }, 201, origin);
      }
      const choose = path.match(/^\/api\/requests\/([^/]+)\/choose$/);
      if (request.method === "POST" && choose) {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request); requireFields(body, ["quoteId"]);
        const quote = await env.DB.prepare(`SELECT q.id FROM quotes q JOIN requests r ON r.id=q.request_id
          WHERE q.id=? AND q.request_id=? AND r.customer_id=? AND r.chosen_quote_id IS NULL`)
          .bind(body.quoteId, choose[1], customer.id).first();
        if (!quote) throw new HttpError(404, "العرض غير موجود أو تم الاختيار من قبل");
        await env.DB.prepare("UPDATE requests SET chosen_quote_id=?,status='تم اختيار مزود',updated_at=datetime('now') WHERE id=? AND customer_id=?")
          .bind(body.quoteId, choose[1], customer.id).run();
        return json({ ok: true }, 200, origin);
      }
      const rating = path.match(/^\/api\/requests\/([^/]+)\/rating$/);
      if (request.method === "POST" && rating) {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request);
        const stars = Number(body.stars);
        if (!Number.isInteger(stars) || stars < 1 || stars > 5) throw new HttpError(400, "التقييم من 1 إلى 5");
        const row = await env.DB.prepare(`SELECT r.id,r.is_demo,q.provider_id FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id
          WHERE r.id=? AND r.customer_id=?`).bind(rating[1], customer.id).first();
        if (!row) throw new HttpError(404, "اختر عرضاً أولاً قبل التقييم");
        await env.DB.prepare(`INSERT INTO ratings(id,request_id,customer_id,provider_id,stars,is_demo) VALUES (?,?,?,?,?,?)
          ON CONFLICT(request_id) DO UPDATE SET stars=excluded.stars`)
          .bind(crypto.randomUUID(), row.id, customer.id, row.provider_id, stars, row.is_demo).run();
        await env.DB.prepare("UPDATE requests SET status='مكتمل',updated_at=datetime('now') WHERE id=?").bind(row.id).run();
        return json({ ok: true }, 200, origin);
      }

      if (request.method === "GET" && path === "/api/admin/auth/status") {
        let setupRequired = true;
        let account = null;
        try {
          setupRequired = (await adminAccountCount(env)) === 0;
          account = await adminSessionAuth(request, env);
        } catch { setupRequired = true; }
        return json({ ok: true, setupRequired, authenticated: !!account, username: account?.username || null }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/setup") {
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز إعداد الإدارة غير صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.password);
        if ((await adminAccountCount(env)) > 0) throw new HttpError(409, "حساب الإدارة الأول موجود بالفعل؛ سجّل الدخول أو استخدم الاسترداد");
        const id = crypto.randomUUID();
        const hashed = await hashAdminPassword(body.password);
        await env.DB.prepare(`INSERT INTO admin_accounts
          (id,username,username_norm,password_hash,password_salt,password_iterations)
          VALUES (?,?,?,?,?,?)`)
          .bind(id, username, username, hashed.hash, hashed.salt, hashed.iterations).run();
        const session = await createAdminSession(env, id);
        await logAdmin(env, "create_first_admin_account", "admin_account", id, username);
        return json({ ok: true, username, sessionToken: session.token, expiresAt: session.expiresAt }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/admin/login") {
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        if (!username || !body.password) throw new HttpError(400, "اكتب اسم حساب الإدارة وكلمة السر");
        await assertAdminLoginNotRateLimited(env, request, username);
        const account = await env.DB.prepare("SELECT * FROM admin_accounts WHERE username_norm=? AND active=1").bind(username).first();
        const valid = await verifyAdminPassword(body.password, account);
        await recordAdminLoginAttempt(env, request, username, valid);
        if (!valid) throw new HttpError(401, "اسم حساب الإدارة أو كلمة السر غير صحيحة");
        await env.DB.prepare("UPDATE admin_accounts SET last_login_at=datetime('now'),updated_at=datetime('now') WHERE id=?").bind(account.id).run();
        const session = await createAdminSession(env, account.id);
        await logAdmin(env, "admin_login", "admin_account", account.id, account.username);
        return json({ ok: true, username: account.username, sessionToken: session.token, expiresAt: session.expiresAt }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/logout") {
        const token = request.headers.get("x-admin-session") || "";
        if (token) {
          await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE token_hash=? AND revoked_at IS NULL")
            .bind(await sha256(token)).run();
        }
        return json({ ok: true }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/change-password") {
        const account = await adminSessionAuth(request, env);
        if (!account) throw new HttpError(401, "يلزم تسجيل دخول الإدارة أولاً");
        const body = await bodyJson(request);
        validateAdminCredentials(account.username_norm, body.newPassword);
        const stored = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=? AND active=1").bind(account.id).first();
        if (!(await verifyAdminPassword(body.currentPassword, stored))) throw new HttpError(401, "كلمة السر الحالية غير صحيحة");
        const hashed = await hashAdminPassword(body.newPassword);
        await env.DB.prepare(`UPDATE admin_accounts
          SET password_hash=?,password_salt=?,password_iterations=?,updated_at=datetime('now') WHERE id=?`)
          .bind(hashed.hash, hashed.salt, hashed.iterations, account.id).run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND id<>? AND revoked_at IS NULL")
          .bind(account.id, account.session_id).run();
        await logAdmin(env, "admin_change_password", "admin_account", account.id, account.username);
        return json({ ok: true }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/recovery/reset-password") {
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز استرداد الإدارة غير صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.newPassword);
        const account = await env.DB.prepare("SELECT id,username FROM admin_accounts WHERE username_norm=?").bind(username).first();
        if (!account) throw new HttpError(404, "حساب الإدارة غير موجود");
        const hashed = await hashAdminPassword(body.newPassword);
        await env.DB.prepare(`UPDATE admin_accounts
          SET password_hash=?,password_salt=?,password_iterations=?,active=1,updated_at=datetime('now') WHERE id=?`)
          .bind(hashed.hash, hashed.salt, hashed.iterations, account.id).run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND revoked_at IS NULL")
          .bind(account.id).run();
        await logAdmin(env, "admin_recovery_reset_password", "admin_account", account.id, account.username);
        return json({ ok: true }, 200, origin);
      }

      if (path.startsWith("/api/admin/")) {
        await adminAuth(request, env);
        if (request.method === "GET" && path === "/api/admin/overview") {
          const [providers, requests, counts] = await Promise.all([
            env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo,created_at FROM providers ORDER BY created_at DESC LIMIT 200").all(),
            env.DB.prepare(`SELECT r.*,c.name AS customer_name,c.phone AS customer_phone,
              (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) AS quote_count,
              (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count
              FROM requests r JOIN customers c ON c.id=r.customer_id ORDER BY r.created_at DESC LIMIT 200`).all(),
            env.DB.prepare(`SELECT (SELECT COUNT(*) FROM requests) AS requests,(SELECT COUNT(*) FROM providers) AS providers,
              (SELECT COUNT(*) FROM quotes) AS quotes`).first(),
          ]);
          return json({ ok: true, maxProviders: await maxProviders(env), counts,
            providers: providers.results || [],
            requests: (requests.results || []).map((r) => ({ ...publicRequest(r), customerName: r.customer_name, customerPhone: r.customer_phone, quoteCount: r.quote_count, invitedCount: r.invited_count })) }, 200, origin);
        }
        const approve = path.match(/^\/api\/admin\/providers\/([^/]+)\/approval$/);
        if (request.method === "PATCH" && approve) {
          const body = await bodyJson(request);
          const approved = body.approved ? 1 : 0;
          const result = await env.DB.prepare("UPDATE providers SET approved=?,updated_at=datetime('now') WHERE id=?").bind(approved, approve[1]).run();
          if (!result.meta?.changes) throw new HttpError(404, "المزود غير موجود");
          await logAdmin(env, approved ? "approve_provider" : "suspend_provider", "provider", approve[1]);
          return json({ ok: true }, 200, origin);
        }
        if (request.method === "PUT" && path === "/api/admin/settings") {
          const body = await bodyJson(request);
          const value = Number(body.maxProviders);
          if (![6, 12].includes(value)) throw new HttpError(400, "الحد المسموح 6 أو 12 فقط");
          await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('max_providers',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
            .bind(String(value)).run();
          await logAdmin(env, "update_max_providers", "settings", "max_providers", String(value));
          return json({ ok: true, maxProviders: value }, 200, origin);
        }
        const reinvite = path.match(/^\/api\/admin\/requests\/([^/]+)\/invite$/);
        if (request.method === "POST" && reinvite) {
          const row = await env.DB.prepare("SELECT id,category FROM requests WHERE id=? AND chosen_quote_id IS NULL").bind(reinvite[1]).first();
          if (!row) throw new HttpError(404, "الطلب غير موجود أو مغلق");
          const invited = await inviteProviders(env, row);
          await logAdmin(env, "invite_providers", "request", row.id, String(invited));
          return json({ ok: true, invited }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/demo/seed") {
          const existing = await env.DB.prepare("SELECT COUNT(*) AS n FROM providers WHERE is_demo=1").first();
          if (existing?.n) return json({ ok: true, alreadySeeded: true }, 200, origin);
          const customerId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO customers(id,name,phone,token_hash,is_demo) VALUES (?,?,?,?,1)")
            .bind(customerId, "عميل تجريبي", "0500000000", await sha256(randomToken())).run();
          const demoProviders = [
            ["ورشة تجريبية أ", "حديد"], ["مصنع تجريبي ب", "ألومنيوم"], ["ورشة تجريبية ج", "خشب"],
            ["مصنع تجريبي د", "زجاج"], ["ورشة تجريبية هـ", "ستانلس ستيل"], ["مصنع تجريبي و", "حديد"],
          ];
          const ids = [];
          for (let i = 0; i < demoProviders.length; i++) {
            const id = crypto.randomUUID(); ids.push(id);
            await env.DB.prepare("INSERT INTO providers(id,name,category,phone,district,token_hash,approved,is_demo) VALUES (?,?,?,?,?,?,1,1)")
              .bind(id, demoProviders[i][0], demoProviders[i][1], "050000000" + i, "الرياض", await sha256(randomToken())).run();
          }
          const requestId = crypto.randomUUID();
          await env.DB.prepare(`INSERT INTO requests(id,code,customer_id,request_type,category,description,dimensions,district,is_demo)
            VALUES (?,?,?,?,?,?,?,?,1)`).bind(requestId, "MP-DEMO", customerId, "تصنيع", "حديد", "باب حديد خارجي (طلب تجريبي)", "120×220 سم", "حي تجريبي، الرياض").run();
          await env.DB.batch([ids[0], ids[5]].map((id) => env.DB.prepare("INSERT INTO request_invitations(request_id,provider_id) VALUES (?,?)").bind(requestId, id)));
          await env.DB.batch([
            env.DB.prepare("INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo) VALUES (?,?,?,?,?,?,1)")
              .bind(crypto.randomUUID(), requestId, ids[0], 1850, "7 أيام", "سنة"),
            env.DB.prepare("INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo) VALUES (?,?,?,?,?,?,1)")
              .bind(crypto.randomUUID(), requestId, ids[5], 2100, "5 أيام", "سنتان"),
          ]);
          await logAdmin(env, "seed_demo", "demo", requestId);
          return json({ ok: true, seeded: true }, 201, origin);
        }
        if (request.method === "DELETE" && path === "/api/admin/demo") {
          await env.DB.batch([
            env.DB.prepare("DELETE FROM requests WHERE is_demo=1"),
            env.DB.prepare("DELETE FROM providers WHERE is_demo=1"),
            env.DB.prepare("DELETE FROM customers WHERE is_demo=1"),
          ]);
          await logAdmin(env, "delete_demo", "demo", "");
          return json({ ok: true }, 200, origin);
        }
      }
      throw new HttpError(404, "المسار غير موجود");
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      return json({ ok: false, error: status === 500 ? "حدث خطأ في الخادم" : error.message }, status, origin);
    }
  },
};
