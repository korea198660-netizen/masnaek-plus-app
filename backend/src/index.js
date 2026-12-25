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
      "referrer-policy": "no-referrer",
      "permissions-policy": "camera=(), microphone=(), geolocation=()",
      "cross-origin-resource-policy": "same-site",
    },
  });
}
function allowedOrigin(request, env) {
  const origin = request.headers.get("origin") || "";
  const allowed = new Set([env.ALLOWED_ORIGIN || DEFAULT_ORIGIN, "http://localhost:8787", "http://127.0.0.1:8787"]);
  return allowed.has(origin) ? origin : (env.ALLOWED_ORIGIN || DEFAULT_ORIGIN);
}
function assertAllowedOrigin(request, env) {
  const origin = request.headers.get("origin") || "";
  if (!origin || request.method === "GET" || request.method === "OPTIONS") return;
  const allowed = new Set([env.ALLOWED_ORIGIN || DEFAULT_ORIGIN, "http://localhost:8787", "http://127.0.0.1:8787"]);
  if (!allowed.has(origin)) throw new HttpError(403, "هالطلب جاي من موقع غير مصرح له");
}
function maskContactLeaks(value, max = 500) {
  return clean(value, max)
    .replace(/(?:\+?966|00966|0)?5\d(?:[\s-]?\d){7}/g, "[رقم مخفي]")
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[بريد مخفي]")
    .replace(/https?:\/\/\S+|www\.\S+|wa\.me\/\S+/gi, "[رابط مخفي]");
}
function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}
function requireFields(body, fields) {
  for (const field of fields) if (!clean(body[field])) throw new HttpError(400, `هالحقل مطلوب: ${field}`);
}
class HttpError extends Error {
  constructor(status, message, code = "") { super(message); this.status = status; this.code = code; }
}
async function bodyJson(request) {
  const text = await request.text();
  if (text.length > 1_200_000) throw new HttpError(413, "حجم الطلب كبير، صغّر الصورة وحاول مرة ثانية");
  try { return text ? JSON.parse(text) : {}; } catch { throw new HttpError(400, "صيغة البيانات مو صالحة"); }
}
async function assertRateLimit(env, request, action, limit, windowMinutes) {
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS rate_limits (
      id TEXT PRIMARY KEY, action TEXT NOT NULL, ip_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')))`) .run();
    const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "unknown";
    const ipHash = await sha256(ip);
    const row = await env.DB.prepare(`SELECT COUNT(*) AS n FROM rate_limits
      WHERE action=? AND ip_hash=? AND created_at >= datetime('now', ?)`)
      .bind(action, ipHash, `-${windowMinutes} minutes`).first();
    if (Number(row?.n || 0) >= limit) throw new HttpError(429, "طلبات كثيرة بوقت قصير، انتظر شوي وحاول مرة ثانية");
    await env.DB.prepare("INSERT INTO rate_limits(id,action,ip_hash) VALUES (?,?,?)")
      .bind(crypto.randomUUID(), action, ipHash).run();
  } catch (error) {
    if (error instanceof HttpError) throw error;
    /* حد المعدل حماية إضافية ولا يكسر الخدمة إذا تعذر إنشاء جدوله */
  }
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
  try { await ensureOperationsSchema(env); } catch { /* fallback selects below */ }
  const token = bearer(request);
  if (!token) throw new HttpError(401, "لازم تسجّل كعميل أولاً");
  let row;
  try {
    row = await env.DB.prepare("SELECT id,name,phone,is_demo,phone_confirmed_at,phone_confirmation_method FROM customers WHERE token_hash=?").bind(await sha256(token)).first();
  } catch {
    row = await env.DB.prepare("SELECT id,name,phone,is_demo FROM customers WHERE token_hash=?").bind(await sha256(token)).first();
    if (row) { row.phone_confirmed_at = null; row.phone_confirmation_method = null; }
  }
  if (!row) throw new HttpError(401, "جلسة العميل مو صالحة");
  return row;
}
async function providerAuth(request, env) {
  try { await ensureOperationsSchema(env); } catch { /* fallback selects below */ }
  const token = request.headers.get("x-provider-token") || "";
  if (!token || token.startsWith("masnaek-import-token-v1|")) {
    throw new HttpError(401, "جلسة المزود مو صالحة، سجّل أو تواصل مع الدعم لتفعيل حسابك المستورد");
  }
  let row;
  try {
    row = await env.DB.prepare(`SELECT id,name,category,phone,district,approved,is_demo,cr_number,portfolio_url,service_areas,verification_status,account_activated,whatsapp_opt_in,whatsapp_opted_at,whatsapp_opt_out_at,email,email_opt_in,email_opted_at,email_opt_out_at,created_at,suspended_at,suspension_reason,suspended_for_invoice_id
      FROM providers WHERE token_hash=?`).bind(await sha256(token)).first();
  } catch {
    row = await env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo FROM providers WHERE token_hash=?").bind(await sha256(token)).first();
  }
  if (!row) throw new HttpError(401, "جلسة المزود مو صالحة");
  if (row.account_activated === 0) {
    try { await env.DB.prepare("UPDATE providers SET account_activated=1 WHERE id=?").bind(row.id).run(); row.account_activated = 1; } catch {}
  }
  return row;
}
// Cloudflare Workers Web Crypto يرفض PBKDF2 بأكثر من 100000 تكرار ويرمي
// NotSupportedError في الإنتاج، بينما Node المحلي يقبله. لا ترفع هالرقم.
const ADMIN_PASSWORD_ITERATIONS = 100000;
const ADMIN_PASSWORD_MAX_ITERATIONS = 100000;
const ADMIN_SESSION_HOURS = 12;
const ADMIN_PERMISSIONS = new Set(["providers", "requests", "invoices", "support", "settings", "ads", "maintenance"]);
const ADMIN_PERMISSION_LABELS = {
  providers: "المزودون والاعتماد والتوثيق",
  requests: "الطلبات وإعادة الدعوة",
  invoices: "الفواتير والعمولات",
  support: "تذاكر الدعم",
  settings: "إعدادات التشغيل والأسعار الإرشادية",
  ads: "الإعلانات والمزود المميز ورعاية التخصص",
  maintenance: "الصيانة والعقود ورسوم الزيارة وقطع الغيار",
};
function parseAdminPermissions(value) {
  try {
    const parsed = typeof value === "string" ? JSON.parse(value || "[]") : value;
    if (!Array.isArray(parsed)) return [];
    if (parsed.includes("*")) return ["*"];
    return [...new Set(parsed.filter((item) => ADMIN_PERMISSIONS.has(item)))];
  } catch { return []; }
}
function validateAdminPermissions(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new HttpError(400, "صلاحيات الأدمن لازم تكون قائمة واضحة");
  const invalid = value.filter((item) => !ADMIN_PERMISSIONS.has(item));
  if (invalid.length) throw new HttpError(400, "فيه صلاحية غير معروفة، اختر من الصلاحيات المعروضة بس");
  return [...new Set(value)];
}
function isOwner(account) { return account?.role === "owner"; }
function hasAdminPermission(account, permission) {
  return isOwner(account) || parseAdminPermissions(account?.permissions).includes(permission);
}
function requireOwner(account) {
  if (!isOwner(account)) throw new HttpError(403, "هالإجراء للمالك الرئيسي بس، وما يقدر أي أدمن إضافي ينفذه");
}
function requireAdminPermission(account, permission) {
  if (!hasAdminPermission(account, permission)) {
    throw new HttpError(403, `ما عندك صلاحية ${ADMIN_PERMISSION_LABELS[permission] || permission}`);
  }
}
function publicAdminAccount(account) {
  if (!account) return null;
  return {
    id: account.id, username: account.username, role: account.role || "admin",
    permissions: isOwner(account) ? ["*"] : parseAdminPermissions(account.permissions),
    active: !!account.active, mustChangePassword: !!account.must_change_password,
    lastLoginAt: account.last_login_at || null, createdAt: account.created_at || null,
    createdBy: account.created_by || null,
  };
}
let adminSchemaReady = null;
async function ensureAdminSchema(env) {
  if (adminSchemaReady) return adminSchemaReady;
  adminSchemaReady = (async () => {
    const accountCols = await env.DB.prepare("PRAGMA table_info(admin_accounts)").all();
    const names = new Set((accountCols.results || []).map((row) => row.name));
    if (!names.size) throw new HttpError(503, "جداول حساب الإدارة مو جاهزة بقاعدة البيانات");
    const additions = [
      ["role", "ALTER TABLE admin_accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('owner','admin'))"],
      ["permissions", "ALTER TABLE admin_accounts ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]'"],
      ["must_change_password", "ALTER TABLE admin_accounts ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0,1))"],
      ["created_by", "ALTER TABLE admin_accounts ADD COLUMN created_by TEXT"],
    ];
    for (const [name, sql] of additions) if (!names.has(name)) await env.DB.prepare(sql).run();
    try {
      const actionCols = await env.DB.prepare("PRAGMA table_info(admin_actions)").all();
      const actionNames = new Set((actionCols.results || []).map((row) => row.name));
      if (actionNames.size && !actionNames.has("actor_id")) await env.DB.prepare("ALTER TABLE admin_actions ADD COLUMN actor_id TEXT").run();
      if (actionNames.size && !actionNames.has("actor_username")) await env.DB.prepare("ALTER TABLE admin_actions ADD COLUMN actor_username TEXT").run();
    } catch { /* سجل التدقيق القديم ما يوقف الدخول */ }
    await env.DB.prepare(`UPDATE admin_accounts SET role='owner',permissions='["*"]',must_change_password=0
      WHERE id=(SELECT id FROM admin_accounts ORDER BY created_at ASC,id ASC LIMIT 1)
        AND NOT EXISTS (SELECT 1 FROM admin_accounts WHERE role='owner')`).run();
    const triggers = [
      `CREATE TRIGGER IF NOT EXISTS trg_admin_owner_no_delete BEFORE DELETE ON admin_accounts
       WHEN OLD.role='owner' BEGIN SELECT RAISE(ABORT,'owner account cannot be deleted'); END`,
      `CREATE TRIGGER IF NOT EXISTS trg_admin_owner_no_demote_or_disable BEFORE UPDATE OF role,active ON admin_accounts
       WHEN OLD.role='owner' AND (NEW.role<>'owner' OR NEW.active<>1)
       BEGIN SELECT RAISE(ABORT,'owner account cannot be demoted or disabled'); END`,
      `CREATE TRIGGER IF NOT EXISTS trg_admin_last_owner_no_delete BEFORE DELETE ON admin_accounts
       WHEN OLD.role='owner' AND (SELECT COUNT(*) FROM admin_accounts WHERE role='owner' AND active=1)<=1
       BEGIN SELECT RAISE(ABORT,'last owner cannot be deleted'); END`,
    ];
    for (const sql of triggers) await env.DB.prepare(sql).run();
  })().catch((error) => { adminSchemaReady = null; throw error; });
  return adminSchemaReady;
}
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
  // Keep one extra character so overlong names are rejected instead of silently truncated.
  return clean(value, 81).toLowerCase();
}
function isValidAdminUsername(username) {
  if (username.length < 3 || username.length > 80 || username.includes("..")) return false;
  if (!username.includes("@")) {
    return /^[a-z0-9][a-z0-9._-]{1,78}[a-z0-9]$/.test(username);
  }
  const parts = username.split("@");
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  const validLocal = /^[a-z0-9]$/.test(local) || /^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$/.test(local);
  const validDomain = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
  return validLocal && validDomain;
}
function validateAdminCredentials(username, password) {
  if (!isValidAdminUsername(username)) {
    throw new HttpError(400, "اسم حساب الإدارة لازم يكون من 3 إلى 80 حرف إنجليزي أو رقم أو . _ - @، وبدون مسافات");
  }
  if (String(password || "").length < 12 || String(password || "").length > 200) {
    throw new HttpError(400, "كلمة سر الإدارة لازم تكون 12 حرف على الأقل");
  }
}
async function hashAdminPassword(password, saltHex = bytesToHex(crypto.getRandomValues(new Uint8Array(16))), iterations = ADMIN_PASSWORD_ITERATIONS) {
  const safeIterations = Number(iterations);
  if (!Number.isInteger(safeIterations) || safeIterations < 50000 || safeIterations > ADMIN_PASSWORD_MAX_ITERATIONS) {
    const error = new Error("Admin password PBKDF2 iterations are outside the Cloudflare Workers supported range");
    error.code = "ADMIN_PASSWORD_HASH_UNSUPPORTED";
    throw error;
  }
  iterations = safeIterations;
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
  if (Number(account.password_iterations) > ADMIN_PASSWORD_MAX_ITERATIONS) return false;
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
  await ensureAdminSchema(env);
  const row = await env.DB.prepare(`
    SELECT s.id AS session_id,s.expires_at,a.id,a.username,a.username_norm,a.active,
           a.role,a.permissions,a.must_change_password,a.last_login_at,a.created_at,a.created_by
    FROM admin_sessions s JOIN admin_accounts a ON a.id=s.admin_id
    WHERE s.token_hash=? AND s.revoked_at IS NULL AND a.active=1`)
    .bind(await sha256(token)).first();
  if (!row || Date.parse(row.expires_at) <= Date.now()) return null;
  await env.DB.prepare("UPDATE admin_sessions SET last_seen_at=datetime('now') WHERE id=?").bind(row.session_id).run();
  return row;
}
async function adminAuth(request, env, { allowMustChangePassword = false } = {}) {
  // رمز الإعداد/الاسترداد ما يعطي جلسة إدارة يومية ولا صلاحيات حذف؛
  // استخدامه محصور بإنشاء المالك أول مرة واسترداد كلمة سر المالك واستيراد المزودين.
  let session = null;
  try { session = await adminSessionAuth(request, env); } catch { session = null; }
  if (!session) throw new HttpError(401, "لازم تسجّل دخولك للإدارة باسم الحساب وكلمة السر");
  if (session.must_change_password && !allowMustChangePassword) {
    throw new HttpError(403, "غيّر كلمة السر المؤقتة أولاً، وبعدها تقدر تستخدم صلاحياتك");
  }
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
  if (Number(row?.n || 0) >= 5) throw new HttpError(429, "محاولات الدخول كثيرة، انتظر 15 دقيقة وحاول مرة ثانية");
}
async function maxProviders(env) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key='max_providers'").first();
  const value = Number(row?.value || 12);
  return value === 6 ? 6 : 12;
}
async function inviteProviders(env, requestRow, invitationKind = "initial") {
  // إجمالي المدعوين للطلب (أولي + بدلاء + يدوي) لا يتجاوز maxProviders أبداً.
  // لا يُدعى إلا معتمد ومفعّل الحساب وغير موقوف؛ المستورد غير المعتمد/غير
  // المفعّل مستبعد دائماً ولا يُعتمد أو يُراسل من هنا.
  try { await ensureOperationsSchema(env); } catch { /* الاستعلامات الاحتياطية تحت */ }
  const limit = await maxProviders(env);
  const existing = await env.DB.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=?")
    .bind(requestRow.id).first();
  const remaining = Math.max(0, limit - Number(existing?.n || 0));
  if (!remaining) return [];
  const kind = ["initial", "replacement", "manual"].includes(invitationKind) ? invitationKind : "initial";
  let providers;
  try {
    providers = await env.DB.prepare(
      `SELECT p.id FROM providers p WHERE p.approved=1 AND p.category=? AND p.is_demo=?
        AND COALESCE(p.account_activated,1)=1 AND p.suspended_at IS NULL
        AND p.id NOT IN (SELECT provider_id FROM request_invitations WHERE request_id=?)
       ORDER BY (SELECT COUNT(*) FROM request_invitations i WHERE i.provider_id=p.id) ASC, p.created_at ASC LIMIT ?`
    ).bind(requestRow.category, requestRow.is_demo ? 1 : 0, requestRow.id, remaining).all();
  } catch {
    providers = await env.DB.prepare(
      `SELECT id FROM providers WHERE approved=1 AND category=? AND is_demo=?
        AND id NOT IN (SELECT provider_id FROM request_invitations WHERE request_id=?)
       ORDER BY created_at ASC LIMIT ?`
    ).bind(requestRow.category, requestRow.is_demo ? 1 : 0, requestRow.id, remaining).all();
  }
  const candidates = providers.results || [];
  if (!candidates.length) return [];
  let results;
  try {
    // حارس الحد داخل الإدخال نفسه حتى لا يتجاوزه إدخال متزامن.
    results = await env.DB.batch(candidates.map((p) =>
      env.DB.prepare(`INSERT OR IGNORE INTO request_invitations(request_id,provider_id,invitation_kind)
        SELECT ?,?,? WHERE (SELECT COUNT(*) FROM request_invitations WHERE request_id=?) < ?`)
        .bind(requestRow.id, p.id, kind, requestRow.id, limit)));
  } catch {
    results = await env.DB.batch(candidates.map((p) =>
      env.DB.prepare(`INSERT OR IGNORE INTO request_invitations(request_id,provider_id)
        SELECT ?,? WHERE (SELECT COUNT(*) FROM request_invitations WHERE request_id=?) < ?`)
        .bind(requestRow.id, p.id, requestRow.id, limit)));
  }
  return candidates.filter((_, index) => Number(results[index]?.meta?.changes || 0) > 0).map((p) => p.id);
}
async function logAdmin(env, action, entityType = "", entityId = "", details = "", actor = null) {
  try {
    await ensureAdminSchema(env);
    await env.DB.prepare(`INSERT INTO admin_actions(id,action,entity_type,entity_id,details,actor_id,actor_username)
      VALUES (?,?,?,?,?,?,?)`)
      .bind(crypto.randomUUID(), action, entityType, entityId, clean(details, 500),
        actor?.id || null, actor?.username || null).run();
  } catch {
    try {
      await env.DB.prepare("INSERT INTO admin_actions(id,action,entity_type,entity_id,details) VALUES (?,?,?,?,?)")
        .bind(crypto.randomUUID(), action, entityType, entityId, clean(details, 500)).run();
    } catch { /* سجل التدقيق ما يكسر العملية الأساسية */ }
  }
}
async function notify(env, recipientType, recipientId, eventType, title, body = "", requestId = null) {
  try {
    await env.DB.prepare(`INSERT INTO notifications(id,recipient_type,recipient_id,event_type,title,body,request_id)
      VALUES (?,?,?,?,?,?,?)`).bind(crypto.randomUUID(), recipientType, recipientId || "", eventType, clean(title, 200), clean(body, 500), requestId).run();
  } catch { /* جداول الإشعارات تحتاج migration 0003؛ لا نكسر المسار الأساسي قبلها */ }
}
async function logEvent(env, eventType, entityType = "", entityId = "", details = "") {
  try {
    await env.DB.prepare("INSERT INTO app_events(id,event_type,entity_type,entity_id,details) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), eventType, entityType, entityId, clean(details, 500)).run();
  } catch { /* قبل migration 0003 */ }
}

const WHATSAPP_TEMPLATE_TEXT = "السلام عليكم، وصلك طلب جديد في مصنعك بلس. رقم الطلب {{1}}، النوع والتخصص {{2}}، الحي {{3}}. افتح التطبيق وسعّر من هنا: {{4}} بيانات العميل ما تظهر إلا بعد اختيار عرضك. لإيقاف إشعارات واتساب رد بكلمة إيقاف.";
let whatsappSchemaReady = false;
async function ensureWhatsAppSchema(env) {
  if (whatsappSchemaReady) return;
  const alters = [
    "ALTER TABLE providers ADD COLUMN whatsapp_opt_in INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE providers ADD COLUMN whatsapp_opted_at TEXT",
    "ALTER TABLE providers ADD COLUMN whatsapp_opt_out_at TEXT",
  ];
  for (const sql of alters) { try { await env.DB.prepare(sql).run(); } catch { /* موجودة من migration 0008 */ } }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS whatsapp_deliveries (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL DEFAULT 'new_request',
    status TEXT NOT NULL DEFAULT 'waiting_config',
    attempts INTEGER NOT NULL DEFAULT 0,
    template_name TEXT NOT NULL DEFAULT '',
    template_language TEXT NOT NULL DEFAULT 'ar',
    provider_message_id TEXT,
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    next_retry_at TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(request_id, provider_id, event_type)
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_whatsapp_deliveries_status_retry ON whatsapp_deliveries(status,next_retry_at,created_at)").run();
  whatsappSchemaReady = true;
}
async function whatsappSettings(env) {
  const [enabled, templateName, templateLanguage] = await Promise.all([
    settingValue(env, "whatsapp_enabled", "1"),
    settingValue(env, "whatsapp_template_name", "masnaek_new_request_ar"),
    settingValue(env, "whatsapp_template_language", "ar"),
  ]);
  const accessTokenConfigured = !!clean(env.WHATSAPP_ACCESS_TOKEN || "", 500);
  const phoneNumberIdConfigured = !!clean(env.WHATSAPP_PHONE_NUMBER_ID || "", 100);
  const webhookVerifyConfigured = !!clean(env.WHATSAPP_WEBHOOK_VERIFY_TOKEN || "", 200);
  const appSecretConfigured = !!clean(env.WHATSAPP_APP_SECRET || "", 300);
  const configured = accessTokenConfigured && phoneNumberIdConfigured && !!clean(templateName, 100);
  return {
    enabled: enabled !== "0",
    configured,
    status: enabled === "0" ? "disabled" : configured ? "ready" : "waiting_config",
    templateName: clean(templateName, 100),
    templateLanguage: clean(templateLanguage, 20) || "ar",
    templateText: WHATSAPP_TEMPLATE_TEXT,
    accessTokenConfigured,
    phoneNumberIdConfigured,
    webhookVerifyConfigured,
    appSecretConfigured,
    appUrl: clean(env.WHATSAPP_APP_URL || "https://korea198660-netizen.github.io/masnaek-plus-app/", 300),
    note: configured
      ? "واتساب التلقائي مربوط من أسرار Cloudflare. الإرسال للمزودين الموافقين بس، وبدون رقم العميل قبل الاختيار."
      : "بانتظار الربط: يحتاج Meta Business ورقم واتساب رسمي وقالب معتمد، ثم أسرار Cloudflare. إشعارات التطبيق وزر واتساب اليدوي شغالين كبديل.",
  };
}
function whatsappRecipient(phone) {
  const normalized = normalizeSaudiPhone(phone);
  return normalized ? "966" + normalized.slice(1) : "";
}
async function queueWhatsAppForInvited(env, requestRow, providerIds) {
  const summary = { queued: 0, waitingConfig: 0, skippedNoOptIn: 0, sent: 0, failed: 0 };
  if (!providerIds?.length) return summary;
  try {
    await ensureWhatsAppSchema(env);
    const settings = await whatsappSettings(env);
    for (const providerId of providerIds.slice(0, 12)) {
      const provider = await env.DB.prepare("SELECT id,phone,whatsapp_opt_in FROM providers WHERE id=?").bind(providerId).first();
      if (!provider?.whatsapp_opt_in) { summary.skippedNoOptIn++; continue; }
      const status = !settings.enabled ? "skipped" : settings.configured ? "pending" : "waiting_config";
      const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO whatsapp_deliveries
        (id,request_id,provider_id,event_type,status,template_name,template_language,error_message)
        VALUES (?,?,?,?,?,?,?,?)`).bind(crypto.randomUUID(), requestRow.id, providerId, "new_request", status,
          settings.templateName, settings.templateLanguage,
          status === "waiting_config" ? "بانتظار ربط Meta Business والرقم والقالب المعتمد" : status === "skipped" ? "واتساب التلقائي موقوف من الإدارة" : "").run();
      if (inserted.meta?.changes) {
        summary.queued++;
        if (status === "waiting_config") summary.waitingConfig++;
      }
    }
    if (settings.enabled && settings.configured) {
      const processed = await processWhatsAppDeliveries(env, 12);
      summary.sent = processed.sent; summary.failed = processed.failed;
    }
  } catch (e) {
    await logEvent(env, "whatsapp_queue_error", "request", requestRow.id, clean(e?.message || "queue error", 300));
  }
  return summary;
}
async function sendWhatsAppTemplate(env, settings, delivery) {
  const to = whatsappRecipient(delivery.provider_phone);
  if (!to) throw Object.assign(new Error("رقم جوال المزود مو صالح لواتساب"), { code: "invalid_phone", permanent: true });
  const version = clean(env.WHATSAPP_GRAPH_VERSION || "v23.0", 20);
  const response = await fetch(`https://graph.facebook.com/${version}/${encodeURIComponent(clean(env.WHATSAPP_PHONE_NUMBER_ID, 100))}/messages`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.WHATSAPP_ACCESS_TOKEN}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      recipient_type: "individual",
      to,
      type: "template",
      template: {
        name: settings.templateName,
        language: { code: settings.templateLanguage },
        components: [{
          type: "body",
          parameters: [
            { type: "text", text: clean(delivery.code, 40) },
            { type: "text", text: clean(`${delivery.request_type} ${delivery.category}`, 80) },
            { type: "text", text: clean(delivery.district || "الرياض", 80) },
            { type: "text", text: settings.appUrl },
          ],
        }],
      },
    }),
  });
  let data = {};
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) {
    const metaError = data?.error || {};
    const error = new Error(clean(metaError.message || `WhatsApp HTTP ${response.status}`, 300));
    error.code = String(metaError.code || response.status);
    error.permanent = [400, 401, 403].includes(response.status) && ![130429, 131056, 133016].includes(Number(metaError.code));
    throw error;
  }
  return clean(data?.messages?.[0]?.id || "", 200);
}
async function processWhatsAppDeliveries(env, limit = 25) {
  await ensureWhatsAppSchema(env);
  const settings = await whatsappSettings(env);
  const result = { processed: 0, sent: 0, failed: 0, waitingConfig: 0, skipped: 0 };
  if (!settings.enabled) {
    const waiting = await env.DB.prepare("SELECT COUNT(*) AS n FROM whatsapp_deliveries WHERE status IN ('waiting_config','pending','failed')").first();
    result.skipped = Number(waiting?.n || 0);
    return result;
  }
  if (!settings.configured) {
    await env.DB.prepare(`UPDATE whatsapp_deliveries SET status='waiting_config',
      error_message='بانتظار ربط Meta Business والرقم والقالب المعتمد',updated_at=datetime('now')
      WHERE status IN ('pending','failed')`).run();
    const waiting = await env.DB.prepare("SELECT COUNT(*) AS n FROM whatsapp_deliveries WHERE status='waiting_config'").first();
    result.waitingConfig = Number(waiting?.n || 0);
    return result;
  }
  const rows = await env.DB.prepare(`SELECT d.*,p.phone AS provider_phone,p.whatsapp_opt_in,
      r.code,r.request_type,r.category,r.district,r.status AS request_status,r.chosen_quote_id
    FROM whatsapp_deliveries d
    JOIN providers p ON p.id=d.provider_id
    JOIN requests r ON r.id=d.request_id
    WHERE d.status IN ('waiting_config','pending','failed')
      AND d.attempts<3
      AND (d.next_retry_at IS NULL OR d.next_retry_at<=datetime('now'))
    ORDER BY d.created_at ASC LIMIT ?`).bind(Math.min(50, Math.max(1, limit))).all();
  for (const delivery of rows.results || []) {
    if (!delivery.whatsapp_opt_in || delivery.request_status !== "بانتظار العروض" || delivery.chosen_quote_id) {
      await env.DB.prepare(`UPDATE whatsapp_deliveries SET status='skipped',error_message=?,updated_at=datetime('now') WHERE id=?`)
        .bind(!delivery.whatsapp_opt_in ? "المزود أوقف إشعارات واتساب" : "الطلب ما عاد بانتظار العروض", delivery.id).run();
      result.skipped++;
      continue;
    }
    const claim = await env.DB.prepare(`UPDATE whatsapp_deliveries
      SET status='sending',attempts=attempts+1,template_name=?,template_language=?,updated_at=datetime('now')
      WHERE id=? AND status IN ('waiting_config','pending','failed')`)
      .bind(settings.templateName, settings.templateLanguage, delivery.id).run();
    if (!claim.meta?.changes) continue;
    result.processed++;
    try {
      const messageId = await sendWhatsAppTemplate(env, settings, delivery);
      await env.DB.prepare(`UPDATE whatsapp_deliveries SET status='sent',provider_message_id=?,
        error_code='',error_message='',next_retry_at=NULL,sent_at=datetime('now'),updated_at=datetime('now') WHERE id=?`)
        .bind(messageId || null, delivery.id).run();
      result.sent++;
    } catch (e) {
      const attempts = Number(delivery.attempts || 0) + 1;
      const retryMinutes = attempts >= 3 || e.permanent ? null : attempts === 1 ? 5 : 30;
      await env.DB.prepare(`UPDATE whatsapp_deliveries SET status='failed',error_code=?,error_message=?,
        next_retry_at=CASE WHEN ? IS NULL THEN NULL ELSE datetime('now','+' || ? || ' minutes') END,
        updated_at=datetime('now') WHERE id=?`)
        .bind(clean(e.code || "send_failed", 40), clean(e.message || "فشل إرسال واتساب", 300),
          retryMinutes, retryMinutes, delivery.id).run();
      result.failed++;
    }
  }
  return result;
}
function publicWhatsAppDelivery(d) {
  return { id: d.id, requestId: d.request_id, requestCode: d.request_code || "", providerId: d.provider_id,
    providerName: d.provider_name || "", category: d.category || "", status: d.status, attempts: d.attempts,
    templateName: d.template_name, templateLanguage: d.template_language,
    providerMessageId: d.provider_message_id || "", errorCode: d.error_code || "",
    errorMessage: d.error_message || "", nextRetryAt: d.next_retry_at, sentAt: d.sent_at,
    createdAt: d.created_at, updatedAt: d.updated_at };
}
async function whatsappAdminData(env) {
  await ensureWhatsAppSchema(env);
  const [settings, counts, deliveries, optIn] = await Promise.all([
    whatsappSettings(env),
    env.DB.prepare(`SELECT
      (SELECT COUNT(*) FROM whatsapp_deliveries WHERE status='waiting_config') AS waiting_config,
      (SELECT COUNT(*) FROM whatsapp_deliveries WHERE status='pending') AS pending,
      (SELECT COUNT(*) FROM whatsapp_deliveries WHERE status IN ('sent','delivered','read')) AS sent,
      (SELECT COUNT(*) FROM whatsapp_deliveries WHERE status='failed') AS failed,
      (SELECT COUNT(*) FROM whatsapp_deliveries WHERE status='skipped') AS skipped`).first(),
    env.DB.prepare(`SELECT d.*,r.code AS request_code,r.category,p.name AS provider_name
      FROM whatsapp_deliveries d JOIN requests r ON r.id=d.request_id JOIN providers p ON p.id=d.provider_id
      ORDER BY d.created_at DESC LIMIT 100`).all(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM providers WHERE whatsapp_opt_in=1 AND approved=1 AND is_demo=0").first(),
  ]);
  return { settings, counts, optInProviders: Number(optIn?.n || 0),
    deliveries: (deliveries.results || []).map(publicWhatsAppDelivery) };
}
async function verifyWhatsAppSignature(env, request, rawBody) {
  const secret = clean(env.WHATSAPP_APP_SECRET || "", 300);
  if (!secret) return true;
  const signature = request.headers.get("x-hub-signature-256") || "";
  if (!signature.startsWith("sha256=")) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(rawBody));
  const expected = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return timingSafeEqual(signature.slice(7), expected);
}

let emailSchemaReady = false;
async function ensureEmailSchema(env) {
  if (emailSchemaReady) return;
  const alters = [
    "ALTER TABLE providers ADD COLUMN email TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE providers ADD COLUMN email_opt_in INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE providers ADD COLUMN email_opted_at TEXT",
    "ALTER TABLE providers ADD COLUMN email_opt_out_at TEXT",
  ];
  for (const sql of alters) { try { await env.DB.prepare(sql).run(); } catch { /* موجودة من migration 0009 */ } }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS email_deliveries (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL DEFAULT 'new_request',
    status TEXT NOT NULL DEFAULT 'waiting_config',
    attempts INTEGER NOT NULL DEFAULT 0,
    provider_message_id TEXT,
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    next_retry_at TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(request_id, provider_id, event_type)
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_email_deliveries_status_retry ON email_deliveries(status,next_retry_at,created_at)").run();
  emailSchemaReady = true;
}
function validEmail(value) {
  const email = clean(value, 254).toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) ? email : "";
}
async function emailSettings(env) {
  const enabled = await settingValue(env, "email_notifications_enabled", "1");
  const apiKeyConfigured = !!clean(env.RESEND_API_KEY || "", 300);
  const fromConfigured = !!clean(env.EMAIL_FROM || "", 254);
  const configured = apiKeyConfigured && fromConfigured;
  return {
    enabled: enabled !== "0",
    configured,
    status: enabled === "0" ? "disabled" : configured ? "ready" : "waiting_config",
    provider: "Resend",
    apiKeyConfigured,
    fromConfigured,
    from: fromConfigured ? clean(env.EMAIL_FROM, 254) : "",
    replyToConfigured: !!clean(env.EMAIL_REPLY_TO || "", 254),
    appUrl: clean(env.WHATSAPP_APP_URL || "https://korea198660-netizen.github.io/masnaek-plus-app/", 300),
    note: configured
      ? "إشعارات الإيميل مربوطة عبر Resend من أسرار Cloudflare. الإرسال للمزودين الموافقين وببريد مسجل بس، وبدون رقم العميل قبل الاختيار."
      : "بانتظار الربط: يحتاج حساب Resend ودومين مرسل موثق، ثم سر RESEND_API_KEY ومتغير EMAIL_FROM في Cloudflare. إشعارات التطبيق وواتساب اليدوي شغالين كبديل.",
  };
}
async function emailUnsubscribeSignature(env, providerId) {
  const secret = clean(env.EMAIL_UNSUBSCRIBE_SECRET || env.ADMIN_TOKEN || "", 500);
  if (!secret) return "";
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("email-unsubscribe:" + providerId));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function queueEmailForInvited(env, requestRow, providerIds) {
  const summary = { queued: 0, waitingConfig: 0, skippedNoOptIn: 0, sent: 0, failed: 0 };
  if (!providerIds?.length) return summary;
  try {
    await ensureEmailSchema(env);
    const settings = await emailSettings(env);
    for (const providerId of providerIds.slice(0, 12)) {
      const provider = await env.DB.prepare("SELECT id,email,email_opt_in FROM providers WHERE id=?").bind(providerId).first();
      if (!provider?.email_opt_in || !validEmail(provider.email)) { summary.skippedNoOptIn++; continue; }
      const status = !settings.enabled ? "skipped" : settings.configured ? "pending" : "waiting_config";
      const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO email_deliveries
        (id,request_id,provider_id,event_type,status,error_message) VALUES (?,?,?,?,?,?)`)
        .bind(crypto.randomUUID(), requestRow.id, providerId, "new_request", status,
          status === "waiting_config" ? "بانتظار ربط Resend والدومين المرسل الموثق" : status === "skipped" ? "إشعارات الإيميل موقوفة من الإدارة" : "").run();
      if (inserted.meta?.changes) {
        summary.queued++;
        if (status === "waiting_config") summary.waitingConfig++;
      }
    }
    if (settings.enabled && settings.configured) {
      const processed = await processEmailDeliveries(env, 12);
      summary.sent = processed.sent; summary.failed = processed.failed;
    }
  } catch (e) {
    await logEvent(env, "email_queue_error", "request", requestRow.id, clean(e?.message || "queue error", 300));
  }
  return summary;
}
function escapeEmailHtml(value) {
  return clean(value, 500).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
async function sendProviderEmail(env, settings, delivery) {
  const to = validEmail(delivery.provider_email);
  if (!to) throw Object.assign(new Error("بريد المزود مو صالح"), { code: "invalid_email", permanent: true });
  const apiBase = clean(env.MASNAEK_API_BASE || "https://masnaek-plus-api.korea198660.workers.dev", 300).replace(/\/$/, "");
  const signature = await emailUnsubscribeSignature(env, delivery.provider_id);
  const unsubscribeUrl = signature ? `${apiBase}/api/email/unsubscribe?provider=${encodeURIComponent(delivery.provider_id)}&sig=${signature}` : settings.appUrl;
  const subject = `طلب جديد في مصنعك بلس — ${clean(delivery.code, 40)}`;
  const text = [
    "السلام عليكم،",
    "",
    "وصلك طلب جديد مناسب لتخصصك في مصنعك بلس.",
    `رقم الطلب: ${clean(delivery.code, 40)}`,
    `النوع والتخصص: ${clean(delivery.request_type, 40)} ${clean(delivery.category, 40)}`,
    `الحي: ${clean(delivery.district || "الرياض", 80)}`,
    "",
    `افتح التطبيق وسعّر من هنا: ${settings.appUrl}`,
    "",
    "بيانات العميل ورقمه ما تظهر إلا بعد ما يختار عرضك.",
    `لإيقاف إشعارات الإيميل: ${unsubscribeUrl}`,
    "",
    "مصنعك بلس",
  ].join("\n");
  const html = `<div dir="rtl" lang="ar" style="font-family:Arial,sans-serif;line-height:1.8;color:#17231d">
    <h2>وصلك طلب جديد في مصنعك بلس</h2>
    <p>السلام عليكم، وصلك طلب جديد مناسب لتخصصك.</p>
    <p><b>رقم الطلب:</b> ${escapeEmailHtml(delivery.code)}<br>
    <b>النوع والتخصص:</b> ${escapeEmailHtml(delivery.request_type)} ${escapeEmailHtml(delivery.category)}<br>
    <b>الحي:</b> ${escapeEmailHtml(delivery.district || "الرياض")}</p>
    <p><a href="${escapeEmailHtml(settings.appUrl)}" style="display:inline-block;background:#14532d;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none">افتح التطبيق وسعّر الحين</a></p>
    <p>بيانات العميل ورقمه ما تظهر إلا بعد ما يختار عرضك.</p>
    <p style="color:#667"><a href="${escapeEmailHtml(unsubscribeUrl)}">إيقاف إشعارات الإيميل</a></p>
  </div>`;
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.RESEND_API_KEY}`,
      "content-type": "application/json",
      "user-agent": "masnaek-plus-worker/1.0",
      "idempotency-key": `masnaek-new-request-${delivery.id}`,
    },
    body: JSON.stringify({
      from: settings.from,
      to: [to],
      subject,
      text,
      html,
      ...(validEmail(env.EMAIL_REPLY_TO || "") ? { reply_to: validEmail(env.EMAIL_REPLY_TO) } : {}),
      headers: { "List-Unsubscribe": `<${unsubscribeUrl}>` },
      tags: [{ name: "event", value: "new_request" }, { name: "platform", value: "masnaek_plus" }],
    }),
  });
  let data = {};
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) {
    const error = new Error(clean(data?.message || data?.error?.message || `Resend HTTP ${response.status}`, 300));
    error.code = clean(data?.name || data?.error?.name || String(response.status), 60);
    error.permanent = [400, 401, 403, 404, 422].includes(response.status);
    throw error;
  }
  return clean(data?.id || "", 200);
}
async function processEmailDeliveries(env, limit = 25) {
  await ensureEmailSchema(env);
  const settings = await emailSettings(env);
  const result = { processed: 0, sent: 0, failed: 0, waitingConfig: 0, skipped: 0 };
  if (!settings.enabled) {
    const waiting = await env.DB.prepare("SELECT COUNT(*) AS n FROM email_deliveries WHERE status IN ('waiting_config','pending','failed')").first();
    result.skipped = Number(waiting?.n || 0);
    return result;
  }
  if (!settings.configured) {
    await env.DB.prepare(`UPDATE email_deliveries SET status='waiting_config',
      error_message='بانتظار ربط Resend والدومين المرسل الموثق',updated_at=datetime('now')
      WHERE status IN ('pending','failed')`).run();
    const waiting = await env.DB.prepare("SELECT COUNT(*) AS n FROM email_deliveries WHERE status='waiting_config'").first();
    result.waitingConfig = Number(waiting?.n || 0);
    return result;
  }
  const rows = await env.DB.prepare(`SELECT d.*,p.email AS provider_email,p.email_opt_in,
      r.code,r.request_type,r.category,r.district,r.status AS request_status,r.chosen_quote_id
    FROM email_deliveries d
    JOIN providers p ON p.id=d.provider_id
    JOIN requests r ON r.id=d.request_id
    WHERE d.status IN ('waiting_config','pending','failed')
      AND d.attempts<3
      AND (d.next_retry_at IS NULL OR d.next_retry_at<=datetime('now'))
    ORDER BY d.created_at ASC LIMIT ?`).bind(Math.min(50, Math.max(1, limit))).all();
  for (const delivery of rows.results || []) {
    if (!delivery.email_opt_in || !validEmail(delivery.provider_email) || delivery.request_status !== "بانتظار العروض" || delivery.chosen_quote_id) {
      await env.DB.prepare(`UPDATE email_deliveries SET status='skipped',error_message=?,updated_at=datetime('now') WHERE id=?`)
        .bind(!delivery.email_opt_in ? "المزود أوقف إشعارات الإيميل" : !validEmail(delivery.provider_email) ? "بريد المزود غير مسجل أو غير صالح" : "الطلب ما عاد بانتظار العروض", delivery.id).run();
      result.skipped++;
      continue;
    }
    const claim = await env.DB.prepare(`UPDATE email_deliveries
      SET status='sending',attempts=attempts+1,updated_at=datetime('now')
      WHERE id=? AND status IN ('waiting_config','pending','failed')`).bind(delivery.id).run();
    if (!claim.meta?.changes) continue;
    result.processed++;
    try {
      const messageId = await sendProviderEmail(env, settings, delivery);
      await env.DB.prepare(`UPDATE email_deliveries SET status='sent',provider_message_id=?,
        error_code='',error_message='',next_retry_at=NULL,sent_at=datetime('now'),updated_at=datetime('now') WHERE id=?`)
        .bind(messageId || null, delivery.id).run();
      result.sent++;
    } catch (e) {
      const attempts = Number(delivery.attempts || 0) + 1;
      const retryMinutes = attempts >= 3 || e.permanent ? null : attempts === 1 ? 5 : 30;
      await env.DB.prepare(`UPDATE email_deliveries SET status='failed',error_code=?,error_message=?,
        next_retry_at=CASE WHEN ? IS NULL THEN NULL ELSE datetime('now','+' || ? || ' minutes') END,
        updated_at=datetime('now') WHERE id=?`)
        .bind(clean(e.code || "send_failed", 60), clean(e.message || "فشل إرسال الإيميل", 300),
          retryMinutes, retryMinutes, delivery.id).run();
      result.failed++;
    }
  }
  return result;
}
function publicEmailDelivery(d) {
  return { id: d.id, requestId: d.request_id, requestCode: d.request_code || "", providerId: d.provider_id,
    providerName: d.provider_name || "", category: d.category || "", status: d.status, attempts: d.attempts,
    providerMessageId: d.provider_message_id || "", errorCode: d.error_code || "",
    errorMessage: d.error_message || "", nextRetryAt: d.next_retry_at, sentAt: d.sent_at,
    createdAt: d.created_at, updatedAt: d.updated_at };
}
async function emailAdminData(env) {
  await ensureEmailSchema(env);
  const [settings, counts, deliveries, optIn] = await Promise.all([
    emailSettings(env),
    env.DB.prepare(`SELECT
      (SELECT COUNT(*) FROM email_deliveries WHERE status='waiting_config') AS waiting_config,
      (SELECT COUNT(*) FROM email_deliveries WHERE status='pending') AS pending,
      (SELECT COUNT(*) FROM email_deliveries WHERE status IN ('sent','delivered','opened')) AS sent,
      (SELECT COUNT(*) FROM email_deliveries WHERE status='failed') AS failed,
      (SELECT COUNT(*) FROM email_deliveries WHERE status='skipped') AS skipped,
      (SELECT COUNT(*) FROM email_deliveries WHERE status IN ('bounced','complained')) AS bounced`).first(),
    env.DB.prepare(`SELECT d.*,r.code AS request_code,r.category,p.name AS provider_name
      FROM email_deliveries d JOIN requests r ON r.id=d.request_id JOIN providers p ON p.id=d.provider_id
      ORDER BY d.created_at DESC LIMIT 100`).all(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM providers WHERE email_opt_in=1 AND email<>'' AND approved=1 AND is_demo=0").first(),
  ]);
  return { settings, counts, optInProviders: Number(optIn?.n || 0),
    deliveries: (deliveries.results || []).map(publicEmailDelivery) };
}
async function listNotifications(env, recipientType, recipientId) {
  try {
    const rows = await env.DB.prepare(`SELECT id,event_type,title,body,request_id,is_read,created_at FROM notifications
      WHERE recipient_type=? AND recipient_id=? ORDER BY created_at DESC LIMIT 50`).bind(recipientType, recipientId).all();
    return (rows.results || []).map((n) => ({ id: n.id, eventType: n.event_type, title: n.title, body: n.body, requestId: n.request_id, read: !!n.is_read, createdAt: n.created_at }));
  } catch { return []; }
}
function publicInvoice(v) {
  const unpaid = ["غير مدفوعة", "بانتظار التأكيد"].includes(v.status);
  const dueTime = v.due_at ? Date.parse(v.due_at) : NaN;
  const isOverdue = unpaid && !Number.isNaN(dueTime) && dueTime + 86400000 <= Date.now();
  return { id: v.id, invoiceNo: v.invoice_no, providerId: v.provider_id, providerName: v.provider_name || null,
    requestId: v.request_id, kind: v.kind, amount: v.amount, currency: v.currency || "", status: v.status,
    paymentMethod: v.payment_method, paymentUrl: v.payment_url || "", dueAt: v.due_at, paidAt: v.paid_at,
    isOverdue, daysOverdue: isOverdue ? Math.floor((Date.now() - dueTime) / 86400000) : 0,
    collectionStatus: v.status === "مدفوعة" ? "مدفوعة" : v.status === "ملغاة" ? "ملغاة" : isOverdue ? "متأخرة" : "مستحقة",
    overdueNotifiedAt: v.overdue_notified_at || null, graceExpiredNotifiedAt: v.grace_expired_notified_at || null,
    notes: v.notes || "", sourceType: v.source_type || "", sourceId: v.source_id || "", sourcePeriod: v.source_period || "", grossAmount: v.gross_amount, commissionRate: v.commission_rate, createdAt: v.created_at };
}
async function providerInvoices(env, providerId) {
  try {
    const rows = await env.DB.prepare("SELECT * FROM invoices WHERE provider_id=? ORDER BY created_at DESC LIMIT 100").bind(providerId).all();
    return (rows.results || []).map(publicInvoice);
  } catch { return []; }
}
function publicTicket(t) {
  return { id: t.id, requesterType: t.requester_type, name: t.name, phone: t.phone, subject: t.subject,
    message: t.message, status: t.status, adminReply: t.admin_reply || "", createdAt: t.created_at, updatedAt: t.updated_at };
}
async function myTickets(env, type, id) {
  try {
    const rows = await env.DB.prepare("SELECT * FROM support_tickets WHERE requester_type=? AND requester_id=? ORDER BY created_at DESC LIMIT 50").bind(type, id).all();
    return (rows.results || []).map(publicTicket);
  } catch { return []; }
}
async function settingValue(env, key, fallback = "") {
  try {
    const row = await env.DB.prepare("SELECT value FROM settings WHERE key=?").bind(key).first();
    return row?.value ?? fallback;
  } catch { return fallback; }
}
function validHttpsUrl(value) {
  const url = clean(value, 800);
  return !url || /^https:\/\//i.test(url);
}
function moneyAmount(value, label = "المبلغ") {
  const amount = Number(value ?? 0);
  if (!Number.isFinite(amount) || amount < 0 || amount > 100000000) throw new HttpError(400, `حط ${label} صحيح`);
  return Math.round(amount * 100) / 100;
}
function dateTimeValue(value, label) {
  const text = clean(value, 40);
  const time = Date.parse(text);
  if (!text || Number.isNaN(time)) throw new HttpError(400, `${label} مو صالح`);
  return new Date(time).toISOString().replace("T", " ").slice(0, 19); // صيغة SQLite حتى تقارن النوافذ الزمنية صح
}
async function maintenanceSettings(env) {
  const [enabled, normal, emergency, deduct, emergencySla, normalSla] = await Promise.all([
    settingValue(env, "maintenance_visit_fee_enabled", "0"),
    settingValue(env, "maintenance_visit_fee_amount", "0"),
    settingValue(env, "maintenance_emergency_visit_fee_amount", "0"),
    settingValue(env, "maintenance_visit_fee_deduct_on_completion", "1"),
    settingValue(env, "maintenance_emergency_sla_minutes", "60"),
    settingValue(env, "normal_response_sla_minutes", "1440"),
  ]);
  return {
    visitFeeEnabled: enabled === "1",
    visitFeeAmount: Math.max(0, Number(normal || 0)),
    emergencyVisitFeeAmount: Math.max(0, Number(emergency || 0)),
    deductVisitFeeOnCompletion: deduct !== "0",
    emergencySlaMinutes: Math.min(1440, Math.max(5, Number(emergencySla || 60))),
    normalResponseSlaMinutes: Math.min(10080, Math.max(30, Number(normalSla || 1440))),
    paymentMode: "provider_direct",
    paymentNote: "الدفع الحين للمزود مباشرة، وعمولة المنصة بفاتورة على المزود. دفع المنصة جاهز مستقبلاً بعد بوابة رسمية.",
  };
}
// ===== عمليات: تصعيد وبدلاء وأسعار إرشادية وتحصيل عمولة وتأكيد جوال =====
// migration 0010 هي المصدر الرسمي، وensureOperationsSchema دفاعي فقط حتى
// يعمل Worker بعد النشر لو تأخر تطبيقها يدوياً. لا يكرر أعمدة موجودة.
// عقد الواجهة: operationsSettings، وnull = غير مضبوط (يُحفظ فارغاً).
const OPERATION_SETTING_DEFAULTS = {
  ops_escalation_enabled: "1",
  ops_escalation_after_hours: "4",
  ops_reinvite_enabled: "1",
  ops_reinvite_after_hours: "6",
  ops_reinvite_max_rounds: "",
  ops_commission_due_days: "14",
  ops_commission_reminder_after_days: "1",
  ops_suspend_overdue_enabled: "0",
  ops_suspend_warning_days: "3",
  ops_suspend_after_overdue_days: "7",
};
let operationsSchemaCache = { db: null, promise: null };
async function ensureOperationsSchema(env) {
  if (!env?.DB) return;
  if (operationsSchemaCache.db === env.DB && operationsSchemaCache.promise) {
    return operationsSchemaCache.promise;
  }
  const promise = (async () => {
    const tableColumns = async (table) => {
      try {
        const cols = await env.DB.prepare(`PRAGMA table_info(${table})`).all();
        return new Set((cols.results || []).map((row) => row.name));
      } catch { return new Set(); }
    };
    const additions = {
      customers: [
        ["phone_confirmed_at", "ALTER TABLE customers ADD COLUMN phone_confirmed_at TEXT"],
        ["phone_confirmation_method", "ALTER TABLE customers ADD COLUMN phone_confirmation_method TEXT CHECK (phone_confirmation_method IS NULL OR phone_confirmation_method='self_confirmed')"],
      ],
      providers: [
        ["suspended_at", "ALTER TABLE providers ADD COLUMN suspended_at TEXT"],
        ["suspension_reason", "ALTER TABLE providers ADD COLUMN suspension_reason TEXT NOT NULL DEFAULT ''"],
        ["suspended_for_invoice_id", "ALTER TABLE providers ADD COLUMN suspended_for_invoice_id TEXT"],
      ],
      requests: [
        ["first_quote_escalated_at", "ALTER TABLE requests ADD COLUMN first_quote_escalated_at TEXT"],
        ["last_replacement_invited_at", "ALTER TABLE requests ADD COLUMN last_replacement_invited_at TEXT"],
        ["replacement_rounds", "ALTER TABLE requests ADD COLUMN replacement_rounds INTEGER NOT NULL DEFAULT 0"],
      ],
      request_invitations: [
        ["invitation_kind", "ALTER TABLE request_invitations ADD COLUMN invitation_kind TEXT NOT NULL DEFAULT 'initial' CHECK (invitation_kind IN ('initial','replacement','manual'))"],
        ["responded_at", "ALTER TABLE request_invitations ADD COLUMN responded_at TEXT"],
      ],
      invoices: [
        ["overdue_notified_at", "ALTER TABLE invoices ADD COLUMN overdue_notified_at TEXT"],
        ["grace_expired_notified_at", "ALTER TABLE invoices ADD COLUMN grace_expired_notified_at TEXT"],
      ],
    };
    for (const [table, columns] of Object.entries(additions)) {
      const existing = await tableColumns(table);
      if (!existing.size) continue; // جدول أساسي غائب: لا نخترع مخططاً بديلاً
      for (const [name, sql] of columns) {
        if (!existing.has(name)) {
          try { await env.DB.prepare(sql).run(); } catch { /* أُضيف تواً من migration/طلب متزامن */ }
        }
      }
    }
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS guide_prices (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
      request_type TEXT NOT NULL DEFAULT '' CHECK (request_type IN ('','تصنيع','صيانة','توريد')),
      title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', unit TEXT NOT NULL DEFAULT '',
      min_price REAL NOT NULL CHECK (min_price >= 0),
      max_price REAL CHECK (max_price IS NULL OR max_price >= min_price),
      currency TEXT NOT NULL DEFAULT 'SAR', city TEXT NOT NULL DEFAULT 'الرياض',
      active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1)),
      sort_order INTEGER NOT NULL DEFAULT 0, created_by TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')))`) .run();
    const invoiceCols = await tableColumns("invoices");
    if (invoiceCols.size) {
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS invoice_collection_events (
        id TEXT PRIMARY KEY,
        invoice_id TEXT NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
        provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
        event_type TEXT NOT NULL, details TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now')))`) .run();
      await env.DB.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS idx_invoice_collection_stage_unique
        ON invoice_collection_events(invoice_id,event_type)
        WHERE event_type IN ('due_scheduled','overdue','suspend_warning','grace_expired','provider_suspended')`).run();
      await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_invoice_collection_created ON invoice_collection_events(created_at DESC)").run();
    }
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_guide_prices_public ON guide_prices(active,category,request_type,sort_order,created_at DESC)").run();
    const settingsCols = await tableColumns("settings");
    if (settingsCols.size) {
      for (const [key, value] of Object.entries(OPERATION_SETTING_DEFAULTS)) {
        await env.DB.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES (?,?)").bind(key, value).run();
      }
    }
  })().catch((error) => {
    if (operationsSchemaCache.db === env.DB) operationsSchemaCache = { db: null, promise: null };
    throw error;
  });
  operationsSchemaCache = { db: env.DB, promise };
  return promise;
}
function nullableSettingBool(value, fallback) {
  if (value === "") return null;
  if (value === "1") return true;
  if (value === "0") return false;
  return fallback;
}
function nullableSettingNumber(value, fallback) {
  if (value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}
async function operationSettings(env) {
  const read = (key) => settingValue(env, key, OPERATION_SETTING_DEFAULTS[key]);
  const [escEnabled, escHours, reinviteEnabled, reinviteHours, maxRounds,
    dueDays, reminderDays, suspendEnabled, warningDays, suspendAfterDays] = await Promise.all([
    read("ops_escalation_enabled"), read("ops_escalation_after_hours"),
    read("ops_reinvite_enabled"), read("ops_reinvite_after_hours"),
    read("ops_reinvite_max_rounds"), read("ops_commission_due_days"),
    read("ops_commission_reminder_after_days"), read("ops_suspend_overdue_enabled"),
    read("ops_suspend_warning_days"), read("ops_suspend_after_overdue_days"),
  ]);
  const settings = {
    escalationEnabled: nullableSettingBool(escEnabled, true),
    escalationAfterHours: nullableSettingNumber(escHours, 4),
    reinviteEnabled: nullableSettingBool(reinviteEnabled, true),
    reinviteAfterHours: nullableSettingNumber(reinviteHours, 6),
    reinviteMaxRounds: nullableSettingNumber(maxRounds, null),
    commissionDueDays: nullableSettingNumber(dueDays, 14),
    commissionReminderAfterDays: nullableSettingNumber(reminderDays, 1),
    suspendOverdueEnabled: nullableSettingBool(suspendEnabled, false),
    suspendWarningDays: nullableSettingNumber(warningDays, 3),
    suspendAfterOverdueDays: nullableSettingNumber(suspendAfterDays, 7),
  };
  // Aliases داخلية/توافقية؛ عقد الواجهة هو الحقول فوق.
  settings.firstQuoteEscalationMinutes = settings.escalationAfterHours === null
    ? null : Math.round(settings.escalationAfterHours * 60);
  settings.providerNoResponseMinutes = settings.reinviteAfterHours === null
    ? null : Math.round(settings.reinviteAfterHours * 60);
  settings.replacementInvitationsEnabled = settings.reinviteEnabled === true;
  settings.commissionGraceDays = settings.suspendAfterOverdueDays;
  settings.autoSuspendOverdueProviders = settings.suspendOverdueEnabled === true;
  return settings;
}
function validateOperationSettings(input, current) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new HttpError(400, "إعدادات التشغيل لازم تكون كائناً واضحاً");
  }
  const next = { ...current };
  // قبول الأسماء الداخلية القديمة كمدخل توافقي فقط.
  const aliases = {
    firstQuoteEscalationMinutes: ["escalationAfterHours", (v) => v === null ? null : Number(v) / 60],
    providerNoResponseMinutes: ["reinviteAfterHours", (v) => v === null ? null : Number(v) / 60],
    replacementInvitationsEnabled: ["reinviteEnabled", (v) => v],
    commissionGraceDays: ["suspendAfterOverdueDays", (v) => v],
    autoSuspendOverdueProviders: ["suspendOverdueEnabled", (v) => v],
  };
  const merged = { ...input };
  for (const [oldField, [newField, convert]] of Object.entries(aliases)) {
    if (merged[newField] === undefined && merged[oldField] !== undefined) {
      merged[newField] = convert(merged[oldField]);
    }
  }
  const boolFields = ["escalationEnabled", "reinviteEnabled", "suspendOverdueEnabled"];
  for (const field of boolFields) {
    if (merged[field] === undefined) continue;
    if (merged[field] !== null && typeof merged[field] !== "boolean") {
      throw new HttpError(400, `حقل ${field} لازم يكون true أو false أو null`);
    }
    next[field] = merged[field];
  }
  const numberFields = [
    ["escalationAfterHours", 0.25, 168, false, "مهلة التصعيد لازم تكون من ربع ساعة إلى 168 ساعة أو null"],
    ["reinviteAfterHours", 0.25, 168, false, "مهلة إعادة الدعوة لازم تكون من ربع ساعة إلى 168 ساعة أو null"],
    ["reinviteMaxRounds", 1, 20, true, "أقصى جولات إعادة الدعوة لازم تكون من 1 إلى 20 أو null"],
    ["commissionDueDays", 0, 90, true, "أيام استحقاق العمولة لازم تكون من 0 إلى 90 أو null"],
    ["commissionReminderAfterDays", 0, 90, true, "أيام تذكير العمولة لازم تكون من 0 إلى 90 أو null"],
    ["suspendWarningDays", 0, 90, true, "أيام تحذير الإيقاف لازم تكون من 0 إلى 90 أو null"],
    ["suspendAfterOverdueDays", 0, 90, true, "أيام الإيقاف بعد التأخر لازم تكون من 0 إلى 90 أو null"],
  ];
  for (const [field, min, max, integer, message] of numberFields) {
    if (merged[field] === undefined) continue;
    if (merged[field] === null) { next[field] = null; continue; }
    const value = Number(merged[field]);
    if (!Number.isFinite(value) || value < min || value > max || (integer && !Number.isInteger(value))) {
      throw new HttpError(400, message);
    }
    next[field] = value;
  }
  return next;
}
async function saveOperationSettings(env, settings) {
  const encodeBool = (v) => v === null ? "" : v ? "1" : "0";
  const encodeNumber = (v) => v === null ? "" : String(v);
  const values = {
    ops_escalation_enabled: encodeBool(settings.escalationEnabled),
    ops_escalation_after_hours: encodeNumber(settings.escalationAfterHours),
    ops_reinvite_enabled: encodeBool(settings.reinviteEnabled),
    ops_reinvite_after_hours: encodeNumber(settings.reinviteAfterHours),
    ops_reinvite_max_rounds: encodeNumber(settings.reinviteMaxRounds),
    ops_commission_due_days: encodeNumber(settings.commissionDueDays),
    ops_commission_reminder_after_days: encodeNumber(settings.commissionReminderAfterDays),
    ops_suspend_overdue_enabled: encodeBool(settings.suspendOverdueEnabled),
    ops_suspend_warning_days: encodeNumber(settings.suspendWarningDays),
    ops_suspend_after_overdue_days: encodeNumber(settings.suspendAfterOverdueDays),
  };
  for (const [key, value] of Object.entries(values)) {
    await env.DB.prepare(`INSERT INTO settings(key,value,updated_at) VALUES (?,?,datetime('now'))
      ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')`).bind(key, value).run();
  }
  return operationSettings(env);
}
function commissionDueDate(settings, from = new Date()) {
  if (settings.commissionDueDays === null) return null;
  const due = new Date(from.getTime() + settings.commissionDueDays * 86400000);
  return due.toISOString().slice(0, 10);
}
async function recordCollectionEvent(env, invoiceId, providerId, eventType, details = "") {
  try {
    await ensureOperationsSchema(env);
    const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO invoice_collection_events
      (id,invoice_id,provider_id,event_type,details) VALUES (?,?,?,?,?)`)
      .bind(crypto.randomUUID(), invoiceId, providerId || null, eventType, clean(details, 500)).run();
    return Number(inserted.meta?.changes || 0) > 0;
  } catch { return false; }
}
function publicGuidePrice(v) {
  return { id: v.id, category: v.category, requestType: v.request_type || "", title: v.title,
    description: v.description || "", unit: v.unit || "", minPrice: v.min_price,
    maxPrice: v.max_price, currency: v.currency || "SAR", city: v.city || "الرياض",
    active: !!v.active, published: !!v.active, sortOrder: v.sort_order || 0,
    createdAt: v.created_at, updatedAt: v.updated_at };
}
async function publishedGuidePrices(env) {
  try {
    await ensureOperationsSchema(env);
    const rows = await env.DB.prepare(`SELECT * FROM guide_prices WHERE active=1 AND min_price>0
      ORDER BY category ASC,sort_order ASC,created_at DESC LIMIT 100`).all();
    return (rows.results || []).map(publicGuidePrice);
  } catch { return []; }
}
function validateGuidePrice(body, existing = {}) {
  const category = clean(body.category ?? existing.category, 40);
  if (!CATEGORIES.has(category)) throw new HttpError(400, "تخصص السعر الإرشادي مو صالح");
  const requestType = body.requestType === undefined
    ? (existing.request_type || "") : clean(body.requestType, 40);
  if (requestType && !TYPES.has(requestType)) throw new HttpError(400, "نوع طلب السعر الإرشادي مو صالح");
  const title = maskContactLeaks(body.title ?? existing.title, 160);
  if (!title) throw new HttpError(400, "اكتب عنوان السعر الإرشادي");
  const minPrice = moneyAmount(body.minPrice ?? existing.min_price ?? 0, "الحد الأدنى للسعر الإرشادي");
  const rawMax = body.maxPrice === undefined ? existing.max_price : body.maxPrice;
  const maxPrice = rawMax === null || rawMax === "" || rawMax === undefined
    ? null : moneyAmount(rawMax, "الحد الأعلى للسعر الإرشادي");
  if (maxPrice !== null && maxPrice < minPrice) {
    throw new HttpError(400, "الحد الأعلى للسعر الإرشادي لازم يكون أكبر من الأدنى أو يساويه");
  }
  const active = body.active === undefined
    ? (body.published === undefined ? (existing.active ?? 0) : (body.published ? 1 : 0))
    : (body.active ? 1 : 0);
  if (active && minPrice <= 0) {
    throw new HttpError(400, "ما يننشر سعر إرشادي بدون سعر حقيقي تدخله الإدارة");
  }
  const sortOrder = Number(body.sortOrder ?? existing.sort_order ?? 0);
  if (!Number.isInteger(sortOrder) || sortOrder < -1000 || sortOrder > 1000) {
    throw new HttpError(400, "ترتيب السعر الإرشادي مو صالح");
  }
  return { category, requestType, title, description: maskContactLeaks(body.description ?? existing.description, 500),
    unit: clean(body.unit ?? existing.unit, 60), minPrice, maxPrice, currency: "SAR",
    city: clean(body.city ?? existing.city, 80) || "الرياض", active, sortOrder };
}
async function providerAvailability(env) {
  const byCategory = {};
  for (const category of CATEGORIES) byCategory[category] = 0;
  try {
    await ensureOperationsSchema(env);
    const rows = await env.DB.prepare(`SELECT category,COUNT(*) AS n FROM providers
      WHERE approved=1 AND is_demo=0 AND COALESCE(account_activated,1)=1 AND suspended_at IS NULL
      GROUP BY category`).all();
    for (const row of rows.results || []) if (row.category in byCategory) byCategory[row.category] = Number(row.n || 0);
  } catch {
    try {
      const rows = await env.DB.prepare(`SELECT category,COUNT(*) AS n FROM providers
        WHERE approved=1 AND is_demo=0 GROUP BY category`).all();
      for (const row of rows.results || []) if (row.category in byCategory) byCategory[row.category] = Number(row.n || 0);
    } catch { /* أصفار صادقة بدل ادعاء توفر */ }
  }
  const approvedActiveProviders = Object.values(byCategory).reduce((sum, n) => sum + n, 0);
  return { approvedActiveProviders, byCategory,
    hasApprovedActiveProviders: approvedActiveProviders > 0,
    note: "العدد للمزودين المعتمدين ومفعّلي الحساب وغير الموقوفين فعلياً بس؛ المستوردون بانتظار الاعتماد ما ينحسبون." };
}
function phoneConfirmationFromBody(body, phone) {
  // تأكيد ذاتي صريح: checkbox موثق أو إعادة إدخال مطابقة. مو OTP أبداً.
  const reenteredRaw = body?.confirmPhone ?? body?.phoneConfirmation ?? body?.phoneConfirm;
  if (reenteredRaw !== undefined && clean(reenteredRaw, 40)) {
    const reentered = normalizeSaudiPhone(reenteredRaw);
    if (!reentered || reentered !== phone) {
      throw new HttpError(400, "رقم الجوال المعاد إدخاله ما يطابق رقمك، راجعه وحاول مرة ثانية",
        "PHONE_CONFIRMATION_MISMATCH");
    }
    return true;
  }
  return body?.phoneConfirmed === true;
}
async function requireCustomerPhoneConfirmed(env, customer, body) {
  // إعادة إدخال مرسلة تُتحقق دائماً حتى لو الرقم مؤكد من قبل.
  const reentered = body?.confirmPhone ?? body?.phoneConfirmation ?? body?.phoneConfirm;
  if (reentered !== undefined && clean(reentered, 40)) phoneConfirmationFromBody(body, customer.phone);
  if (customer.phone_confirmed_at) return customer;
  if (!phoneConfirmationFromBody(body, customer.phone)) {
    throw new HttpError(400,
      "أكّد رقم جوالك صراحة قبل إنشاء الطلب: فعّل خانة التأكيد أو أعد إدخال الرقم نفسه. هذا تأكيد ذاتي منك، مو رمز تحقق",
      "PHONE_CONFIRMATION_REQUIRED");
  }
  await ensureOperationsSchema(env);
  await env.DB.prepare(`UPDATE customers SET phone_confirmed_at=datetime('now'),
    phone_confirmation_method='self_confirmed',updated_at=datetime('now') WHERE id=?`).bind(customer.id).run();
  customer.phone_confirmed_at = new Date().toISOString();
  customer.phone_confirmation_method = "self_confirmed";
  await logEvent(env, "customer_phone_self_confirmed", "customer", customer.id, "self_confirmed");
  return customer;
}
function minutesSince(sqliteDateTime) {
  const parsed = Date.parse(String(sqliteDateTime || "").replace(" ", "T") + (String(sqliteDateTime || "").includes("T") ? "" : "Z"));
  return Number.isNaN(parsed) ? Infinity : (Date.now() - parsed) / 60000;
}
async function processFirstQuoteEscalations(env, settings) {
  let escalated = 0;
  if (settings.escalationEnabled !== true || settings.firstQuoteEscalationMinutes === null) return 0;
  const rows = await env.DB.prepare(`SELECT r.id,r.code,r.category,r.request_type,r.maintenance_urgency,
      r.emergency_sla_minutes,r.created_at,
      (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count
    FROM requests r
    WHERE r.is_demo=0 AND r.status='بانتظار العروض' AND r.chosen_quote_id IS NULL
      AND r.first_quote_at IS NULL AND r.first_quote_escalated_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM quotes q WHERE q.request_id=r.id)
      AND r.created_at <= datetime('now','-15 minutes')
    ORDER BY r.created_at ASC LIMIT 200`).all();
  for (const row of rows.results || []) {
    const emergencySla = Number(row.emergency_sla_minutes || 0);
    const threshold = row.maintenance_urgency === "طارئ" && emergencySla > 0
      ? Math.min(settings.firstQuoteEscalationMinutes, emergencySla)
      : settings.firstQuoteEscalationMinutes;
    if (minutesSince(row.created_at) < threshold) continue;
    const claimed = await env.DB.prepare(`UPDATE requests SET first_quote_escalated_at=datetime('now'),
      updated_at=datetime('now') WHERE id=? AND first_quote_escalated_at IS NULL AND first_quote_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM quotes q WHERE q.request_id=requests.id)`).bind(row.id).run();
    if (!claimed.meta?.changes) continue;
    escalated++;
    await notify(env, "admin", "", "first_quote_escalation",
      "تصعيد: طلب بلا أول عرض",
      `${row.code} — ${row.request_type} ${row.category} — مدعوون: ${row.invited_count} — تجاوز مهلة ${threshold} دقيقة بدون أول عرض`,
      row.id);
    await logEvent(env, "first_quote_escalated", "request", row.id,
      `${row.code};threshold_minutes=${threshold};invited=${row.invited_count}`);
  }
  return escalated;
}
async function processReplacementInvitations(env, settings) {
  const summary = { replacementRequests: 0, replacementInvited: 0 };
  if (settings.reinviteEnabled !== true || settings.providerNoResponseMinutes === null) return summary;
  const limit = await maxProviders(env);
  const rows = await env.DB.prepare(`SELECT r.id,r.code,r.category,r.is_demo,r.created_at,
      (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count,
      (SELECT MAX(i.invited_at) FROM request_invitations i WHERE i.request_id=r.id) AS last_invited_at,
      (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) AS quote_count,
      COALESCE(r.replacement_rounds,0) AS replacement_rounds
    FROM requests r
    WHERE r.is_demo=0 AND r.status='بانتظار العروض' AND r.chosen_quote_id IS NULL
    ORDER BY r.created_at ASC LIMIT 100`).all();
  for (const row of rows.results || []) {
    if (Number(row.quote_count || 0) >= 3) continue;
    if (settings.reinviteMaxRounds !== null
      && Number(row.replacement_rounds || 0) >= settings.reinviteMaxRounds) continue;
    if (Number(row.invited_count || 0) >= limit) continue;
    const stale = Number(row.invited_count || 0) === 0
      || minutesSince(row.last_invited_at || row.created_at) >= settings.providerNoResponseMinutes;
    if (!stale) continue;
    const invitedIds = await inviteProviders(env, row, "replacement");
    if (!invitedIds.length) continue;
    summary.replacementRequests++;
    summary.replacementInvited += invitedIds.length;
    try {
      await env.DB.prepare(`UPDATE requests SET last_replacement_invited_at=datetime('now'),
        replacement_rounds=COALESCE(replacement_rounds,0)+1,updated_at=datetime('now') WHERE id=?`)
        .bind(row.id).run();
    } catch { /* قبل 0010 */ }
    // إشعار داخل التطبيق فقط هنا؛ لا واتساب/إيميل فعلي من المجدول.
    for (const providerId of invitedIds) {
      await notify(env, "provider", providerId, "new_request",
        "وصلك طلب جديد للتسعير الأعمى", `${row.code} — ${row.category}`, row.id);
    }
    await logEvent(env, "replacement_providers_invited", "request", row.id,
      `${row.code};invited=${invitedIds.length};total=${Number(row.invited_count || 0) + invitedIds.length};limit=${limit}`);
  }
  return summary;
}
async function processCommissionCollection(env, settings) {
  const summary = { commissionOverdue: 0, commissionGraceExpired: 0, providersSuspended: 0 };
  const rows = await env.DB.prepare(`SELECT v.id,v.invoice_no,v.provider_id,v.amount,v.currency,v.due_at,
      p.name AS provider_name,p.approved,p.suspended_at
    FROM invoices v JOIN providers p ON p.id=v.provider_id
    WHERE v.kind='commission' AND v.status IN ('غير مدفوعة','بانتظار التأكيد')
      AND v.due_at IS NOT NULL AND date(v.due_at) <= date('now') AND p.is_demo=0
    ORDER BY v.due_at ASC LIMIT 100`).all();
  for (const invoice of rows.results || []) {
    const dueTime = Date.parse(invoice.due_at);
    const reminderDue = settings.commissionReminderAfterDays !== null
      && Date.now() >= dueTime + settings.commissionReminderAfterDays * 86400000;
    const overdueRecorded = reminderDue && await recordCollectionEvent(env, invoice.id, invoice.provider_id,
      "overdue", `${invoice.invoice_no};due_at=${invoice.due_at};amount=${invoice.amount}`);
    if (overdueRecorded) {
      summary.commissionOverdue++;
      try { await env.DB.prepare("UPDATE invoices SET overdue_notified_at=datetime('now') WHERE id=?").bind(invoice.id).run(); } catch {}
      await notify(env, "provider", invoice.provider_id, "commission_overdue",
        "فاتورة عمولة متأخرة", `${invoice.invoice_no} — الاستحقاق ${invoice.due_at} — المبلغ ${invoice.amount} ${invoice.currency || "SAR"}`);
      await notify(env, "admin", "", "commission_overdue",
        "عمولة متأخرة", `${invoice.invoice_no} — ${invoice.provider_name || ""} — الاستحقاق ${invoice.due_at}`);
      await logEvent(env, "commission_overdue", "invoice", invoice.id, invoice.invoice_no);
    }
    // تحذير قبل الإيقاف، مرة واحدة، إذا فُعّلت سياسة الإيقاف وضُبطت أيامه.
    if (settings.suspendOverdueEnabled === true && settings.suspendWarningDays !== null
      && Date.now() >= dueTime + settings.suspendWarningDays * 86400000) {
      const warningRecorded = await recordCollectionEvent(env, invoice.id, invoice.provider_id,
        "suspend_warning", `${invoice.invoice_no};due_at=${invoice.due_at};warning_days=${settings.suspendWarningDays};suspend_after_overdue_days=${settings.suspendAfterOverdueDays}`);
      if (warningRecorded) {
        await notify(env, "provider", invoice.provider_id, "commission_suspend_warning",
          "تحذير: حسابك مهدد بالإيقاف لتأخر عمولة",
          `${invoice.invoice_no} — الاستحقاق ${invoice.due_at} — سدّد قبل انتهاء مهلة الإيقاف حتى ما يتوقف حسابك`);
        await notify(env, "admin", "", "commission_suspend_warning",
          "تحذير إيقاف مزود لتأخر عمولة", `${invoice.provider_name || ""} — ${invoice.invoice_no}`);
        await logEvent(env, "commission_suspend_warning", "invoice", invoice.id, invoice.invoice_no);
      }
    }
    if (settings.suspendAfterOverdueDays === null) continue;
    // السماح يشمل يوم الاستحقاق + أيام ما بعد التأخر كاملة؛ ينتهي بعدها فقط.
    if (dueTime + (settings.suspendAfterOverdueDays + 1) * 86400000 > Date.now()) continue;
    const graceRecorded = await recordCollectionEvent(env, invoice.id, invoice.provider_id,
      "grace_expired", `${invoice.invoice_no};due_at=${invoice.due_at};suspend_after_overdue_days=${settings.suspendAfterOverdueDays};auto_suspend=${settings.suspendOverdueEnabled === true ? 1 : 0}`);
    if (graceRecorded) {
      summary.commissionGraceExpired++;
      try { await env.DB.prepare("UPDATE invoices SET grace_expired_notified_at=datetime('now') WHERE id=?").bind(invoice.id).run(); } catch {}
      await notify(env, "admin", "", "commission_grace_expired",
        "انتهى سماح عمولة متأخرة",
        `${invoice.invoice_no} — ${invoice.provider_name || ""} — ${settings.suspendOverdueEnabled === true ? "سياسة الإيقاف التلقائي مفعّلة" : "الإيقاف التلقائي غير مفعّل، ما توقف المزود"}`);
      await logEvent(env, "commission_grace_expired", "invoice", invoice.id, invoice.invoice_no);
    }
    if (settings.suspendOverdueEnabled !== true) continue;
    if (!invoice.approved || invoice.suspended_at) continue;
    const reason = `إيقاف تلقائي لتأخر سداد فاتورة العمولة ${invoice.invoice_no} بعد الاستحقاق ${invoice.due_at} وانتهاء مهلة ${settings.suspendAfterOverdueDays} يوم بعد التأخر`;
    const suspended = await env.DB.prepare(`UPDATE providers SET approved=0,suspended_at=datetime('now'),
      suspension_reason=?,suspended_for_invoice_id=?,updated_at=datetime('now')
      WHERE id=? AND approved=1 AND suspended_at IS NULL`).bind(reason, invoice.id, invoice.provider_id).run();
    if (!suspended.meta?.changes) continue;
    summary.providersSuspended++;
    await recordCollectionEvent(env, invoice.id, invoice.provider_id, "provider_suspended", reason);
    await notify(env, "provider", invoice.provider_id, "provider_suspended_overdue",
      "توقف حسابك بسبب تأخر عمولة", `${reason}. بياناتك محفوظة، تواصل مع الإدارة بعد السداد لإعادة التفعيل`);
    await notify(env, "admin", "", "provider_suspended_overdue",
      "توقف مزود بسبب تأخر عمولة", `${invoice.provider_name || ""} — ${invoice.invoice_no}`);
    await logEvent(env, "provider_suspended_overdue", "provider", invoice.provider_id, invoice.invoice_no);
  }
  return summary;
}
async function processOperations(env) {
  await ensureOperationsSchema(env);
  const settings = await operationSettings(env);
  const escalated = await processFirstQuoteEscalations(env, settings);
  const replacements = await processReplacementInvitations(env, settings);
  const collection = await processCommissionCollection(env, settings);
  return { escalated, ...replacements, ...collection, settings };
}
async function operationsReport(env, { canRequests, canInvoices, canProviders }) {
  const report = {
    requestsTotal: 0, requestsWithQuotes: 0, requestsWithoutQuote: 0,
    requestsWithThreePlusQuotes: 0, chosenRequests: 0, completedRequests: 0,
    conversionRate: 0, firstQuoteRate: 0, threePlusQuotesRate: 0, completedRate: 0,
    quotesTotal: 0, avgMinutesFirstQuote: 0, avgFirstQuoteMinutes: 0,
    overdueFirstResponse: 0, escalatedRequests: 0,
    reinvitedRequests: 0, replacementInvitations: 0,
    overdueInvoices: 0, overdueInvoiceCount: 0,
    commissionDue: 0, commissionPaid: 0, commissionOverdue: 0, commissionUnpaid: 0,
    suspendedOverdueProviders: 0,
  };
  let alerts = [], collectionEvents = [];
  try {
    await ensureOperationsSchema(env);
    const row = await env.DB.prepare(`SELECT
      (SELECT COUNT(*) FROM requests WHERE is_demo=0) AS requests_total,
      (SELECT COUNT(*) FROM requests r WHERE r.is_demo=0
        AND EXISTS (SELECT 1 FROM quotes q WHERE q.request_id=r.id)) AS requests_with_quotes,
      (SELECT COUNT(*) FROM requests r WHERE r.is_demo=0
        AND (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) >= 3) AS requests_three_plus,
      (SELECT COUNT(*) FROM requests WHERE is_demo=0 AND chosen_quote_id IS NOT NULL) AS chosen_requests,
      (SELECT COUNT(*) FROM requests WHERE is_demo=0 AND status='مكتمل') AS completed_requests,
      (SELECT COUNT(*) FROM quotes WHERE is_demo=0) AS quotes_total,
      (SELECT COALESCE(AVG((julianday(first_at)-julianday(created_at))*1440),0) FROM (
        SELECT r.created_at, COALESCE(r.first_quote_at,
          (SELECT MIN(q.created_at) FROM quotes q WHERE q.request_id=r.id)) AS first_at
        FROM requests r WHERE r.is_demo=0) WHERE first_at IS NOT NULL) AS avg_minutes_first_quote,
      (SELECT COUNT(*) FROM requests r WHERE r.is_demo=0 AND r.status='بانتظار العروض'
        AND r.chosen_quote_id IS NULL AND r.first_quote_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM quotes q WHERE q.request_id=r.id)
        AND ((r.response_due_at IS NOT NULL AND r.response_due_at < datetime('now'))
          OR r.first_quote_escalated_at IS NOT NULL)) AS overdue_first_response,
      (SELECT COUNT(*) FROM requests WHERE is_demo=0 AND first_quote_escalated_at IS NOT NULL) AS escalated_requests,
      (SELECT COUNT(DISTINCT i.request_id) FROM request_invitations i
        JOIN requests r ON r.id=i.request_id WHERE r.is_demo=0 AND i.invitation_kind='replacement') AS reinvited_requests,
      (SELECT COUNT(*) FROM request_invitations i JOIN requests r ON r.id=i.request_id
        WHERE r.is_demo=0 AND i.invitation_kind='replacement') AS replacement_invitations,
      (SELECT COUNT(*) FROM invoices v JOIN providers p ON p.id=v.provider_id
        WHERE v.kind='commission' AND p.is_demo=0 AND v.status IN ('غير مدفوعة','بانتظار التأكيد')
          AND v.due_at IS NOT NULL AND date(v.due_at) < date('now')) AS overdue_invoice_count,
      (SELECT COALESCE(SUM(v.amount),0) FROM invoices v JOIN providers p ON p.id=v.provider_id
        WHERE v.kind='commission' AND p.is_demo=0 AND v.status IN ('غير مدفوعة','بانتظار التأكيد')
          AND (v.due_at IS NULL OR date(v.due_at) >= date('now'))) AS commission_due,
      (SELECT COALESCE(SUM(v.amount),0) FROM invoices v JOIN providers p ON p.id=v.provider_id
        WHERE v.kind='commission' AND p.is_demo=0 AND v.status='مدفوعة') AS commission_paid,
      (SELECT COALESCE(SUM(v.amount),0) FROM invoices v JOIN providers p ON p.id=v.provider_id
        WHERE v.kind='commission' AND p.is_demo=0 AND v.status IN ('غير مدفوعة','بانتظار التأكيد')
          AND v.due_at IS NOT NULL AND date(v.due_at) < date('now')) AS commission_overdue,
      (SELECT COUNT(*) FROM providers WHERE is_demo=0 AND suspended_at IS NOT NULL
        AND suspended_for_invoice_id IS NOT NULL) AS suspended_overdue_providers`).first();
    const pct = (part, total) => total ? Math.round((Number(part || 0) / Number(total)) * 1000) / 10 : 0;
    if (canRequests) {
      report.requestsTotal = Number(row.requests_total || 0);
      report.requestsWithQuotes = Number(row.requests_with_quotes || 0);
      report.requestsWithoutQuote = report.requestsTotal - report.requestsWithQuotes;
      report.requestsWithThreePlusQuotes = Number(row.requests_three_plus || 0);
      report.chosenRequests = Number(row.chosen_requests || 0);
      report.completedRequests = Number(row.completed_requests || 0);
      report.quotesTotal = Number(row.quotes_total || 0);
      report.avgMinutesFirstQuote = Math.round(Number(row.avg_minutes_first_quote || 0) * 10) / 10;
      report.avgFirstQuoteMinutes = report.avgMinutesFirstQuote;
      report.overdueFirstResponse = Number(row.overdue_first_response || 0);
      report.escalatedRequests = Number(row.escalated_requests || 0);
      report.reinvitedRequests = Number(row.reinvited_requests || 0);
      report.replacementInvitations = Number(row.replacement_invitations || 0);
      report.conversionRate = pct(report.chosenRequests, report.requestsTotal);
      report.firstQuoteRate = pct(report.requestsWithQuotes, report.requestsTotal);
      report.threePlusQuotesRate = pct(report.requestsWithThreePlusQuotes, report.requestsTotal);
      report.completedRate = pct(report.completedRequests, report.requestsTotal);
      const alertRows = await env.DB.prepare(`SELECT r.id,r.code,r.category,r.request_type,r.created_at,
          r.first_quote_escalated_at,
          (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count,
          (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) AS quote_count
        FROM requests r WHERE r.is_demo=0 AND r.status='بانتظار العروض' AND r.chosen_quote_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM quotes q WHERE q.request_id=r.id)
        ORDER BY r.created_at ASC LIMIT 50`).all();
      alerts = (alertRows.results || []).map((r) => ({ id: r.id, code: r.code, category: r.category,
        type: r.request_type, createdAt: r.created_at, invitedCount: r.invited_count,
        quoteCount: r.quote_count, firstQuoteEscalatedAt: r.first_quote_escalated_at || null }));
    }
    if (canInvoices) {
      report.overdueInvoices = Number(row.overdue_invoice_count || 0);
      report.overdueInvoiceCount = report.overdueInvoices;
      report.commissionDue = Math.round(Number(row.commission_due || 0) * 100) / 100;
      report.commissionPaid = Math.round(Number(row.commission_paid || 0) * 100) / 100;
      report.commissionOverdue = Math.round(Number(row.commission_overdue || 0) * 100) / 100;
      report.commissionUnpaid = Math.round((report.commissionDue + report.commissionOverdue) * 100) / 100;
      const events = await env.DB.prepare(`SELECT e.*,v.invoice_no,p.name AS provider_name
        FROM invoice_collection_events e JOIN invoices v ON v.id=e.invoice_id
        LEFT JOIN providers p ON p.id=e.provider_id
        ORDER BY e.created_at DESC LIMIT 100`).all();
      collectionEvents = (events.results || []).map((e) => ({ id: e.id, invoiceId: e.invoice_id,
        invoiceNo: e.invoice_no, providerId: e.provider_id, providerName: e.provider_name || null,
        eventType: e.event_type, details: e.details || "", createdAt: e.created_at }));
    }
    if (canProviders) report.suspendedOverdueProviders = Number(row.suspended_overdue_providers || 0);
  } catch { /* تقرير أصفار صادقة قبل تجهيز المخطط */ }
  return { report, alerts, collectionEvents };
}
function publicAd(a) {
  return { id: a.id, kind: a.kind, title: a.title, body: a.body || "", providerId: a.provider_id || null,
    providerName: a.provider_name || null, imageUrl: a.image_url || "", linkUrl: a.link_url || "",
    placement: a.placement, category: a.category || null, city: a.city || "الرياض",
    startsAt: a.starts_at, endsAt: a.ends_at, price: a.price, currency: a.currency || "SAR",
    active: !!a.active, label: a.kind === "featured_provider" ? "مميز" : "إعلان",
    disclosure: "إعلان مدفوع، وما يغيّر ترتيب العروض العمياء ولا يعطي أولوية دعوة.",
    createdAt: a.created_at, updatedAt: a.updated_at };
}
async function activeAdvertisements(env) {
  try {
    const rows = await env.DB.prepare(`SELECT a.*,p.name AS provider_name FROM advertisements a
      LEFT JOIN providers p ON p.id=a.provider_id
      WHERE a.active=1 AND a.starts_at<=datetime('now') AND a.ends_at>datetime('now')
        AND (a.provider_id IS NULL OR (p.approved=1 AND COALESCE(p.account_activated,1)=1))
      ORDER BY a.created_at DESC LIMIT 50`).all();
    return (rows.results || []).map(publicAd);
  } catch { return []; }
}
function publicMaintenancePlan(v) {
  return { id: v.id, name: v.name, category: v.category, city: v.city,
    monthlyPrice: Number(v.monthly_price) > 0 ? v.monthly_price : null,
    currency: v.currency || "SAR", visitsPerMonth: v.visits_per_month, description: v.description || "",
    active: !!v.active, published: !!v.active, createdAt: v.created_at };
}
async function activeMaintenancePlans(env) {
  try {
    const rows = await env.DB.prepare("SELECT * FROM maintenance_plans WHERE active=1 AND monthly_price>0 ORDER BY monthly_price ASC,created_at DESC LIMIT 50").all();
    return (rows.results || []).map(publicMaintenancePlan);
  } catch { return []; }
}
function publicMaintenanceContract(v) {
  return { id: v.id, code: v.code, customerId: v.customer_id, customerName: v.customer_name || null,
    customerPhone: v.customer_phone || null, providerId: v.provider_id || null, providerName: v.provider_name || null,
    planId: v.plan_id || null, planName: v.plan_name || null, facilityName: v.facility_name,
    category: v.category, city: v.city, district: v.district || "", monthlyPrice: v.monthly_price,
    currency: v.currency || "SAR", visitsPerMonth: v.visits_per_month, startsAt: v.starts_at, endsAt: v.ends_at,
    status: v.status, paymentStatus: v.payment_status, paymentMode: v.payment_mode, notes: v.notes || "",
    createdAt: v.created_at, updatedAt: v.updated_at };
}
function publicMaintenanceVisit(v) {
  return { id: v.id, contractId: v.contract_id, providerId: v.provider_id || null,
    scheduledAt: v.scheduled_at, status: v.status, notes: v.notes || "",
    partsAmount: v.parts_amount || 0, partsMarginAmount: v.parts_margin_amount || 0,
    partsMarginPercent: v.parts_margin_percent || 0, completedAt: v.completed_at, createdAt: v.created_at };
}
async function maintenanceContractsFor(env, column, id, includeCustomer = false) {
  try {
    const rows = await env.DB.prepare(`SELECT c.*,cu.name AS customer_name,cu.phone AS customer_phone,
      p.name AS provider_name,pl.name AS plan_name
      FROM maintenance_contracts c JOIN customers cu ON cu.id=c.customer_id
      LEFT JOIN providers p ON p.id=c.provider_id LEFT JOIN maintenance_plans pl ON pl.id=c.plan_id
      WHERE c.${column}=? ORDER BY c.created_at DESC LIMIT 100`).bind(id).all();
    const contracts = (rows.results || []).map((row) => {
      const item = publicMaintenanceContract(row);
      if (!includeCustomer) { delete item.customerName; delete item.customerPhone; }
      return item;
    });
    for (const contract of contracts) {
      const visits = await env.DB.prepare("SELECT * FROM maintenance_visits WHERE contract_id=? ORDER BY scheduled_at ASC LIMIT 100")
        .bind(contract.id).all();
      contract.visits = (visits.results || []).map(publicMaintenanceVisit);
    }
    return contracts;
  } catch { return []; }
}
const PROVIDERS_SHEET_CSV_URL =
  "https://docs.google.com/spreadsheets/d/13zRzevtEIkaSZqC8BKh84H47H0q3ET8N/export?format=csv&gid=121035770";
const SHEET_SECTION_CATEGORIES = new Map([
  ["قسم الحديد", "حديد"],
  ["قسم الالومنيوم", "ألومنيوم"],
  ["قسم الألومنيوم", "ألومنيوم"],
  ["قسم الاخشاب", "خشب"],
  ["قسم الأخشاب", "خشب"],
  ["قسم الزجاج", "زجاج"],
  ["قسم الستانلس ستيل", "ستانلس ستيل"],
]);
function parseCsv(text) {
  const rows = [];
  let row = [], field = "", quoted = false;
  const source = String(text || "").replace(/^\uFEFF/, "");
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (quoted) {
      if (ch === '"' && source[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') quoted = false;
      else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n") { row.push(field); rows.push(row); row = []; field = ""; }
    else if (ch !== "\r") field += ch;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}
function normalizeSaudiPhone(raw) {
  const arabicDigits = "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹";
  const translated = String(raw || "").replace(/[٠-٩۰-۹]/g, (d) => String(arabicDigits.indexOf(d) % 10));
  for (const part of translated.split(/[/,;|\\]+|\s+و\s+/)) {
    const digits = part.replace(/\D/g, "");
    if (/^05\d{8}$/.test(digits)) return digits;
    if (/^5\d{8}$/.test(digits)) return "0" + digits;
    if (/^9665\d{8}$/.test(digits)) return "0" + digits.slice(3);
    if (/^009665\d{8}$/.test(digits)) return "0" + digits.slice(5);
  }
  return "";
}
async function importProvidersFromSheet(env) {
  let response;
  try {
    response = await fetch(PROVIDERS_SHEET_CSV_URL, { headers: { accept: "text/csv" } });
  } catch {
    throw new HttpError(502, "ما قدرنا نوصل لملف المزودين الحين، حاول مرة ثانية");
  }
  if (!response.ok) throw new HttpError(502, "ما قدرنا نقرأ ملف المزودين الحين، حاول مرة ثانية");
  const text = await response.text();
  if (text.length > 2_000_000) throw new HttpError(502, "ملف المزودين أكبر من الحد المسموح للاستيراد");
  const rows = parseCsv(text);
  const sections = [];
  for (let start = 0; start < (rows[0] || []).length; start++) {
    const category = SHEET_SECTION_CATEGORIES.get(clean(rows[0][start], 80));
    if (category) sections.push({ start, category });
  }
  const headerIndex = rows.findIndex((row) =>
    sections.length && sections.every(({ start }) =>
      clean(row[start], 40) === "الموقع" && clean(row[start + 2], 40) === "رقم التواصل"));
  if (sections.length !== 5 || headerIndex < 0) {
    throw new HttpError(502, "ترتيب أعمدة ملف المزودين تغيّر، وقّفنا الاستيراد حتى ما تدخل بيانات غلط");
  }

  const counts = {
    total: 0, valid: 0, inserted: 0, duplicatesInSheet: 0,
    invalidOrMissingPhone: 0, missingName: 0, skippedExisting: 0,
    byCategory: {}, insertedByCategory: {},
  };
  for (const category of CATEGORIES) { counts.byCategory[category] = 0; counts.insertedByCategory[category] = 0; }
  const seen = new Set();
  const statements = [];
  const statementCategories = [];

  for (const row of rows.slice(headerIndex + 1)) {
    for (const { start, category } of sections) {
      const [location, subcategory, phoneRaw, responsible, factory] =
        row.slice(start, start + 5).map((value) => clean(value, 300));
      if (![location, subcategory, phoneRaw, responsible, factory].some(Boolean)) continue;
      counts.total++;
      if (!factory && !responsible) { counts.missingName++; continue; }
      const phone = normalizeSaudiPhone(phoneRaw);
      if (!phone) { counts.invalidOrMissingPhone++; continue; }
      const key = `${phone}|${category}`;
      if (seen.has(key)) { counts.duplicatesInSheet++; continue; }
      seen.add(key);
      counts.valid++;
      counts.byCategory[category]++;

      let name = factory || responsible;
      if (factory && responsible && !factory.includes(responsible)) name = `${factory} (المسئول: ${responsible})`;
      const serviceAreas = [location, subcategory].filter(Boolean).join(" — ");
      const idHash = await sha256(`masnaek-import-v1|${category}|${phone}`);
      const id = `${idHash.slice(0, 8)}-${idHash.slice(8, 12)}-5${idHash.slice(13, 16)}-a${idHash.slice(17, 20)}-${idHash.slice(20, 32)}`;
      const tokenHash = await sha256(randomToken()); // رمز غير قابل للتخمين؛ الحساب المستورد يحتاج تفعيل/مطالبة لاحقاً
      statements.push(env.DB.prepare(`INSERT OR IGNORE INTO providers
        (id,name,category,phone,district,token_hash,approved,is_demo,cr_number,portfolio_url,service_areas,verification_status,account_activated)
        SELECT ?,?,?,?,?,?,0,0,'','',?,'بانتظار التوثيق',0
        WHERE NOT EXISTS (SELECT 1 FROM providers WHERE phone=? AND category=?)`)
        .bind(id, clean(name, 300), category, phone, location, tokenHash, serviceAreas, phone, category));
      statementCategories.push(category);
    }
  }

  if (statements.length) {
    const results = await env.DB.batch(statements);
    results.forEach((result, index) => {
      const changed = Number(result?.meta?.changes || 0);
      if (changed > 0) {
        counts.inserted += changed;
        counts.insertedByCategory[statementCategories[index]] += changed;
      } else counts.skippedExisting++;
    });
  }
  await logAdmin(env, "import_providers_sheet", "providers", "",
    `total=${counts.total};valid=${counts.valid};inserted=${counts.inserted}`);
  await logEvent(env, "providers_imported", "providers", "",
    `total=${counts.total};valid=${counts.valid};inserted=${counts.inserted}`);
  return counts;
}
const REQUEST_LIST_COLUMNS = `r.id,r.code,r.customer_id,r.request_type,r.category,r.description,r.dimensions,r.district,
  (r.photo_data_url IS NOT NULL AND r.photo_data_url<>'') AS has_photo,
  r.status,r.chosen_quote_id,r.is_demo,r.created_at,r.maintenance_urgency,r.visit_fee_amount,
  r.visit_fee_deduct_on_completion,r.visit_fee_status,r.payment_mode,r.response_due_at,
  r.emergency_sla_minutes,r.first_quote_at,r.chosen_at,r.completed_at,r.first_quote_escalated_at,
  r.last_replacement_invited_at,r.final_amount,r.customer_confirmed_amount,r.provider_confirmed_amount,r.amount_status`;
function pageParams(url) {
  const limit = Math.min(100, Math.max(1, Number(url?.searchParams.get("limit")) || 50));
  const offset = Math.min(10000, Math.max(0, Number(url?.searchParams.get("offset")) || 0));
  return { limit, offset };
}
function publicRequest(r) {
  return {
    id: r.id, code: r.code, type: r.request_type, category: r.category, description: r.description,
    dimensions: r.dimensions, district: r.district, photoDataUrl: "", hasPhoto: !!(r.has_photo ?? r.photo_data_url),
    status: r.status, chosenQuoteId: r.chosen_quote_id, demo: !!r.is_demo, createdAt: r.created_at,
    maintenanceUrgency: r.maintenance_urgency || "عادي", visitFeeAmount: r.visit_fee_amount || 0,
    visitFeeDeductOnCompletion: !!r.visit_fee_deduct_on_completion,
    visitFeeStatus: r.visit_fee_status || "غير مستحقة", paymentMode: r.payment_mode || "provider_direct",
    responseDueAt: r.response_due_at || null, emergencySlaMinutes: r.emergency_sla_minutes || 0,
    firstQuoteAt: r.first_quote_at || null, chosenAt: r.chosen_at || null, completedAt: r.completed_at || null,
    firstQuoteEscalatedAt: r.first_quote_escalated_at || null,
    lastReplacementInvitedAt: r.last_replacement_invited_at || null,
    finalAmount: r.final_amount, customerConfirmedAmount: r.customer_confirmed_amount,
    providerConfirmedAmount: r.provider_confirmed_amount, amountStatus: r.amount_status || "بانتظار التأكيد",
  };
}
async function customerRequests(env, customerId, page = { limit: 50, offset: 0 }) {
  const requests = await env.DB.prepare(
    `SELECT ${REQUEST_LIST_COLUMNS} FROM requests r WHERE r.customer_id=? ORDER BY r.created_at DESC LIMIT ? OFFSET ?`
  ).bind(customerId, page.limit, page.offset).all();
  const rows = requests.results || [];
  if (!rows.length) return [];
  const ids = rows.map((r) => r.id);
  const marks = ids.map(() => "?").join(",");
  const [quotesRes, ratingsRes, messagesRes] = await Promise.all([
    env.DB.prepare(`
      SELECT q.request_id,q.id,q.price,q.duration,q.warranty,q.is_demo,q.created_at,q.parts_amount,q.parts_margin_amount,q.parts_margin_percent,
             CASE WHEN r.chosen_quote_id=q.id THEN p.name ELSE NULL END AS provider_name,
             CASE WHEN r.chosen_quote_id=q.id THEN p.phone ELSE NULL END AS provider_phone,
             CASE WHEN r.chosen_quote_id=q.id THEN p.district ELSE NULL END AS provider_district,
             p.verification_status AS verification_status,
             (SELECT COUNT(*) FROM ratings rt WHERE rt.provider_id=p.id) AS rating_count,
             (SELECT COALESCE(AVG(stars),0) FROM ratings rt WHERE rt.provider_id=p.id) AS rating_avg,
             (SELECT COUNT(*) FROM requests rr JOIN quotes qq ON qq.id=rr.chosen_quote_id
              WHERE qq.provider_id=p.id AND rr.status='مكتمل') AS completed_jobs,
             CASE WHEN r.chosen_quote_id=q.id THEN p.service_areas ELSE NULL END AS service_areas,
             CASE WHEN r.chosen_quote_id=q.id THEN p.portfolio_url ELSE NULL END AS portfolio_url
      FROM quotes q JOIN requests r ON r.id=q.request_id JOIN providers p ON p.id=q.provider_id
      WHERE q.request_id IN (${marks}) AND (p.approved=1 OR r.chosen_quote_id=q.id) ORDER BY q.price ASC`).bind(...ids).all(),
    env.DB.prepare(`SELECT request_id,stars FROM ratings WHERE request_id IN (${marks})`).bind(...ids).all(),
    env.DB.prepare(`SELECT id,request_id,sender_type,body,created_at FROM request_messages
      WHERE request_id IN (${marks}) ORDER BY created_at ASC LIMIT 500`).bind(...ids).all().catch(() => ({ results: [] })),
  ]);
  const quotesBy = new Map(), ratingBy = new Map(), messagesBy = new Map();
  for (const q of quotesRes.results || []) {
    if (!quotesBy.has(q.request_id)) quotesBy.set(q.request_id, []);
    quotesBy.get(q.request_id).push(q);
  }
  for (const r of ratingsRes.results || []) ratingBy.set(r.request_id, r.stars);
  for (const m of messagesRes.results || []) {
    if (!messagesBy.has(m.request_id)) messagesBy.set(m.request_id, []);
    if (messagesBy.get(m.request_id).length < 100)
      messagesBy.get(m.request_id).push({ id: m.id, senderType: m.sender_type, body: m.body, createdAt: m.created_at });
  }
  return rows.map((r) => ({ ...publicRequest(r), rating: ratingBy.get(r.id) || 0,
    messages: r.chosen_quote_id ? (messagesBy.get(r.id) || []) : [],
    quotes: (quotesBy.get(r.id) || []).map((q) => ({
      id: q.id, price: q.price, duration: q.duration, warranty: q.warranty, demo: !!q.is_demo,
      providerName: q.provider_name, providerPhone: q.provider_phone, providerDistrict: q.provider_district,
      verified: q.verification_status === "موثق", verificationStatus: q.verification_status || "غير موثق",
      ratingCount: q.rating_count || 0, ratingAverage: Math.round(Number(q.rating_avg || 0) * 10) / 10,
      completedJobs: q.completed_jobs || 0,
      serviceAreas: q.service_areas || "", portfolioUrl: q.portfolio_url || null, partsAmount: q.parts_amount || 0, partsMarginAmount: q.parts_margin_amount || 0, partsMarginPercent: q.parts_margin_percent || 0,
    })) }));
}
async function providerRequests(env, provider, page = { limit: 50, offset: 0 }) {
  if (!provider.approved) return [];
  const rows = await env.DB.prepare(`
    SELECT ${REQUEST_LIST_COLUMNS},
           q.id AS my_quote_id,q.price AS my_price,q.duration AS my_duration,q.warranty AS my_warranty,q.parts_amount AS my_parts_amount,q.parts_margin_amount AS my_parts_margin_amount,q.parts_margin_percent AS my_parts_margin_percent
    FROM request_invitations i
    JOIN requests r ON r.id=i.request_id
    LEFT JOIN quotes q ON q.request_id=r.id AND q.provider_id=i.provider_id
    WHERE i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض'
    ORDER BY r.created_at DESC LIMIT ? OFFSET ?`).bind(provider.id, page.limit, page.offset).all();
  return (rows.results || []).map((r) => ({ ...publicRequest(r), myQuote: r.my_quote_id ? {
    id: r.my_quote_id, price: r.my_price, duration: r.my_duration, warranty: r.my_warranty,
    partsAmount: r.my_parts_amount || 0, partsMarginAmount: r.my_parts_margin_amount || 0, partsMarginPercent: r.my_parts_margin_percent || 0,
  } : null }));
}

async function providerChosenRequests(env, provider, page = { limit: 50, offset: 0 }) {
  const rows = await env.DB.prepare(`
    SELECT ${REQUEST_LIST_COLUMNS},
           c.name AS customer_name,c.phone AS customer_phone,
           q.id AS my_quote_id,q.price AS my_price,q.duration AS my_duration,q.warranty AS my_warranty,q.parts_amount AS my_parts_amount,q.parts_margin_amount AS my_parts_margin_amount,q.parts_margin_percent AS my_parts_margin_percent
    FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id AND q.provider_id=?
    JOIN customers c ON c.id=r.customer_id
    ORDER BY r.created_at DESC LIMIT ? OFFSET ?`).bind(provider.id, page.limit, page.offset).all();
  const list = rows.results || [];
  if (!list.length) return [];
  const ids = list.map((r) => r.id);
  const marks = ids.map(() => "?").join(",");
  const messagesBy = new Map();
  try {
    const msg = await env.DB.prepare(`SELECT id,request_id,sender_type,body,created_at FROM request_messages
      WHERE request_id IN (${marks}) ORDER BY created_at ASC LIMIT 500`).bind(...ids).all();
    for (const m of msg.results || []) {
      if (!messagesBy.has(m.request_id)) messagesBy.set(m.request_id, []);
      if (messagesBy.get(m.request_id).length < 100)
        messagesBy.get(m.request_id).push({ id: m.id, senderType: m.sender_type, body: m.body, createdAt: m.created_at });
    }
  } catch { /* الرسائل اختيارية */ }
  return list.map((r) => ({ ...publicRequest(r), messages: messagesBy.get(r.id) || [],
    customerName: r.customer_name, customerPhone: r.customer_phone,
    myQuote: { id: r.my_quote_id, price: r.my_price, duration: r.my_duration, warranty: r.my_warranty, partsAmount: r.my_parts_amount || 0, partsMarginAmount: r.my_parts_margin_amount || 0, partsMarginPercent: r.my_parts_margin_percent || 0 } }));
}

export default {
  async scheduled(event, env, ctx) {
    // Cron كل 15 دقيقة في wrangler.toml: تصعيد/بدلاء/تحصيل + قنوات الإشعار القائمة.
    ctx.waitUntil(Promise.allSettled([
      processOperations(env),
      processWhatsAppDeliveries(env, 25),
      processEmailDeliveries(env, 25),
    ]));
  },
  async fetch(request, env) {
    const origin = allowedOrigin(request, env);
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    if (request.method === "OPTIONS") return json({ ok: true }, 200, origin);
    try {
      if (path === "/api/whatsapp/webhook" && request.method === "GET") {
        const mode = url.searchParams.get("hub.mode") || "";
        const token = url.searchParams.get("hub.verify_token") || "";
        const challenge = url.searchParams.get("hub.challenge") || "";
        if (mode === "subscribe" && env.WHATSAPP_WEBHOOK_VERIFY_TOKEN &&
            timingSafeEqual(token, clean(env.WHATSAPP_WEBHOOK_VERIFY_TOKEN, 200))) {
          return new Response(challenge, { status: 200, headers: { "content-type": "text/plain" } });
        }
        throw new HttpError(403, "تحقق واتساب مو صالح");
      }
      if (path === "/api/whatsapp/webhook" && request.method === "POST") {
        const rawBody = await request.text();
        if (!(await verifyWhatsAppSignature(env, request, rawBody))) throw new HttpError(403, "توقيع واتساب مو صالح");
        let payload = {};
        try { payload = JSON.parse(rawBody || "{}"); } catch { payload = {}; }
        await ensureWhatsAppSchema(env);
        for (const entry of payload.entry || []) {
          for (const change of entry.changes || []) {
            const value = change.value || {};
            for (const status of value.statuses || []) {
              const mapped = ["sent","delivered","read"].includes(status.status) ? status.status
                : status.status === "failed" ? "failed" : "";
              if (mapped && status.id) {
                await env.DB.prepare(`UPDATE whatsapp_deliveries SET status=?,error_code=?,error_message=?,
                  updated_at=datetime('now') WHERE provider_message_id=?`)
                  .bind(mapped, clean(status.errors?.[0]?.code || "", 40),
                    clean(status.errors?.[0]?.title || status.errors?.[0]?.message || "", 300), clean(status.id, 200)).run();
              }
            }
            for (const message of value.messages || []) {
              const text = clean(message.text?.body || message.button?.text || "", 100).trim().toLowerCase();
              if (["إيقاف","ايقاف","وقف","stop","unsubscribe"].includes(text)) {
                const phone = normalizeSaudiPhone(message.from || "");
                if (phone) await env.DB.prepare(`UPDATE providers SET whatsapp_opt_in=0,
                  whatsapp_opt_out_at=datetime('now'),updated_at=datetime('now') WHERE phone=?`).bind(phone).run();
              }
            }
          }
        }
        return json({ ok: true }, 200, origin);
      }
      if (path === "/api/email/unsubscribe" && ["GET","POST"].includes(request.method)) {
        const providerId = clean(url.searchParams.get("provider") || "", 80);
        const signature = clean(url.searchParams.get("sig") || "", 128);
        const expected = await emailUnsubscribeSignature(env, providerId);
        if (!providerId || !expected || !timingSafeEqual(signature, expected)) throw new HttpError(403, "رابط إيقاف الإيميل مو صالح");
        await ensureEmailSchema(env);
        await env.DB.prepare(`UPDATE providers SET email_opt_in=0,email_opt_out_at=datetime('now'),
          updated_at=datetime('now') WHERE id=?`).bind(providerId).run();
        return new Response("<!doctype html><html lang=\"ar\" dir=\"rtl\"><meta charset=\"utf-8\"><title>مصنعك بلس</title><body style=\"font-family:Arial;padding:32px\"><h1>تم إيقاف إشعارات الإيميل</h1><p>ما راح توصلك إشعارات طلبات جديدة بالإيميل. تقدر تفعّلها من التطبيق أي وقت.</p></body></html>",
          { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
      }
      if (path === "/api/email/webhook" && request.method === "POST") {
        // Resend/Svix webhook: لا نغيّر حالة إلا إذا وُجد سر تحقق مضبوط؛ بدونه نرفض.
        if (!clean(env.RESEND_WEBHOOK_SECRET || "", 300)) throw new HttpError(503, "ويب هوك الإيميل بانتظار سر التحقق");
        const rawBody = await request.text();
        const id = request.headers.get("svix-id") || "";
        const timestamp = request.headers.get("svix-timestamp") || "";
        const signatures = request.headers.get("svix-signature") || "";
        const secretValue = clean(env.RESEND_WEBHOOK_SECRET, 300).replace(/^whsec_/, "");
        let secretBytes;
        try { secretBytes = Uint8Array.from(atob(secretValue), (c) => c.charCodeAt(0)); }
        catch { secretBytes = new TextEncoder().encode(secretValue); }
        const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
        const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${timestamp}.${rawBody}`));
        const expected = btoa(String.fromCharCode(...new Uint8Array(digest)));
        const valid = signatures.split(" ").some((part) => timingSafeEqual(part.replace(/^v1,/, ""), expected));
        if (!id || !timestamp || !valid) throw new HttpError(403, "توقيع ويب هوك الإيميل مو صالح");
        let payload = {};
        try { payload = JSON.parse(rawBody || "{}"); } catch { payload = {}; }
        const type = clean(payload.type || "", 80);
        const emailId = clean(payload.data?.email_id || payload.data?.id || "", 200);
        const mapped = { "email.sent": "sent", "email.delivered": "delivered", "email.opened": "opened",
          "email.bounced": "bounced", "email.complained": "complained", "email.failed": "failed" }[type];
        if (mapped && emailId) {
          await ensureEmailSchema(env);
          await env.DB.prepare(`UPDATE email_deliveries SET status=?,updated_at=datetime('now')
            WHERE provider_message_id=?`).bind(mapped, emailId).run();
          if (["bounced","complained"].includes(mapped)) {
            await env.DB.prepare(`UPDATE providers SET email_opt_in=0,email_opt_out_at=datetime('now'),
              updated_at=datetime('now') WHERE id IN (SELECT provider_id FROM email_deliveries WHERE provider_message_id=?)`)
              .bind(emailId).run();
          }
        }
        return json({ ok: true }, 200, origin);
      }
      assertAllowedOrigin(request, env);
      if (!env.DB) throw new HttpError(503, "قاعدة البيانات ما ارتبطت للحين");
      if (request.method === "GET" && path === "/health") {
        const wa = await whatsappSettings(env);
        return json({ ok: true, service: "masnaek-plus-api", database: "connected", maxProviders: await maxProviders(env), whatsapp: { enabled: wa.enabled, configured: wa.configured, status: wa.status }, email: await emailSettings(env).then((em) => ({ enabled: em.enabled, configured: em.configured, status: em.status })) }, 200, origin);
      }
      if (request.method === "GET" && path === "/api/bootstrap") {
        try { await ensureOperationsSchema(env); } catch { /* bootstrap يكمل ببدائل آمنة */ }
        const operationsSettings = await operationSettings(env).catch(() => null);
        const result = { ok: true, maxProviders: await maxProviders(env), paymentLink: "",
          providerAvailability: await providerAvailability(env),
          guidePrices: await publishedGuidePrices(env),
          operationsSettings, operationSettings: operationsSettings,
          customer: null, provider: null, customerRequests: [], providerRequests: [], providerChosenRequests: [],
          customerNotifications: [], providerNotifications: [], providerInvoices: [], supportTickets: [],
          advertisements: await activeAdvertisements(env), maintenanceSettings: await maintenanceSettings(env),
          whatsapp: await whatsappSettings(env), email: await emailSettings(env),
          maintenancePlans: await activeMaintenancePlans(env), customerMaintenanceContracts: [],
          providerMaintenanceContracts: [],
          invalidCustomerSession: false, invalidProviderSession: false };
        if (bearer(request)) {
          try {
            const customerRow = await customerAuth(request, env);
            result.customer = { ...customerRow, phoneConfirmed: !!customerRow.phone_confirmed_at,
              phoneConfirmedAt: customerRow.phone_confirmed_at || null,
              phoneConfirmationMethod: customerRow.phone_confirmation_method || null };
            result.customerRequests = await customerRequests(env, result.customer.id, pageParams(url));
            result.customerNotifications = await listNotifications(env, "customer", result.customer.id);
            result.supportTickets = await myTickets(env, "customer", result.customer.id);
            result.customerMaintenanceContracts = await maintenanceContractsFor(env, "customer_id", result.customer.id);
          } catch (e) {
            // جلسة عميل قديمة/محذوفة لا تكسر bootstrap ولا لوحة الإدارة؛
            // الواجهة تمسح الرمز المنتهي وتكمل كزائر.
            if (!(e instanceof HttpError) || e.status !== 401) throw e;
            result.invalidCustomerSession = true;
          }
        }
        if (request.headers.get("x-provider-token")) {
          try {
            const providerRow = await providerAuth(request, env);
            result.provider = { ...providerRow, suspended: !!providerRow.suspended_at,
              suspendedAt: providerRow.suspended_at || null,
              suspensionReason: providerRow.suspension_reason || "" };
            result.providerRequests = await providerRequests(env, result.provider, pageParams(url));
            result.providerChosenRequests = await providerChosenRequests(env, result.provider, pageParams(url));
            result.paymentLink = await settingValue(env, "payment_link", "");
            result.providerNotifications = await listNotifications(env, "provider", result.provider.id);
            result.providerInvoices = await providerInvoices(env, result.provider.id);
            result.providerMaintenanceContracts = await maintenanceContractsFor(env, "provider_id", result.provider.id, true);
            result.supportTickets = [...result.supportTickets, ...(await myTickets(env, "provider", result.provider.id))];
          } catch (e) {
            if (!(e instanceof HttpError) || e.status !== 401) throw e;
            result.invalidProviderSession = true;
          }
        }
        return json(result, 200, origin);
      }
      if (request.method === "POST" && path === "/api/customers") {
        await assertRateLimit(env, request, "customer_register", 20, 60);
        try { await ensureOperationsSchema(env); } catch { /* إدخال احتياطي تحت */ }
        const body = await bodyJson(request); requireFields(body, ["name", "phone"]);
        const phone = normalizeSaudiPhone(body.phone);
        if (!phone) throw new HttpError(400, "اكتب رقم جوال سعودي صحيح يبدأ بـ05");
        // phoneConfirmed (checkbox) أو confirmPhone (إعادة إدخال مطابقة)؛ تأكيد ذاتي مو OTP.
        const phoneConfirmed = phoneConfirmationFromBody(body, phone);
        const id = crypto.randomUUID(), token = randomToken();
        try {
          await env.DB.prepare(`INSERT INTO customers(id,name,phone,token_hash,phone_confirmed_at,phone_confirmation_method)
            VALUES (?,?,?,?,CASE WHEN ?=1 THEN datetime('now') ELSE NULL END,CASE WHEN ?=1 THEN 'self_confirmed' ELSE NULL END)`)
            .bind(id, clean(body.name, 120), phone, await sha256(token), phoneConfirmed ? 1 : 0, phoneConfirmed ? 1 : 0).run();
        } catch (e) {
          if (!String(e).includes("phone_confirmed")) throw e;
          if (phoneConfirmed) throw new HttpError(503, "تأكيد الجوال بانتظار تجهيز قاعدة البيانات");
          await env.DB.prepare("INSERT INTO customers(id,name,phone,token_hash) VALUES (?,?,?,?)")
            .bind(id, clean(body.name, 120), phone, await sha256(token)).run();
        }
        if (phoneConfirmed) await logEvent(env, "customer_phone_self_confirmed", "customer", id, "self_confirmed");
        return json({ ok: true, customer: { id, name: clean(body.name, 120), phone,
          phoneConfirmed, phoneConfirmationMethod: phoneConfirmed ? "self_confirmed" : null }, token }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/customers/phone-confirmation") {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request);
        await requireCustomerPhoneConfirmed(env, customer, body);
        return json({ ok: true, customer: { id: customer.id, name: customer.name, phone: customer.phone,
          phoneConfirmed: true, phoneConfirmedAt: customer.phone_confirmed_at,
          phoneConfirmationMethod: "self_confirmed" } }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/providers") {
        await assertRateLimit(env, request, "provider_register", 10, 60);
        const body = await bodyJson(request); requireFields(body, ["name", "category", "phone"]);
        if (!CATEGORIES.has(body.category)) throw new HttpError(400, "التخصص مو صالح");
        const phone = normalizeSaudiPhone(body.phone);
        if (!phone) throw new HttpError(400, "اكتب رقم جوال سعودي صحيح يبدأ بـ05");
        const duplicate = await env.DB.prepare("SELECT id,approved FROM providers WHERE phone=? AND category=?")
          .bind(phone, body.category).first();
        if (duplicate) throw new HttpError(409, "هالرقم مسجل من قبل بنفس التخصص، تواصل مع الدعم لتفعيل حسابك بدل إنشاء حساب مكرر");
        const id = crypto.randomUUID(), token = randomToken();
        const crNumber = clean(body.crNumber, 40), portfolioUrl = clean(body.portfolioUrl, 500), serviceAreas = maskContactLeaks(body.serviceAreas, 300);
        if (portfolioUrl && !/^https:\/\//i.test(portfolioUrl)) throw new HttpError(400, "رابط صور الأعمال لازم يبدأ بـ https");
        const verificationStatus = (crNumber || portfolioUrl) ? "بانتظار التوثيق" : "غير موثق";
        await ensureWhatsAppSchema(env);
        await ensureEmailSchema(env);
        const providerEmail = body.email ? validEmail(body.email) : "";
        if (body.email && !providerEmail) throw new HttpError(400, "اكتب بريداً إلكترونياً صحيحاً أو اتركه فاضياً");
        if (body.emailOptIn && !providerEmail) throw new HttpError(400, "اكتب بريدك الإلكتروني حتى نفعل إشعارات الإيميل");
        try {
          await env.DB.prepare(`INSERT INTO providers(id,name,category,phone,district,token_hash,cr_number,portfolio_url,service_areas,verification_status,whatsapp_opt_in,whatsapp_opted_at,email,email_opt_in,email_opted_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,CASE WHEN ?=1 THEN datetime('now') ELSE NULL END,?,?,CASE WHEN ?=1 THEN datetime('now') ELSE NULL END)`).bind(id, clean(body.name, 160), body.category, phone, clean(body.district, 120),
            await sha256(token), crNumber, portfolioUrl, serviceAreas, verificationStatus, body.whatsappOptIn ? 1 : 0, body.whatsappOptIn ? 1 : 0,
            providerEmail, body.emailOptIn ? 1 : 0, body.emailOptIn ? 1 : 0).run();
        } catch (e) {
          if (!String(e).includes("cr_number")) throw e;
          await env.DB.prepare("INSERT INTO providers(id,name,category,phone,district,token_hash) VALUES (?,?,?,?,?,?)")
            .bind(id, clean(body.name, 160), body.category, phone, clean(body.district, 120), await sha256(token)).run();
        }
        await notify(env, "admin", "", "provider_registered", "مزود جديد بانتظار الاعتماد", `${clean(body.name, 160)} — ${body.category}`);
        await logEvent(env, "provider_registered", "provider", id, body.category);
        return json({ ok: true, provider: { id, name: clean(body.name, 160), category: body.category, approved: 0, verificationStatus, whatsapp_opt_in: body.whatsappOptIn ? 1 : 0, email: providerEmail, email_opt_in: body.emailOptIn ? 1 : 0 }, token }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/providers/claim") {
        await assertRateLimit(env, request, "provider_claim", 10, 60);
        const body = await bodyJson(request); requireFields(body, ["phone", "category", "code"]);
        const phone = normalizeSaudiPhone(body.phone);
        if (!phone || !CATEGORIES.has(body.category)) throw new HttpError(400, "اكتب رقم الجوال والتخصص ورمز التفعيل صح");
        let provider;
        try {
          provider = await env.DB.prepare(`SELECT id,name,category,approved,activation_code_hash,activation_expires_at
            FROM providers WHERE phone=? AND category=?`).bind(phone, body.category).first();
        } catch { throw new HttpError(503, "تفعيل حسابات المزودين بانتظار migration 0006"); }
        const codeHash = await sha256(clean(body.code, 40).toUpperCase());
        if (!provider || !provider.activation_code_hash || !timingSafeEqual(codeHash, provider.activation_code_hash) ||
            Date.parse(provider.activation_expires_at || "") <= Date.now()) {
          throw new HttpError(401, "رمز التفعيل مو صالح أو منتهي، اطلب رمزاً جديداً من الإدارة");
        }
        const token = randomToken();
        await ensureWhatsAppSchema(env);
        await ensureEmailSchema(env);
        const claimEmail = body.email ? validEmail(body.email) : "";
        if (body.email && !claimEmail) throw new HttpError(400, "اكتب بريداً إلكترونياً صحيحاً أو اتركه فاضياً");
        if (body.emailOptIn && !claimEmail) throw new HttpError(400, "اكتب بريدك الإلكتروني حتى نفعل إشعارات الإيميل");
        await env.DB.prepare(`UPDATE providers SET token_hash=?,account_activated=1,
          whatsapp_opt_in=?,whatsapp_opted_at=CASE WHEN ?=1 THEN datetime('now') ELSE whatsapp_opted_at END,
          whatsapp_opt_out_at=CASE WHEN ?=1 THEN NULL ELSE whatsapp_opt_out_at END,
          email=CASE WHEN ?<>'' THEN ? ELSE email END,
          email_opt_in=?,email_opted_at=CASE WHEN ?=1 THEN datetime('now') ELSE email_opted_at END,
          email_opt_out_at=CASE WHEN ?=1 THEN NULL ELSE email_opt_out_at END,
          activation_code_hash=NULL,activation_expires_at=NULL,updated_at=datetime('now') WHERE id=?`)
          .bind(await sha256(token), body.whatsappOptIn ? 1 : 0, body.whatsappOptIn ? 1 : 0, body.whatsappOptIn ? 1 : 0,
            claimEmail, claimEmail, body.emailOptIn ? 1 : 0, body.emailOptIn ? 1 : 0, body.emailOptIn ? 1 : 0, provider.id).run();
        await logEvent(env, "provider_claimed", "provider", provider.id, provider.category);
        return json({ ok: true, provider: { id: provider.id, name: provider.name, category: provider.category, approved: provider.approved, whatsapp_opt_in: body.whatsappOptIn ? 1 : 0, email: claimEmail, email_opt_in: body.emailOptIn ? 1 : 0 }, token }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/providers/whatsapp-opt-in") {
        const provider = await providerAuth(request, env);
        const body = await bodyJson(request);
        const optIn = body.optIn ? 1 : 0;
        await ensureWhatsAppSchema(env);
        await env.DB.prepare(`UPDATE providers SET whatsapp_opt_in=?,
          whatsapp_opted_at=CASE WHEN ?=1 THEN datetime('now') ELSE whatsapp_opted_at END,
          whatsapp_opt_out_at=CASE WHEN ?=1 THEN NULL ELSE datetime('now') END,
          updated_at=datetime('now') WHERE id=?`).bind(optIn, optIn, optIn, provider.id).run();
        await logEvent(env, optIn ? "whatsapp_opt_in" : "whatsapp_opt_out", "provider", provider.id, provider.category);
        return json({ ok: true, whatsappOptIn: !!optIn, whatsapp: await whatsappSettings(env) }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/providers/email-opt-in") {
        const provider = await providerAuth(request, env);
        const body = await bodyJson(request);
        const optIn = body.optIn ? 1 : 0;
        await ensureEmailSchema(env);
        const email = body.email === undefined ? validEmail(provider.email || "") : validEmail(body.email);
        if (body.email && !email) throw new HttpError(400, "اكتب بريداً إلكترونياً صحيحاً");
        if (optIn && !email) throw new HttpError(400, "اكتب بريدك الإلكتروني حتى نفعل إشعارات الإيميل");
        await env.DB.prepare(`UPDATE providers SET email=?,email_opt_in=?,
          email_opted_at=CASE WHEN ?=1 THEN datetime('now') ELSE email_opted_at END,
          email_opt_out_at=CASE WHEN ?=1 THEN NULL ELSE datetime('now') END,
          updated_at=datetime('now') WHERE id=?`).bind(email, optIn, optIn, optIn, provider.id).run();
        await logEvent(env, optIn ? "email_opt_in" : "email_opt_out", "provider", provider.id, provider.category);
        return json({ ok: true, email, emailOptIn: !!optIn, emailSettings: await emailSettings(env) }, 200, origin);
      }
      const photoMatch = path.match(/^\/api\/requests\/([^/]+)\/photo$/);
      if (request.method === "GET" && photoMatch) {
        const reqId = decodeURIComponent(photoMatch[1]);
        const row = await env.DB.prepare("SELECT id,customer_id,photo_data_url FROM requests WHERE id=?").bind(reqId).first();
        if (!row) throw new HttpError(404, "الطلب مو موجود");
        let allowed = false;
        if (bearer(request)) {
          try { const c = await customerAuth(request, env); allowed = c.id === row.customer_id; } catch { allowed = false; }
        }
        if (!allowed && request.headers.get("x-provider-token")) {
          try {
            const prov = await providerAuth(request, env);
            const inv = await env.DB.prepare(`SELECT 1 AS ok FROM request_invitations WHERE request_id=? AND provider_id=?
              UNION SELECT 1 FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id WHERE r.id=? AND q.provider_id=? LIMIT 1`)
              .bind(reqId, prov.id, reqId, prov.id).first();
            allowed = !!inv;
          } catch { allowed = false; }
        }
        if (!allowed) throw new HttpError(403, "ما عندك صلاحية تشوف صورة هالطلب");
        return json({ ok: true, photoDataUrl: row.photo_data_url || "" }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/requests") {
        await assertRateLimit(env, request, "request_create", 30, 60);
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request);
        await requireCustomerPhoneConfirmed(env, customer, body);
        requireFields(body, ["type", "category", "description", "district"]);
        if (!TYPES.has(body.type) || !CATEGORIES.has(body.category)) throw new HttpError(400, "نوع الطلب أو التخصص مو صالح");
        const photo = clean(body.photoDataUrl, 520_000);
        if (String(body.photoDataUrl || "").length > 520_000)
          throw new HttpError(413, "الصورة كبيرة مرة، صغّرها أو اختر صورة أخف وحاول مرة ثانية");
        if (photo && !/^data:image\/(png|jpeg|jpg|webp);base64,/.test(photo)) throw new HttpError(400, "صيغة الصورة مو مدعومة");
        const urgency = body.type === "صيانة" ? clean(body.maintenanceUrgency, 20) || "عادي" : "عادي";
        if (!["عادي", "طارئ"].includes(urgency)) throw new HttpError(400, "اختر صيانة عادية أو طارئة");
        const mSettings = await maintenanceSettings(env);
        const visitFee = body.type === "صيانة" && mSettings.visitFeeEnabled
          ? (urgency === "طارئ" ? mSettings.emergencyVisitFeeAmount : mSettings.visitFeeAmount) : 0;
        const slaMinutes = body.type === "صيانة" && urgency === "طارئ"
          ? mSettings.emergencySlaMinutes : mSettings.normalResponseSlaMinutes;
        const responseDueAt = new Date(Date.now() + slaMinutes * 60000).toISOString();
        const id = crypto.randomUUID();
        const code = "MP-" + Math.floor(1000 + Math.random() * 9000) + "-" + id.slice(0, 4).toUpperCase();
        try {
          await env.DB.prepare(`INSERT INTO requests(id,code,customer_id,request_type,category,description,dimensions,district,photo_data_url,is_demo,
            maintenance_urgency,visit_fee_amount,visit_fee_deduct_on_completion,visit_fee_status,payment_mode,
            response_due_at,emergency_sla_minutes)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, code, customer.id, body.type, body.category, maskContactLeaks(body.description, 2000),
            maskContactLeaks(body.dimensions, 200), clean(body.district, 200), photo || null, customer.is_demo ? 1 : 0,
            urgency, visitFee, visitFee > 0 && mSettings.deductVisitFeeOnCompletion ? 1 : 0,
            visitFee > 0 ? "مستحقة للمزود مباشرة" : "غير مستحقة", "provider_direct",
            responseDueAt, body.type === "صيانة" && urgency === "طارئ" ? slaMinutes : 0).run();
        } catch (e) {
          if (!String(e).includes("maintenance_urgency")) throw e;
          await env.DB.prepare(`INSERT INTO requests(id,code,customer_id,request_type,category,description,dimensions,district,photo_data_url,is_demo)
            VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(id, code, customer.id, body.type, body.category, maskContactLeaks(body.description, 2000),
            maskContactLeaks(body.dimensions, 200), clean(body.district, 200), photo || null, customer.is_demo ? 1 : 0).run();
        }
        const invitedIds = await inviteProviders(env, { id, category: body.category, is_demo: customer.is_demo ? 1 : 0 });
        for (const pid of invitedIds) await notify(env, "provider", pid, "new_request",
          urgency === "طارئ" ? "طلب صيانة طارئ يحتاج رد سريع" : "وصلك طلب جديد للتسعير الأعمى",
          `${code} — ${body.type} ${body.category} — هدف أول رد ${slaMinutes} دقيقة`, id);
        await notify(env, "admin", "", "new_request", "طلب جديد", `${code} — ${body.type} ${body.category} — مدعوون: ${invitedIds.length}`, id);
        const whatsapp = customer.is_demo ? { queued: 0, waitingConfig: 0, skippedNoOptIn: invitedIds.length, sent: 0, failed: 0 }
          : await queueWhatsAppForInvited(env, { id, code }, invitedIds);
        const email = customer.is_demo ? { queued: 0, waitingConfig: 0, skippedNoOptIn: invitedIds.length, sent: 0, failed: 0 }
          : await queueEmailForInvited(env, { id, code }, invitedIds);
        await logEvent(env, "request_created", "request", id, code);
        return json({ ok: true, request: { id, code, invited: invitedIds.length, whatsapp, email, maintenanceUrgency: urgency, visitFeeAmount: visitFee, paymentMode: "provider_direct", responseDueAt, slaMinutes } }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/quotes") {
        const provider = await providerAuth(request, env);
        if (!provider.approved) throw new HttpError(403, "المزود بانتظار اعتماد الإدارة");
        const body = await bodyJson(request); requireFields(body, ["requestId"]);
        const price = Number(body.price);
        if (!Number.isFinite(price) || price <= 0 || price > 100000000) throw new HttpError(400, "حط سعر صحيح");
        if (!clean(body.duration, 120) || !clean(body.warranty, 200)) throw new HttpError(400, "اكتب مدة التنفيذ والضمان مع عرضك");
        const partsAmount = moneyAmount(body.partsAmount || 0, "قيمة قطع الغيار");
        const partsMarginPercent = Number(body.partsMarginPercent || 0);
        if (!Number.isFinite(partsMarginPercent) || partsMarginPercent < 0 || partsMarginPercent > 1000) throw new HttpError(400, "نسبة هامش قطع الغيار مو صالحة");
        const partsMarginAmount = body.partsMarginAmount === undefined
          ? Math.round(partsAmount * partsMarginPercent) / 100
          : moneyAmount(body.partsMarginAmount, "هامش قطع الغيار");
        const invited = await env.DB.prepare(`SELECT r.id,r.is_demo,r.customer_id,r.code FROM request_invitations i JOIN requests r ON r.id=i.request_id
          WHERE i.request_id=? AND i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض'`)
          .bind(body.requestId, provider.id).first();
        if (!invited) throw new HttpError(403, "هالطلب مو متاح لهالمزود");
        const id = crypto.randomUUID();
        try {
          const inserted = await env.DB.prepare(`INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo,parts_amount,parts_margin_amount,parts_margin_percent)
            SELECT ?,?,?,?,?,?,?,?,?,? WHERE EXISTS (
              SELECT 1 FROM request_invitations i JOIN requests r ON r.id=i.request_id
              WHERE i.request_id=? AND i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض')`)
            .bind(id, body.requestId, provider.id, price, maskContactLeaks(body.duration, 120), maskContactLeaks(body.warranty, 200),
              invited.is_demo || provider.is_demo ? 1 : 0, partsAmount, partsMarginAmount, partsMarginPercent,
              body.requestId, provider.id).run();
          if (!inserted.meta?.changes) throw new HttpError(409, "الطلب أُغلق أو تم اختيار عرض قبل وصول عرضك");
        } catch (e) {
          if (e instanceof HttpError) throw e;
          if (String(e).includes("UNIQUE")) throw new HttpError(409, "قدّمت عرض على هالطلب من قبل");
          throw e;
        }
        try { await env.DB.prepare("UPDATE requests SET first_quote_at=COALESCE(first_quote_at,datetime('now')) WHERE id=?").bind(body.requestId).run(); } catch {}
        try { await env.DB.prepare("UPDATE request_invitations SET responded_at=COALESCE(responded_at,datetime('now')) WHERE request_id=? AND provider_id=?").bind(body.requestId, provider.id).run(); } catch {}
        await notify(env, "customer", invited.customer_id, "new_quote", "وصلك عرض أعمى جديد", `طلبك ${invited.code} — قارن العروض واختر الأنسب`, body.requestId);
        await logEvent(env, "quote_submitted", "quote", id, invited.code);
        return json({ ok: true, quote: { id } }, 201, origin);
      }
      const choose = path.match(/^\/api\/requests\/([^/]+)\/choose$/);
      if (request.method === "POST" && choose) {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request); requireFields(body, ["quoteId"]);
        const quote = await env.DB.prepare(`SELECT q.id,q.provider_id,r.code FROM quotes q JOIN requests r ON r.id=q.request_id
          JOIN providers p ON p.id=q.provider_id WHERE q.id=? AND q.request_id=? AND r.customer_id=? AND r.chosen_quote_id IS NULL AND p.approved=1`)
          .bind(body.quoteId, choose[1], customer.id).first();
        if (!quote) throw new HttpError(404, "العرض مو موجود أو تم الاختيار من قبل");
        const chosen = await env.DB.prepare(`UPDATE requests SET chosen_quote_id=?,status='تم اختيار مزود',
          chosen_at=datetime('now'),final_amount=(SELECT price FROM quotes WHERE id=?),updated_at=datetime('now')
          WHERE id=? AND customer_id=? AND chosen_quote_id IS NULL`)
          .bind(body.quoteId, body.quoteId, choose[1], customer.id).run();
        if (!chosen.meta?.changes) throw new HttpError(409, "تم اختيار عرض من قبل، حدّث الصفحة وشوف النتيجة");
        await notify(env, "provider", quote.provider_id, "quote_chosen", "تم اختيار عرضك", `طلب ${quote.code} — ظهرت بيانات التواصل بينك وبين العميل الحين`, choose[1]);
        await notify(env, "admin", "", "quote_chosen", "تم اختيار عرض", `طلب ${quote.code}`, choose[1]);
        try { await env.DB.prepare(`UPDATE requests SET visit_fee_status=CASE WHEN visit_fee_amount>0 THEN 'مستحقة للمزود مباشرة' ELSE visit_fee_status END WHERE id=?`).bind(choose[1]).run(); } catch {}
        await logEvent(env, "quote_chosen", "request", choose[1], quote.code);
        return json({ ok: true }, 200, origin);
      }
      const rating = path.match(/^\/api\/requests\/([^/]+)\/rating$/);
      if (request.method === "POST" && rating) {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request);
        const stars = Number(body.stars);
        if (!Number.isInteger(stars) || stars < 1 || stars > 5) throw new HttpError(400, "التقييم من 1 إلى 5");
        if (body.completed !== true) throw new HttpError(400, "أكّد اكتمال الشغل أولاً قبل التقييم");
        const confirmedFinalAmount = moneyAmount(body.finalAmount, "قيمة الشغل النهائية");
        if (confirmedFinalAmount <= 0) throw new HttpError(400, "أكّد قيمة الشغل النهائية قبل التقييم والعمولة");
        const row = await env.DB.prepare(`SELECT r.id,r.is_demo,r.status,r.request_type,r.visit_fee_amount,r.visit_fee_deduct_on_completion,
          q.provider_id,q.price,q.parts_amount,q.parts_margin_amount,q.parts_margin_percent,
          r.customer_confirmed_amount,r.provider_confirmed_amount,r.amount_status,p.created_at AS provider_created_at
          FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id JOIN providers p ON p.id=q.provider_id
          WHERE r.id=? AND r.customer_id=?`).bind(rating[1], customer.id).first();
        if (!row) throw new HttpError(404, "اختر عرض أولاً قبل التقييم");
        if (row.provider_confirmed_amount == null) {
          throw new HttpError(409, "المزود لازم يؤكد قيمة الشغل النهائية أولاً، وبعدها قيّم ونسجل العمولة على القيمة المؤكدة");
        }
        if (Math.abs(Number(row.provider_confirmed_amount) - confirmedFinalAmount) > 0.01) {
          await env.DB.prepare(`UPDATE requests SET customer_confirmed_amount=?,amount_status='فيه اختلاف يحتاج مراجعة الإدارة',updated_at=datetime('now') WHERE id=?`)
            .bind(confirmedFinalAmount, row.id).run();
          await notify(env, "admin", "", "amount_mismatch", "اختلاف بقيمة الشغل", `طلب ${row.id} يحتاج مراجعة قبل العمولة`, row.id);
          throw new HttpError(409, "قيمة الشغل اللي أكدتها تختلف عن قيمة المزود، أرسلناها لمراجعة الإدارة وما سجلنا عمولة بعد");
        }
        const existingRating = await env.DB.prepare("SELECT id FROM ratings WHERE request_id=?").bind(row.id).first();
        if (existingRating) throw new HttpError(409, "قيّمت هالطلب من قبل، تواصل مع الدعم إذا تحتاج تصحيح");
        await env.DB.prepare(`INSERT INTO ratings(id,request_id,customer_id,provider_id,stars,is_demo) VALUES (?,?,?,?,?,?)`)
          .bind(crypto.randomUUID(), row.id, customer.id, row.provider_id, stars, row.is_demo).run();
        await env.DB.prepare(`UPDATE requests SET status='مكتمل',completed_at=datetime('now'),
          final_amount=?,customer_confirmed_amount=?,amount_status='مؤكدة من الطرفين',
          visit_fee_status=CASE WHEN visit_fee_amount>0 AND visit_fee_deduct_on_completion=1 THEN 'مخصومة من قيمة الشغل' ELSE visit_fee_status END,
          updated_at=datetime('now') WHERE id=?`).bind(confirmedFinalAmount, confirmedFinalAmount, row.id).run();
        if (!row.is_demo) {
          try {
            const ageDays = (Date.now() - Date.parse(row.provider_created_at || new Date().toISOString())) / 86400000;
            const rate = ageDays <= 31 ? 0.05 : 0.03;
            const amount = Math.round(confirmedFinalAmount * rate * 100) / 100;
            if (amount > 0) {
              const invoiceId = crypto.randomUUID();
              const invoiceNo = "INV-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + invoiceId.slice(0, 6).toUpperCase();
              const visitNote = Number(row.visit_fee_amount || 0) > 0
                ? `؛ رسوم زيارة ${row.visit_fee_amount} ر.س ${row.visit_fee_deduct_on_completion ? "مخصومة من قيمة الشغل" : "مستحقة للمزود مباشرة"}` : "";
              const partsNote = Number(row.parts_amount || 0) > 0
                ? `؛ قطع غيار ${row.parts_amount} ر.س وهامش مسجل ${row.parts_margin_amount || 0} ر.س` : "";
              const dueAt = commissionDueDate(await operationSettings(env));
              let inserted;
              try {
                inserted = await env.DB.prepare(`INSERT OR IGNORE INTO invoices
                  (id,invoice_no,provider_id,request_id,kind,amount,currency,payment_method,payment_url,due_at,notes,source_type,source_id,source_period,gross_amount,commission_rate)
                  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(invoiceId, invoiceNo, row.provider_id, row.id, "commission", amount,
                  "SAR", "manual", await settingValue(env, "payment_link", ""), dueAt,
                  `عمولة ${rate * 100}% من طلب مكتمل${visitNote}${partsNote}; الدفع للمزود مباشرة والعمولة بفاتورة`,
                  "request", row.id, "", confirmedFinalAmount, rate * 100).run();
              } catch {
                inserted = await env.DB.prepare(`INSERT OR IGNORE INTO invoices
                  (id,invoice_no,provider_id,request_id,kind,amount,currency,payment_method,payment_url,due_at,notes)
                  VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(invoiceId, invoiceNo, row.provider_id, row.id, "commission", amount,
                  "SAR", "manual", await settingValue(env, "payment_link", ""), dueAt,
                  `عمولة ${rate * 100}% من طلب مكتمل${visitNote}${partsNote}`).run();
              }
              if (inserted.meta?.changes) {
                if (dueAt) await recordCollectionEvent(env, invoiceId, row.provider_id, "due_scheduled", `${invoiceNo};due_at=${dueAt}`);
                await notify(env, "provider", row.provider_id, "invoice", "عندك فاتورة عمولة جديدة",
                  `${invoiceNo} — المبلغ ${amount} SAR${dueAt ? ` — الاستحقاق ${dueAt}` : ""}`);
              }
            }
          } catch { /* الفواتير قبل migration 0003/0006 لا تكسر التقييم */ }
        }
        await notify(env, "provider", row.provider_id, "rating", "وصلك تقييم جديد", `تقييمك ${stars} من 5`, row.id);
        await logEvent(env, "rating_submitted", "request", row.id, String(stars));
        return json({ ok: true }, 200, origin);
      }

      const confirmAmount = path.match(/^\/api\/requests\/([^/]+)\/confirm-amount$/);
      if (request.method === "POST" && confirmAmount) {
        const body = await bodyJson(request);
        const amount = moneyAmount(body.finalAmount, "قيمة الشغل النهائية");
        if (amount <= 0) throw new HttpError(400, "أكّد قيمة الشغل النهائية");
        if (bearer(request)) {
          const customer = await customerAuth(request, env);
          const row = await env.DB.prepare(`SELECT r.id,r.provider_confirmed_amount FROM requests r
            WHERE r.id=? AND r.customer_id=? AND r.chosen_quote_id IS NOT NULL`).bind(confirmAmount[1], customer.id).first();
          if (!row) throw new HttpError(404, "الطلب مو موجود أو ما اخترت عرض بعد");
          const mismatch = row.provider_confirmed_amount != null && Math.abs(Number(row.provider_confirmed_amount) - amount) > 0.01;
          await env.DB.prepare(`UPDATE requests SET customer_confirmed_amount=?,
            final_amount=CASE WHEN provider_confirmed_amount IS NOT NULL AND ABS(provider_confirmed_amount-?)<=0.01 THEN ? ELSE final_amount END,
            amount_status=?,updated_at=datetime('now') WHERE id=?`)
            .bind(amount, amount, amount, mismatch ? "فيه اختلاف يحتاج مراجعة الإدارة" : (row.provider_confirmed_amount != null ? "مؤكدة من الطرفين" : "بانتظار التأكيد"), row.id).run();
          if (mismatch) await notify(env, "admin", "", "amount_mismatch", "اختلاف بقيمة الشغل", `طلب ${row.id} يحتاج مراجعة`, row.id);
          return json({ ok: true, amountStatus: mismatch ? "فيه اختلاف يحتاج مراجعة الإدارة" : "بانتظار التأكيد" }, 200, origin);
        }
        const provider = await providerAuth(request, env);
        const row = await env.DB.prepare(`SELECT r.id,r.customer_id,r.customer_confirmed_amount FROM requests r
          JOIN quotes q ON q.id=r.chosen_quote_id WHERE r.id=? AND q.provider_id=?`).bind(confirmAmount[1], provider.id).first();
        if (!row) throw new HttpError(403, "تأكيد القيمة للمزود المختار بس");
        const mismatch = row.customer_confirmed_amount != null && Math.abs(Number(row.customer_confirmed_amount) - amount) > 0.01;
        await env.DB.prepare(`UPDATE requests SET provider_confirmed_amount=?,
          final_amount=CASE WHEN customer_confirmed_amount IS NOT NULL AND ABS(customer_confirmed_amount-?)<=0.01 THEN ? ELSE final_amount END,
          amount_status=?,updated_at=datetime('now') WHERE id=?`)
          .bind(amount, amount, amount, mismatch ? "فيه اختلاف يحتاج مراجعة الإدارة" : (row.customer_confirmed_amount != null ? "مؤكدة من الطرفين" : "بانتظار التأكيد"), row.id).run();
        await notify(env, "customer", row.customer_id, "amount_confirmation", "المزود أكد قيمة الشغل",
          `القيمة ${amount} ر.س، أكدها من طلبك قبل التقييم حتى تنحسب العمولة صح`, row.id);
        if (mismatch) await notify(env, "admin", "", "amount_mismatch", "اختلاف بقيمة الشغل", `طلب ${row.id} يحتاج مراجعة`, row.id);
        return json({ ok: true, amountStatus: mismatch ? "فيه اختلاف يحتاج مراجعة الإدارة" : "بانتظار التأكيد" }, 200, origin);
      }
      const requestMessage = path.match(/^\/api\/requests\/([^/]+)\/messages$/);
      if (request.method === "POST" && requestMessage) {
        await assertRateLimit(env, request, "request_message", 60, 60);
        const body = await bodyJson(request);
        const text = maskContactLeaks(body.body, 1000);
        if (!text) throw new HttpError(400, "اكتب رسالتك");
        let senderType = "", senderId = "", recipientType = "", recipientId = "";
        if (bearer(request)) {
          const customer = await customerAuth(request, env);
          const row = await env.DB.prepare(`SELECT r.id,q.provider_id FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id
            WHERE r.id=? AND r.customer_id=?`).bind(requestMessage[1], customer.id).first();
          if (!row) throw new HttpError(403, "المحادثة تفتح بعد اختيار العرض بس");
          senderType = "customer"; senderId = customer.id; recipientType = "provider"; recipientId = row.provider_id;
        } else {
          const provider = await providerAuth(request, env);
          const row = await env.DB.prepare(`SELECT r.id,r.customer_id FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id
            WHERE r.id=? AND q.provider_id=?`).bind(requestMessage[1], provider.id).first();
          if (!row) throw new HttpError(403, "المحادثة للمزود المختار بس");
          senderType = "provider"; senderId = provider.id; recipientType = "customer"; recipientId = row.customer_id;
        }
        const id = crypto.randomUUID();
        try {
          await env.DB.prepare("INSERT INTO request_messages(id,request_id,sender_type,sender_id,body) VALUES (?,?,?,?,?)")
            .bind(id, requestMessage[1], senderType, senderId, text).run();
        } catch { throw new HttpError(503, "محادثة الطلب بانتظار migration 0007"); }
        await notify(env, recipientType, recipientId, "request_message", "رسالة جديدة داخل طلبك", "افتح الطلب ورد من داخل التطبيق", requestMessage[1]);
        return json({ ok: true, message: { id, senderType, body: text } }, 201, origin);
      }
      const offPlatform = path.match(/^\/api\/requests\/([^/]+)\/report-off-platform$/);
      if (request.method === "POST" && offPlatform) {
        const body = await bodyJson(request);
        let reporterType = "", reporterId = "";
        if (bearer(request)) { const c = await customerAuth(request, env); reporterType = "customer"; reporterId = c.id; }
        else { const pr = await providerAuth(request, env); reporterType = "provider"; reporterId = pr.id; }
        const id = crypto.randomUUID();
        try {
          await env.DB.prepare("INSERT INTO off_platform_reports(id,request_id,reporter_type,reporter_id,details) VALUES (?,?,?,?,?)")
            .bind(id, offPlatform[1], reporterType, reporterId, maskContactLeaks(body.details, 1000)).run();
        } catch { throw new HttpError(503, "تقارير الخروج بره التطبيق بانتظار migration 0007"); }
        await notify(env, "admin", "", "off_platform_report", "بلاغ خروج بره التطبيق", `طلب ${offPlatform[1]}`, offPlatform[1]);
        return json({ ok: true, report: { id, status: "جديد" } }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/maintenance/contracts") {
        await assertRateLimit(env, request, "maintenance_contract", 20, 60);
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request);
        await requireCustomerPhoneConfirmed(env, customer, body);
        requireFields(body, ["facilityName", "category"]);
        if (!CATEGORIES.has(body.category)) throw new HttpError(400, "التخصص مو صالح");
        let plan = null;
        if (body.planId) {
          try { plan = await env.DB.prepare("SELECT * FROM maintenance_plans WHERE id=? AND active=1").bind(clean(body.planId, 80)).first(); }
          catch { throw new HttpError(503, "عقود الصيانة بانتظار migration 0007"); }
          if (!plan) throw new HttpError(404, "خطة الصيانة مو موجودة أو موقوفة");
          if (plan.category !== body.category) throw new HttpError(400, "الخطة ما تناسب التخصص المختار");
        }
        const monthlyPrice = plan ? Number(plan.monthly_price) : moneyAmount(body.monthlyPrice, "قيمة العقد الشهري");
        const visits = plan ? Number(plan.visits_per_month) : Number(body.visitsPerMonth || 1);
        if (!Number.isInteger(visits) || visits < 1 || visits > 31) throw new HttpError(400, "عدد الزيارات الشهرية مو صالح");
        const id = crypto.randomUUID();
        const code = "MC-" + id.slice(0, 6).toUpperCase();
        try {
          await env.DB.prepare(`INSERT INTO maintenance_contracts
            (id,code,customer_id,plan_id,facility_name,category,city,district,monthly_price,currency,visits_per_month,notes)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, code, customer.id, plan?.id || null,
            maskContactLeaks(body.facilityName, 160), body.category, clean(body.city, 80) || plan?.city || "الرياض",
            clean(body.district, 160), monthlyPrice, plan?.currency || "SAR", visits,
            maskContactLeaks(body.notes, 500)).run();
        } catch (e) {
          if (String(e).includes("maintenance_contracts")) throw new HttpError(503, "عقود الصيانة بانتظار migration 0007");
          throw e;
        }
        await notify(env, "admin", "", "maintenance_contract", "طلب عقد صيانة شهري جديد", `${code} — ${body.category}`);
        await logEvent(env, "maintenance_contract_requested", "maintenance_contract", id, code);
        return json({ ok: true, contract: { id, code, status: "بانتظار التفعيل", paymentStatus: "غير مدفوعة", paymentMode: "provider_direct" } }, 201, origin);
      }
      const partsRecord = path.match(/^\/api\/requests\/([^/]+)\/parts$/);
      if (request.method === "POST" && partsRecord) {
        const provider = await providerAuth(request, env);
        const body = await bodyJson(request);
        const partsAmount = moneyAmount(body.partsAmount || 0, "قيمة قطع الغيار");
        const partsMarginPercent = Number(body.partsMarginPercent || 0);
        if (!Number.isFinite(partsMarginPercent) || partsMarginPercent < 0 || partsMarginPercent > 1000) throw new HttpError(400, "نسبة هامش قطع الغيار مو صالحة");
        const partsMarginAmount = body.partsMarginAmount === undefined
          ? Math.round(partsAmount * partsMarginPercent) / 100
          : moneyAmount(body.partsMarginAmount, "هامش قطع الغيار");
        let result;
        try {
          result = await env.DB.prepare(`UPDATE quotes SET parts_amount=?,parts_margin_amount=?,parts_margin_percent=?
            WHERE provider_id=? AND id=(SELECT chosen_quote_id FROM requests WHERE id=?)`)
            .bind(partsAmount, partsMarginAmount, partsMarginPercent, provider.id, partsRecord[1]).run();
        } catch { throw new HttpError(503, "تسجيل قطع الغيار بانتظار migration 0007"); }
        if (!result.meta?.changes) throw new HttpError(403, "تسجيل قطع الغيار للمزود المختار بس");
        await logEvent(env, "parts_recorded", "request", partsRecord[1], `${partsAmount}/${partsMarginAmount}`);
        return json({ ok: true, partsAmount, partsMarginAmount, partsMarginPercent }, 200, origin);
      }
      const visitDone = path.match(/^\/api\/maintenance\/visits\/([^/]+)\/complete$/);
      if (request.method === "POST" && visitDone) {
        const provider = await providerAuth(request, env);
        const body = await bodyJson(request);
        const partsAmount = moneyAmount(body.partsAmount || 0, "قيمة قطع الغيار");
        const partsMarginPercent = Number(body.partsMarginPercent || 0);
        if (!Number.isFinite(partsMarginPercent) || partsMarginPercent < 0 || partsMarginPercent > 1000) throw new HttpError(400, "نسبة هامش قطع الغيار مو صالحة");
        const partsMarginAmount = body.partsMarginAmount === undefined
          ? Math.round(partsAmount * partsMarginPercent) / 100
          : moneyAmount(body.partsMarginAmount, "هامش قطع الغيار");
        let result;
        try {
          result = await env.DB.prepare(`UPDATE maintenance_visits SET status='تمت',completed_at=datetime('now'),
            notes=?,parts_amount=?,parts_margin_amount=?,parts_margin_percent=?,updated_at=datetime('now')
            WHERE id=? AND provider_id=? AND status='مجدولة'`)
            .bind(maskContactLeaks(body.notes, 500), partsAmount, partsMarginAmount, partsMarginPercent, visitDone[1], provider.id).run();
        } catch { throw new HttpError(503, "زيارات الصيانة بانتظار migration 0007"); }
        if (!result.meta?.changes) throw new HttpError(403, "هالزيارة مو مسندة لك أو منتهية من قبل");
        await logEvent(env, "maintenance_visit_completed", "maintenance_visit", visitDone[1], provider.id);
        return json({ ok: true }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/notifications/read") {
        const body = await bodyJson(request);
        let type = "", ownerId = "";
        if (bearer(request)) { const c = await customerAuth(request, env); type = "customer"; ownerId = c.id; }
        else if (request.headers.get("x-provider-token")) { const pr = await providerAuth(request, env); type = "provider"; ownerId = pr.id; }
        else throw new HttpError(401, "لازم تسجّل أولاً");
        try {
          if (body.id) await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE id=? AND recipient_type=? AND recipient_id=?").bind(body.id, type, ownerId).run();
          else await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE recipient_type=? AND recipient_id=?").bind(type, ownerId).run();
        } catch { /* قبل migration 0003 */ }
        return json({ ok: true }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/support-tickets") {
        await assertRateLimit(env, request, "support_ticket", 10, 60);
        const body = await bodyJson(request); requireFields(body, ["subject", "message"]);
        let type = "guest", ownerId = "", name = clean(body.name, 120), phone = clean(body.phone, 40);
        if (bearer(request)) { const c = await customerAuth(request, env); type = "customer"; ownerId = c.id; name = name || c.name; phone = phone || c.phone; }
        else if (request.headers.get("x-provider-token")) { const pr = await providerAuth(request, env); type = "provider"; ownerId = pr.id; name = name || pr.name; phone = phone || pr.phone; }
        phone = normalizeSaudiPhone(phone);
        if (!name || !phone) throw new HttpError(400, "اكتب اسمك ورقم جوال سعودي صحيح حتى نرد عليك");
        const id = crypto.randomUUID();
        try {
          await env.DB.prepare(`INSERT INTO support_tickets(id,requester_type,requester_id,name,phone,subject,message) VALUES (?,?,?,?,?,?,?)`)
            .bind(id, type, ownerId, name, phone, clean(body.subject, 200), clean(body.message, 2000)).run();
        } catch { throw new HttpError(503, "الدعم الفني داخل التطبيق بانتظار تفعيل قاعدة البيانات، تواصل واتساب الحين"); }
        await notify(env, "admin", "", "support_ticket", "تذكرة دعم جديدة", clean(body.subject, 200));
        await logEvent(env, "support_ticket_created", "support_ticket", id, clean(body.subject, 200));
        return json({ ok: true, ticket: { id, status: "جديدة" } }, 201, origin);
      }
      if (request.method === "GET" && path === "/api/admin/auth/status") {
        let setupRequired;
        try {
          await ensureAdminSchema(env);
          setupRequired = (await adminAccountCount(env)) === 0;
        } catch {
          throw new HttpError(503, "جداول حساب الإدارة مو جاهزة بقاعدة البيانات، طبّق ترحيل حسابات الإدارة ثم حاول مرة ثانية");
        }
        let account = null;
        try { account = await adminSessionAuth(request, env); } catch { account = null; }
        return json({ ok: true, setupRequired, authenticated: !!account, username: account?.username || null,
          account: publicAdminAccount(account) }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/setup") {
        await assertRateLimit(env, request, "admin_setup", 10, 60);
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز إعداد الإدارة مو صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.password);
        if ((await adminAccountCount(env)) > 0) throw new HttpError(409, "حساب الإدارة الأول موجود من قبل، سجّل دخولك أو استخدم الاسترداد");
        await ensureAdminSchema(env);
        const id = crypto.randomUUID();
        const hashed = await hashAdminPassword(body.password);
        const insertedOwner = await env.DB.prepare(`INSERT INTO admin_accounts
          (id,username,username_norm,password_hash,password_salt,password_iterations,role,permissions,must_change_password)
          SELECT ?,?,?,?,?,?,'owner','["*"]',0 WHERE NOT EXISTS (SELECT 1 FROM admin_accounts)`)
          .bind(id, username, username, hashed.hash, hashed.salt, hashed.iterations).run();
        if (!insertedOwner.meta?.changes) throw new HttpError(409, "حساب الإدارة الأول موجود من قبل، سجّل دخولك أو استخدم الاسترداد");
        const session = await createAdminSession(env, id);
        const account = { id, username, role: "owner", permissions: '["*"]', active: 1, must_change_password: 0 };
        await logAdmin(env, "create_first_admin_account", "admin_account", id, username, account);
        return json({ ok: true, username, account: publicAdminAccount(account),
          sessionToken: session.token, expiresAt: session.expiresAt }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/admin/login") {
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        if (!username || !body.password) throw new HttpError(400, "اكتب اسم حساب الإدارة وكلمة السر");
        await ensureAdminSchema(env);
        await assertAdminLoginNotRateLimited(env, request, username);
        const account = await env.DB.prepare("SELECT * FROM admin_accounts WHERE username_norm=? AND active=1").bind(username).first();
        const valid = await verifyAdminPassword(body.password, account);
        await recordAdminLoginAttempt(env, request, username, valid);
        if (!valid) throw new HttpError(401, "اسم حساب الإدارة أو كلمة السر مو صحيحة");
        await env.DB.prepare("UPDATE admin_accounts SET last_login_at=datetime('now'),updated_at=datetime('now') WHERE id=?").bind(account.id).run();
        const session = await createAdminSession(env, account.id);
        await logAdmin(env, "admin_login", "admin_account", account.id, account.username, account);
        return json({ ok: true, username: account.username, account: publicAdminAccount(account),
          mustChangePassword: !!account.must_change_password,
          sessionToken: session.token, expiresAt: session.expiresAt }, 200, origin);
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
        const account = await adminAuth(request, env, { allowMustChangePassword: true });
        const body = await bodyJson(request);
        validateAdminCredentials(account.username_norm, body.newPassword);
        const stored = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=? AND active=1").bind(account.id).first();
        if (!(await verifyAdminPassword(body.currentPassword, stored))) throw new HttpError(401, "كلمة السر الحالية مو صحيحة");
        const hashed = await hashAdminPassword(body.newPassword);
        await env.DB.prepare(`UPDATE admin_accounts
          SET password_hash=?,password_salt=?,password_iterations=?,must_change_password=0,updated_at=datetime('now') WHERE id=?`)
          .bind(hashed.hash, hashed.salt, hashed.iterations, account.id).run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND id<>? AND revoked_at IS NULL")
          .bind(account.id, account.session_id).run();
        await logAdmin(env, "admin_change_password", "admin_account", account.id, account.username, account);
        return json({ ok: true }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/recovery/reset-password") {
        await assertRateLimit(env, request, "admin_recovery", 10, 60);
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز استرداد الإدارة مو صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.newPassword);
        await ensureAdminSchema(env);
        const account = await env.DB.prepare("SELECT id,username,role FROM admin_accounts WHERE username_norm=?").bind(username).first();
        if (!account) throw new HttpError(404, "حساب الإدارة مو موجود");
        if (account.role !== "owner") throw new HttpError(403, "استرداد رمز الإعداد للمالك الرئيسي بس، والأدمن الإضافي يعيد المالك تعيين كلمة سره من اللوحة");
        const hashed = await hashAdminPassword(body.newPassword);
        await env.DB.prepare(`UPDATE admin_accounts
          SET password_hash=?,password_salt=?,password_iterations=?,active=1,updated_at=datetime('now') WHERE id=?`)
          .bind(hashed.hash, hashed.salt, hashed.iterations, account.id).run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND revoked_at IS NULL")
          .bind(account.id).run();
        await logAdmin(env, "admin_recovery_reset_password", "admin_account", account.id, account.username, account);
        return json({ ok: true }, 200, origin);
      }

      if (request.method === "POST" && path === "/api/admin/import/providers-sheet") {
        await assertRateLimit(env, request, "admin_import", 10, 60);
        let ownerSession = null;
        try { ownerSession = await adminSessionAuth(request, env); } catch { ownerSession = null; }
        if (!recoveryTokenValid(request, env) && !isOwner(ownerSession)) {
          throw new HttpError(401, "استيراد المزودين للمالك الرئيسي أو برمز إعداد الإدارة بس");
        }
        const counts = await importProvidersFromSheet(env);
        return json({ ok: true, message: "تم استيراد المزودين وهم بانتظار الاعتماد والتوثيق", counts }, 200, origin);
      }

      if (path.startsWith("/api/admin/")) {
        const actor = await adminAuth(request, env);
        // مسارات حذف التطبيق/قاعدة البيانات/البيانات الأساسية غير موجودة أصلاً،
        // وأي محاولة لها ممنوعة صراحة حتى على الأدمن الإضافي.
        if (request.method === "DELETE" && /^\/api\/admin\/(app|application|database|data|all|reset|wipe)(\/|$)/.test(path)) {
          throw new HttpError(403, "حذف التطبيق أو قاعدة البيانات أو البيانات الأساسية ممنوع من لوحة الإدارة");
        }
        if (path === "/api/admin/accounts" || path.startsWith("/api/admin/accounts/")) {
          requireOwner(actor);
          if (request.method === "GET" && path === "/api/admin/accounts") {
            const rows = await env.DB.prepare(`SELECT id,username,role,permissions,active,must_change_password,
              last_login_at,created_at,created_by FROM admin_accounts
              ORDER BY CASE role WHEN 'owner' THEN 0 ELSE 1 END,created_at ASC`).all();
            let audit = [];
            try {
              const logs = await env.DB.prepare(`SELECT id,action,entity_type,entity_id,details,actor_id,actor_username,created_at
                FROM admin_actions WHERE entity_type='admin_account' ORDER BY created_at DESC LIMIT 100`).all();
              audit = logs.results || [];
            } catch { audit = []; }
            return json({ ok: true, accounts: (rows.results || []).map(publicAdminAccount), audit,
              permissionLabels: ADMIN_PERMISSION_LABELS }, 200, origin);
          }
          if (request.method === "POST" && path === "/api/admin/accounts") {
            const body = await bodyJson(request);
            const username = normalizeAdminUsername(body.username);
            validateAdminCredentials(username, body.password);
            const permissions = validateAdminPermissions(body.permissions);
            const existing = await env.DB.prepare("SELECT id FROM admin_accounts WHERE username_norm=?").bind(username).first();
            if (existing) throw new HttpError(409, "اسم حساب الإدارة مستخدم من قبل");
            const id = crypto.randomUUID();
            const hashed = await hashAdminPassword(body.password);
            await env.DB.prepare(`INSERT INTO admin_accounts
              (id,username,username_norm,password_hash,password_salt,password_iterations,role,permissions,must_change_password,created_by)
              VALUES (?,?,?,?,?,?,'admin',?,1,?)`)
              .bind(id, username, username, hashed.hash, hashed.salt, hashed.iterations,
                JSON.stringify(permissions), actor.id).run();
            await logAdmin(env, "create_admin_account", "admin_account", id,
              `${username};permissions=${permissions.join(",") || "none"}`, actor);
            const created = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=?").bind(id).first();
            return json({ ok: true, account: publicAdminAccount(created) }, 201, origin);
          }
          const accountMatch = path.match(/^\/api\/admin\/accounts\/([^/]+)(?:\/(reset-password))?$/);
          if (accountMatch) {
            const targetId = decodeURIComponent(accountMatch[1]);
            const target = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=?").bind(targetId).first();
            if (!target) throw new HttpError(404, "حساب الإدارة مو موجود");
            if (target.role === "owner") {
              throw new HttpError(403, "حساب المالك الرئيسي محمي: ما ينحذف ولا يوقف ولا تنخفض صلاحياته ولا تتغير كلمة سره من حساب ثانٍ");
            }
            if (target.id === actor.id) throw new HttpError(403, "ما تقدر تحذف أو توقف حسابك بنفسك من إدارة الحسابات");
            if (request.method === "PATCH" && !accountMatch[2]) {
              const body = await bodyJson(request);
              if (body.role !== undefined && body.role !== "admin") {
                throw new HttpError(403, "ترقية أي حساب لمالك أو تغيير الملكية ممنوعة من اللوحة");
              }
              const permissions = body.permissions === undefined
                ? parseAdminPermissions(target.permissions) : validateAdminPermissions(body.permissions);
              const active = body.active === undefined ? target.active : (body.active ? 1 : 0);
              await env.DB.prepare("UPDATE admin_accounts SET permissions=?,active=?,updated_at=datetime('now') WHERE id=? AND role='admin'")
                .bind(JSON.stringify(permissions), active, target.id).run();
              if (!active) {
                await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND revoked_at IS NULL")
                  .bind(target.id).run();
              }
              await logAdmin(env, active ? "update_admin_account" : "disable_admin_account", "admin_account", target.id,
                `${target.username};active=${active};permissions=${permissions.join(",") || "none"}`, actor);
              const updated = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=?").bind(target.id).first();
              return json({ ok: true, account: publicAdminAccount(updated) }, 200, origin);
            }
            if (request.method === "POST" && accountMatch[2] === "reset-password") {
              const body = await bodyJson(request);
              validateAdminCredentials(target.username_norm, body.password);
              const hashed = await hashAdminPassword(body.password);
              await env.DB.prepare(`UPDATE admin_accounts SET password_hash=?,password_salt=?,password_iterations=?,
                must_change_password=1,updated_at=datetime('now') WHERE id=? AND role='admin'`)
                .bind(hashed.hash, hashed.salt, hashed.iterations, target.id).run();
              await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND revoked_at IS NULL")
                .bind(target.id).run();
              await logAdmin(env, "reset_admin_password", "admin_account", target.id, target.username, actor);
              return json({ ok: true }, 200, origin);
            }
            if (request.method === "DELETE" && !accountMatch[2]) {
              const owners = await env.DB.prepare("SELECT COUNT(*) AS n FROM admin_accounts WHERE role='owner' AND active=1").first();
              if (Number(owners?.n || 0) < 1) throw new HttpError(403, "ما ينحذف أي حساب إدارة بدون مالك رئيسي نشط");
              await env.DB.prepare("DELETE FROM admin_accounts WHERE id=? AND role='admin'").bind(target.id).run();
              await logAdmin(env, "delete_admin_account", "admin_account", target.id, target.username, actor);
              return json({ ok: true }, 200, origin);
            }
          }
          throw new HttpError(404, "هالمسار مو موجود");
        }
        if (request.method === "GET" && path === "/api/admin/overview") {
          try { await ensureOperationsSchema(env); } catch { /* بدائل الاستعلام تحت */ }
          let providers;
          try {
            providers = await env.DB.prepare(`SELECT id,name,category,phone,district,approved,is_demo,created_at,cr_number,portfolio_url,service_areas,verification_status,verified_at,account_activated,whatsapp_opt_in,whatsapp_opted_at,whatsapp_opt_out_at,email,email_opt_in,email_opted_at,email_opt_out_at,suspended_at,suspension_reason,suspended_for_invoice_id
              FROM providers ORDER BY approved ASC, created_at DESC LIMIT 500`).all();
          } catch {
            providers = await env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo,created_at FROM providers ORDER BY approved ASC, created_at DESC LIMIT 500").all();
          }
          const [requests, counts] = await Promise.all([
            env.DB.prepare(`SELECT r.*,c.name AS customer_name,c.phone AS customer_phone,
              (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) AS quote_count,
              (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count
              FROM requests r JOIN customers c ON c.id=r.customer_id ORDER BY r.created_at DESC LIMIT 200`).all(),
            env.DB.prepare(`SELECT (SELECT COUNT(*) FROM requests WHERE is_demo=0) AS requests,(SELECT COUNT(*) FROM providers WHERE is_demo=0) AS providers,
              (SELECT COUNT(*) FROM quotes WHERE is_demo=0) AS quotes,
              (SELECT COUNT(*) FROM requests WHERE chosen_quote_id IS NOT NULL AND is_demo=0) AS chosen,
              (SELECT COUNT(*) FROM requests WHERE status='مكتمل' AND is_demo=0) AS completed,
              (SELECT COUNT(*) FROM providers WHERE approved=1 AND is_demo=0) AS approved_providers,
              (SELECT COUNT(*) FROM providers WHERE approved=0 AND is_demo=0) AS pending_providers,
              (SELECT COALESCE(AVG(stars),0) FROM ratings) AS avg_rating,
              (SELECT COUNT(*) FROM ratings) AS ratings`).first(),
          ]);
          const canProviders = hasAdminPermission(actor, "providers");
          const canRequests = hasAdminPermission(actor, "requests");
          const canInvoices = hasAdminPermission(actor, "invoices");
          const canSupport = hasAdminPermission(actor, "support");
          const canAds = hasAdminPermission(actor, "ads");
          const canMaintenance = hasAdminPermission(actor, "maintenance");
          let metrics = { ...counts }, invoices = [], tickets = [], events = [], errors = [], adminNotifications = [];
          try {
            const extra = await env.DB.prepare(`SELECT
              (SELECT COUNT(*) FROM providers WHERE verification_status='موثق') AS verified_providers,
              (SELECT COALESCE(SUM(amount),0) FROM invoices WHERE status='مدفوعة') AS paid_total,
              (SELECT COALESCE(SUM(amount),0) FROM invoices WHERE status='مدفوعة' AND kind='commission') AS commission_paid,
              (SELECT COALESCE(SUM(amount),0) FROM invoices WHERE status IN ('غير مدفوعة','بانتظار التأكيد')) AS unpaid_total,
              (SELECT COUNT(*) FROM support_tickets WHERE status IN ('جديدة','قيد المعالجة')) AS open_tickets`).first();
            metrics = { ...counts, ...extra };
            const inv = await env.DB.prepare(`SELECT v.*,p.name AS provider_name FROM invoices v LEFT JOIN providers p ON p.id=v.provider_id
              ORDER BY v.created_at DESC LIMIT 200`).all();
            invoices = canInvoices ? (inv.results || []).map(publicInvoice) : [];
            if (canSupport) {
              const tk = await env.DB.prepare("SELECT * FROM support_tickets ORDER BY created_at DESC LIMIT 100").all();
              tickets = (tk.results || []).map(publicTicket);
            }
            if (isOwner(actor)) {
              const ev = await env.DB.prepare("SELECT * FROM app_events ORDER BY created_at DESC LIMIT 50").all();
              events = ev.results || [];
              const er = await env.DB.prepare("SELECT * FROM error_events ORDER BY created_at DESC LIMIT 50").all();
              errors = er.results || [];
              adminNotifications = await listNotifications(env, "admin", "");
            }
          } catch { /* قبل migration 0003: لوحة الأرقام الأساسية بس */ }
          metrics.conversion = metrics.requests ? Math.round((Number(metrics.chosen || 0) / Number(metrics.requests)) * 1000) / 10 : 0;
          const safeCounts = {
            requests: canRequests ? counts.requests : 0,
            providers: canProviders ? counts.providers : 0,
            quotes: canRequests ? counts.quotes : 0,
            chosen: canRequests ? counts.chosen : 0,
            completed: canRequests ? counts.completed : 0,
            approved_providers: canProviders ? counts.approved_providers : 0,
            pending_providers: canProviders ? counts.pending_providers : 0,
            avg_rating: canRequests ? counts.avg_rating : 0,
            ratings: canRequests ? counts.ratings : 0,
          };
          const safeMetrics = { ...safeCounts,
            verified_providers: canProviders ? (metrics.verified_providers || 0) : 0,
            paid_total: canInvoices ? (metrics.paid_total || 0) : 0,
            commission_paid: canInvoices ? (metrics.commission_paid || 0) : 0,
            unpaid_total: canInvoices ? (metrics.unpaid_total || 0) : 0,
            open_tickets: canSupport ? (metrics.open_tickets || 0) : 0,
            conversion: canRequests ? metrics.conversion : 0 };
          const safeProviders = canProviders ? (providers.results || [])
            : (canInvoices || canAds || canMaintenance) ? (providers.results || []).map((provider) => ({
                id: provider.id, name: provider.name, category: provider.category,
                approved: provider.approved, is_demo: provider.is_demo,
                verification_status: provider.verification_status || "غير موثق",
              })) : [];
          let advertisements = [], maintenancePlans = [], maintenanceContracts = [], maintenanceVisits = [];
          let adsMetrics = { active_ads: 0, ads_revenue_recorded: 0 };
          let maintenanceMetrics = { maintenance_requests: 0, emergency_requests: 0, visit_fees_due: 0,
            visit_fees_deducted: 0, active_contracts: 0, contract_monthly_value: 0,
            parts_amount: 0, parts_margin_amount: 0, avg_minutes_first_quote: 0, avg_hours_to_close: 0, avg_hours_to_complete: 0, overdue_first_response: 0, amount_mismatches: 0, off_platform_reports: 0 };
          try {
            if (canAds) {
              const ads = await env.DB.prepare(`SELECT a.*,p.name AS provider_name FROM advertisements a
                LEFT JOIN providers p ON p.id=a.provider_id ORDER BY a.created_at DESC LIMIT 200`).all();
              advertisements = (ads.results || []).map(publicAd);
            }
            const am = await env.DB.prepare(`SELECT
              (SELECT COUNT(*) FROM advertisements WHERE active=1 AND starts_at<=datetime('now') AND ends_at>datetime('now')) AS active_ads,
              (SELECT COALESCE(SUM(price),0) FROM advertisements WHERE active=1) AS ads_revenue_recorded`).first();
            adsMetrics = { active_ads: canAds ? am.active_ads : 0, ads_revenue_recorded: canAds ? am.ads_revenue_recorded : 0 };
          } catch { /* قبل migration 0007 */ }
          try {
            if (canMaintenance) {
              const plans = await env.DB.prepare("SELECT * FROM maintenance_plans ORDER BY created_at DESC LIMIT 100").all();
              maintenancePlans = (plans.results || []).map(publicMaintenancePlan);
              const contracts = await env.DB.prepare(`SELECT c.*,cu.name AS customer_name,cu.phone AS customer_phone,
                p.name AS provider_name,pl.name AS plan_name FROM maintenance_contracts c
                JOIN customers cu ON cu.id=c.customer_id LEFT JOIN providers p ON p.id=c.provider_id
                LEFT JOIN maintenance_plans pl ON pl.id=c.plan_id ORDER BY c.created_at DESC LIMIT 200`).all();
              maintenanceContracts = (contracts.results || []).map(publicMaintenanceContract);
              const visits = await env.DB.prepare("SELECT * FROM maintenance_visits ORDER BY scheduled_at DESC LIMIT 200").all();
              maintenanceVisits = (visits.results || []).map(publicMaintenanceVisit);
            }
            const mm = await env.DB.prepare(`SELECT
              (SELECT COUNT(*) FROM requests WHERE request_type='صيانة' AND is_demo=0) AS maintenance_requests,
              (SELECT COUNT(*) FROM requests WHERE request_type='صيانة' AND maintenance_urgency='طارئ' AND is_demo=0) AS emergency_requests,
              (SELECT COALESCE(SUM(visit_fee_amount),0) FROM requests WHERE visit_fee_status='مستحقة للمزود مباشرة' AND is_demo=0) AS visit_fees_due,
              (SELECT COALESCE(SUM(visit_fee_amount),0) FROM requests WHERE visit_fee_status='مخصومة من قيمة الشغل' AND is_demo=0) AS visit_fees_deducted,
              (SELECT COUNT(*) FROM maintenance_contracts WHERE status='نشط') AS active_contracts,
              (SELECT COALESCE(SUM(monthly_price),0) FROM maintenance_contracts WHERE status='نشط') AS contract_monthly_value,
              (SELECT COALESCE(SUM(parts_amount),0) FROM quotes) + (SELECT COALESCE(SUM(parts_amount),0) FROM maintenance_visits) AS parts_amount,
              (SELECT COALESCE(SUM(parts_margin_amount),0) FROM quotes) + (SELECT COALESCE(SUM(parts_margin_amount),0) FROM maintenance_visits) AS parts_margin_amount,
              (SELECT COALESCE(AVG((julianday(first_quote_at)-julianday(created_at))*1440),0) FROM requests WHERE first_quote_at IS NOT NULL AND is_demo=0) AS avg_minutes_first_quote,
              (SELECT COALESCE(AVG((julianday(chosen_at)-julianday(created_at))*24),0) FROM requests WHERE chosen_at IS NOT NULL AND is_demo=0) AS avg_hours_to_close,
              (SELECT COALESCE(AVG((julianday(completed_at)-julianday(created_at))*24),0) FROM requests WHERE completed_at IS NOT NULL AND is_demo=0) AS avg_hours_to_complete,
              (SELECT COUNT(*) FROM requests WHERE response_due_at IS NOT NULL AND first_quote_at IS NULL AND response_due_at<datetime('now') AND status='بانتظار العروض' AND is_demo=0) AS overdue_first_response,
              (SELECT COUNT(*) FROM requests WHERE amount_status='فيه اختلاف يحتاج مراجعة الإدارة' AND is_demo=0) AS amount_mismatches,
              (SELECT COUNT(*) FROM off_platform_reports WHERE status IN ('جديد','قيد المراجعة')) AS off_platform_reports`).first();
            if (canMaintenance) maintenanceMetrics = mm;
          } catch { /* قبل migration 0007 */ }
          const canSettings = hasAdminPermission(actor, "settings");
          const ops = await operationsReport(env, { canRequests, canInvoices, canProviders });
          let allGuidePrices = [];
          if (canSettings) {
            try {
              const guideRows = await env.DB.prepare("SELECT * FROM guide_prices ORDER BY category ASC,sort_order ASC,created_at DESC LIMIT 200").all();
              allGuidePrices = (guideRows.results || []).map(publicGuidePrice);
            } catch { allGuidePrices = []; }
          }
          const operationsSettings = canSettings ? await operationSettings(env).catch(() => null) : null;
          return json({ ok: true, account: publicAdminAccount(actor),
            operationsSettings, operationSettings: operationsSettings,
            guidePrices: allGuidePrices,
            operationsReport: ops.report, operationsAlerts: ops.alerts,
            collectionEvents: ops.collectionEvents,
            maxProviders: await maxProviders(env),
            paymentLink: isOwner(actor) ? await settingValue(env, "payment_link", "") : "",
            counts: safeCounts, metrics: { ...safeMetrics, ...adsMetrics, ...maintenanceMetrics },
            invoices, tickets, events, errors, adminNotifications,
            advertisements, maintenancePlans, maintenanceContracts, maintenanceVisits,
            whatsapp: isOwner(actor) ? await whatsappAdminData(env) : null,
            email: isOwner(actor) ? await emailAdminData(env) : null,
            maintenanceSettings: canMaintenance ? await maintenanceSettings(env) : null,
            providers: safeProviders,
            requests: canRequests ? (requests.results || []).map((r) => ({ ...publicRequest(r), customerName: r.customer_name, customerPhone: r.customer_phone, quoteCount: r.quote_count, invitedCount: r.invited_count })) : [] }, 200, origin);
        }
        if (path === "/api/admin/guide-prices" || path.startsWith("/api/admin/guide-prices/")) {
          requireAdminPermission(actor, "settings");
          try { await ensureOperationsSchema(env); } catch { throw new HttpError(503, "الأسعار الإرشادية بانتظار تجهيز قاعدة البيانات"); }
          if (request.method === "GET" && path === "/api/admin/guide-prices") {
            const rows = await env.DB.prepare("SELECT * FROM guide_prices ORDER BY category ASC,sort_order ASC,created_at DESC LIMIT 200").all();
            return json({ ok: true, guidePrices: (rows.results || []).map(publicGuidePrice) }, 200, origin);
          }
          if (request.method === "POST" && path === "/api/admin/guide-prices") {
            const guide = validateGuidePrice(await bodyJson(request));
            const id = crypto.randomUUID();
            await env.DB.prepare(`INSERT INTO guide_prices
              (id,category,request_type,title,description,unit,min_price,max_price,currency,city,active,sort_order,created_by)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, guide.category, guide.requestType, guide.title,
              guide.description, guide.unit, guide.minPrice, guide.maxPrice, guide.currency, guide.city,
              guide.active, guide.sortOrder, actor.id).run();
            await logAdmin(env, guide.active ? "publish_guide_price" : "create_guide_price", "guide_price", id,
              `${guide.category};min=${guide.minPrice};max=${guide.maxPrice ?? ""};active=${guide.active}`, actor);
            const created = await env.DB.prepare("SELECT * FROM guide_prices WHERE id=?").bind(id).first();
            return json({ ok: true, guidePrice: publicGuidePrice(created) }, 201, origin);
          }
          const guideMatch = path.match(/^\/api\/admin\/guide-prices\/([^/]+)$/);
          if (guideMatch && request.method === "PATCH") {
            const existing = await env.DB.prepare("SELECT * FROM guide_prices WHERE id=?").bind(guideMatch[1]).first();
            if (!existing) throw new HttpError(404, "السعر الإرشادي مو موجود");
            const guide = validateGuidePrice(await bodyJson(request), existing);
            await env.DB.prepare(`UPDATE guide_prices SET category=?,request_type=?,title=?,description=?,unit=?,
              min_price=?,max_price=?,currency=?,city=?,active=?,sort_order=?,updated_at=datetime('now') WHERE id=?`)
              .bind(guide.category, guide.requestType, guide.title, guide.description, guide.unit,
                guide.minPrice, guide.maxPrice, guide.currency, guide.city, guide.active, guide.sortOrder,
                existing.id).run();
            await logAdmin(env, guide.active ? "publish_guide_price" : "update_guide_price", "guide_price", existing.id,
              `${guide.category};active=${guide.active}`, actor);
            const updated = await env.DB.prepare("SELECT * FROM guide_prices WHERE id=?").bind(existing.id).first();
            return json({ ok: true, guidePrice: publicGuidePrice(updated) }, 200, origin);
          }
          if (guideMatch && request.method === "DELETE") {
            const result = await env.DB.prepare("DELETE FROM guide_prices WHERE id=?").bind(guideMatch[1]).run();
            if (!result.meta?.changes) throw new HttpError(404, "السعر الإرشادي مو موجود");
            await logAdmin(env, "delete_guide_price", "guide_price", guideMatch[1], "", actor);
            return json({ ok: true }, 200, origin);
          }
          throw new HttpError(404, "هالمسار مو موجود");
        }
        if (request.method === "POST" && path === "/api/admin/operations/process") {
          requireAdminPermission(actor, "settings");
          const result = await processOperations(env);
          await logAdmin(env, "process_operations", "operations", "",
            `escalated=${result.escalated};replacement=${result.replacementInvited};overdue=${result.commissionOverdue};suspended=${result.providersSuspended}`, actor);
          return json({ ok: true, result }, 200, origin);
        }
        if (path === "/api/admin/advertisements" || path.startsWith("/api/admin/advertisements/")) {
          requireAdminPermission(actor, "ads");
          const validateAd = async (body, existing = {}) => {
            const kind = clean(body.kind ?? existing.kind, 40);
            const placement = clean(body.placement ?? existing.placement, 40) || "home";
            const category = body.category === undefined ? (existing.category || null) : (clean(body.category, 40) || null);
            if (!["featured_provider", "banner", "category_sponsorship"].includes(kind)) throw new HttpError(400, "نوع الإعلان مو صالح");
            if (!["home", "category", "provider_directory"].includes(placement)) throw new HttpError(400, "مكان ظهور الإعلان مو صالح");
            if (category && !CATEGORIES.has(category)) throw new HttpError(400, "تخصص الإعلان مو صالح");
            if ((kind === "category_sponsorship" || placement === "category") && !category) throw new HttpError(400, "اختر تخصص الإعلان أو الرعاية");
            const providerId = body.providerId === undefined ? (existing.provider_id || null) : (clean(body.providerId, 80) || null);
            if (kind === "featured_provider" && !providerId) throw new HttpError(400, "اختر المزود المميز");
            if (providerId) {
              const provider = await env.DB.prepare("SELECT id,approved,account_activated,category FROM providers WHERE id=?").bind(providerId).first();
              if (!provider) throw new HttpError(404, "المزود مو موجود");
              if (!provider.approved || provider.account_activated === 0) throw new HttpError(400, "الإعلان لمزود معتمد ومفعّل بس");
              if (category && provider.category !== category) throw new HttpError(400, "تخصص الإعلان لازم يناسب تخصص المزود");
            }
            const imageUrl = clean(body.imageUrl ?? existing.image_url, 800);
            const linkUrl = clean(body.linkUrl ?? existing.link_url, 800);
            if (!validHttpsUrl(imageUrl)) throw new HttpError(400, "رابط صورة الإعلان لازم يبدأ بـ https");
            if (!validHttpsUrl(linkUrl)) throw new HttpError(400, "رابط الإعلان لازم يبدأ بـ https");
            const startsAt = dateTimeValue(body.startsAt ?? existing.starts_at, "تاريخ بداية الإعلان");
            const endsAt = dateTimeValue(body.endsAt ?? existing.ends_at, "تاريخ نهاية الإعلان");
            if (Date.parse(endsAt) <= Date.parse(startsAt)) throw new HttpError(400, "نهاية الإعلان لازم تكون بعد بدايته");
            const title = maskContactLeaks(body.title ?? existing.title, 160);
            if (!title) throw new HttpError(400, "اكتب عنوان الإعلان");
            return { kind, title, body: maskContactLeaks(body.body ?? existing.body, 500), providerId,
              imageUrl, linkUrl, placement, category, city: clean(body.city ?? existing.city, 80) || "الرياض",
              startsAt, endsAt, price: moneyAmount(body.price ?? existing.price ?? 0, "سعر الإعلان"),
              currency: "SAR", active: body.active === undefined ? (existing.active ?? 1) : (body.active ? 1 : 0) };
          };
          if (request.method === "POST" && path === "/api/admin/advertisements") {
            const body = await bodyJson(request);
            const ad = await validateAd(body);
            const id = crypto.randomUUID();
            try {
              await env.DB.prepare(`INSERT INTO advertisements
                (id,kind,title,body,provider_id,image_url,link_url,placement,category,city,starts_at,ends_at,price,currency,active,created_by)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, ad.kind, ad.title, ad.body, ad.providerId, ad.imageUrl,
                ad.linkUrl, ad.placement, ad.category, ad.city, ad.startsAt, ad.endsAt, ad.price, ad.currency, ad.active, actor.id).run();
            } catch (e) {
              if (String(e).includes("advertisements")) throw new HttpError(503, "الإعلانات بانتظار migration 0007");
              throw e;
            }
            await logAdmin(env, "create_advertisement", "advertisement", id, `${ad.kind};${ad.placement};price=${ad.price}`, actor);
            await logEvent(env, "advertisement_created", "advertisement", id, ad.kind);
            return json({ ok: true, advertisement: { id, ...ad, label: ad.kind === "featured_provider" ? "مميز" : "إعلان" } }, 201, origin);
          }
          const adMatch = path.match(/^\/api\/admin\/advertisements\/([^/]+)$/);
          if (request.method === "PATCH" && adMatch) {
            let existing;
            try { existing = await env.DB.prepare("SELECT * FROM advertisements WHERE id=?").bind(adMatch[1]).first(); }
            catch { throw new HttpError(503, "الإعلانات بانتظار migration 0007"); }
            if (!existing) throw new HttpError(404, "الإعلان مو موجود");
            const ad = await validateAd(await bodyJson(request), existing);
            await env.DB.prepare(`UPDATE advertisements SET kind=?,title=?,body=?,provider_id=?,image_url=?,link_url=?,
              placement=?,category=?,city=?,starts_at=?,ends_at=?,price=?,currency=?,active=?,updated_at=datetime('now') WHERE id=?`)
              .bind(ad.kind, ad.title, ad.body, ad.providerId, ad.imageUrl, ad.linkUrl, ad.placement, ad.category,
                ad.city, ad.startsAt, ad.endsAt, ad.price, ad.currency, ad.active, existing.id).run();
            await logAdmin(env, ad.active ? "update_advertisement" : "disable_advertisement", "advertisement", existing.id,
              `${ad.kind};active=${ad.active};price=${ad.price}`, actor);
            return json({ ok: true, advertisement: { id: existing.id, ...ad } }, 200, origin);
          }
          throw new HttpError(404, "هالمسار مو موجود");
        }
        if (path.startsWith("/api/admin/maintenance/")) {
          requireAdminPermission(actor, "maintenance");
          if (request.method === "POST" && path === "/api/admin/maintenance/plans") {
            const body = await bodyJson(request); requireFields(body, ["name", "category"]);
            if (!CATEGORIES.has(body.category)) throw new HttpError(400, "التخصص مو صالح");
            const visits = Number(body.visitsPerMonth || 1);
            if (!Number.isInteger(visits) || visits < 1 || visits > 31) throw new HttpError(400, "عدد الزيارات الشهرية مو صالح");
            const monthlyPrice = body.monthlyPrice === null || body.monthlyPrice === undefined || body.monthlyPrice === ""
              ? 0 : moneyAmount(body.monthlyPrice, "سعر خطة الصيانة");
            const planActive = body.active === undefined
              ? (body.published === undefined ? (monthlyPrice > 0 ? 1 : 0) : (body.published ? 1 : 0))
              : (body.active ? 1 : 0);
            if (planActive && monthlyPrice <= 0) {
              throw new HttpError(400, "ما تننشر خطة صيانة بدون سعر شهري حقيقي تدخله الإدارة؛ احفظها مسودة بـ monthlyPrice: null");
            }
            const id = crypto.randomUUID();
            try {
              await env.DB.prepare(`INSERT INTO maintenance_plans(id,name,category,city,monthly_price,currency,visits_per_month,description,active)
                VALUES (?,?,?,?,?,?,?,?,?)`).bind(id, clean(body.name, 160), body.category, clean(body.city, 80) || "الرياض",
                monthlyPrice, "SAR", visits,
                maskContactLeaks(body.description, 500), planActive).run();
            } catch (e) {
              if (String(e).includes("maintenance_plans")) throw new HttpError(503, "خطط الصيانة بانتظار migration 0007");
              throw e;
            }
            await logAdmin(env, planActive ? "publish_maintenance_plan" : "create_maintenance_plan", "maintenance_plan", id, body.category, actor);
            const createdPlan = await env.DB.prepare("SELECT * FROM maintenance_plans WHERE id=?").bind(id).first();
            return json({ ok: true, plan: publicMaintenancePlan(createdPlan) }, 201, origin);
          }
          const planMatch = path.match(/^\/api\/admin\/maintenance\/plans\/([^/]+)$/);
          if (request.method === "PATCH" && planMatch) {
            let existing;
            try { existing = await env.DB.prepare("SELECT * FROM maintenance_plans WHERE id=?").bind(planMatch[1]).first(); }
            catch { throw new HttpError(503, "خطط الصيانة بانتظار migration 0007"); }
            if (!existing) throw new HttpError(404, "خطة الصيانة مو موجودة");
            const body = await bodyJson(request);
            const category = clean(body.category ?? existing.category, 40);
            if (!CATEGORIES.has(category)) throw new HttpError(400, "التخصص مو صالح");
            const visits = Number(body.visitsPerMonth ?? existing.visits_per_month);
            if (!Number.isInteger(visits) || visits < 1 || visits > 31) throw new HttpError(400, "عدد الزيارات الشهرية مو صالح");
            const monthlyPrice = body.monthlyPrice === undefined
              ? Number(existing.monthly_price || 0)
              : (body.monthlyPrice === null || body.monthlyPrice === "" ? 0 : moneyAmount(body.monthlyPrice, "سعر خطة الصيانة"));
            const planActive = body.active === undefined
              ? (body.published === undefined ? existing.active : (body.published ? 1 : 0))
              : (body.active ? 1 : 0);
            if (planActive && monthlyPrice <= 0) {
              throw new HttpError(400, "ما تننشر خطة صيانة بدون سعر شهري حقيقي تدخله الإدارة؛ احفظها مسودة بـ monthlyPrice: null");
            }
            await env.DB.prepare(`UPDATE maintenance_plans SET name=?,category=?,city=?,monthly_price=?,visits_per_month=?,
              description=?,active=?,updated_at=datetime('now') WHERE id=?`).bind(
              clean(body.name ?? existing.name, 160), category, clean(body.city ?? existing.city, 80) || "الرياض",
              monthlyPrice, visits,
              maskContactLeaks(body.description ?? existing.description, 500),
              planActive, existing.id).run();
            await logAdmin(env, planActive ? "publish_maintenance_plan" : "update_maintenance_plan", "maintenance_plan", existing.id, category, actor);
            const updatedPlan = await env.DB.prepare("SELECT * FROM maintenance_plans WHERE id=?").bind(existing.id).first();
            return json({ ok: true, plan: publicMaintenancePlan(updatedPlan) }, 200, origin);
          }
          const contractMatch = path.match(/^\/api\/admin\/maintenance\/contracts\/([^/]+)(?:\/(visits|invoice))?$/);
          if (contractMatch) {
            let contract;
            try { contract = await env.DB.prepare("SELECT * FROM maintenance_contracts WHERE id=?").bind(contractMatch[1]).first(); }
            catch { throw new HttpError(503, "عقود الصيانة بانتظار migration 0007"); }
            if (!contract) throw new HttpError(404, "عقد الصيانة مو موجود");
            if (request.method === "PATCH" && !contractMatch[2]) {
              const body = await bodyJson(request);
              const providerId = body.providerId === undefined ? contract.provider_id : (clean(body.providerId, 80) || null);
              if (providerId) {
                const provider = await env.DB.prepare("SELECT id,approved,account_activated,category FROM providers WHERE id=?").bind(providerId).first();
                if (!provider || !provider.approved || provider.account_activated === 0) throw new HttpError(400, "اسند العقد لمزود معتمد ومفعّل بس");
                if (provider.category !== contract.category) throw new HttpError(400, "تخصص المزود لازم يناسب عقد الصيانة");
              }
              const status = clean(body.status ?? contract.status, 40);
              const paymentStatus = clean(body.paymentStatus ?? contract.payment_status, 40);
              if (!["بانتظار التفعيل", "نشط", "موقوف", "منتهي"].includes(status)) throw new HttpError(400, "حالة العقد مو صالحة");
              if (!["غير مدفوعة", "بانتظار التأكيد", "مدفوعة"].includes(paymentStatus)) throw new HttpError(400, "حالة دفع العقد مو صالحة");
              if (status === "نشط" && !providerId) throw new HttpError(400, "اسند مزود معتمد قبل تفعيل العقد");
              const startsAt = body.startsAt === undefined ? contract.starts_at : (body.startsAt ? dateTimeValue(body.startsAt, "بداية العقد") : null);
              const endsAt = body.endsAt === undefined ? contract.ends_at : (body.endsAt ? dateTimeValue(body.endsAt, "نهاية العقد") : null);
              if (startsAt && endsAt && Date.parse(endsAt) <= Date.parse(startsAt)) throw new HttpError(400, "نهاية العقد لازم تكون بعد بدايته");
              await env.DB.prepare(`UPDATE maintenance_contracts SET provider_id=?,status=?,payment_status=?,
                monthly_price=?,visits_per_month=?,starts_at=?,ends_at=?,notes=?,payment_mode='provider_direct',updated_at=datetime('now') WHERE id=?`)
                .bind(providerId, status, paymentStatus,
                  moneyAmount(body.monthlyPrice ?? contract.monthly_price, "قيمة العقد الشهري"),
                  Number(body.visitsPerMonth ?? contract.visits_per_month), startsAt, endsAt,
                  maskContactLeaks(body.notes ?? contract.notes, 500), contract.id).run();
              await logAdmin(env, "update_maintenance_contract", "maintenance_contract", contract.id, `${status};${paymentStatus}`, actor);
              if (providerId) await notify(env, "provider", providerId, "maintenance_contract", "تحديث عقد صيانة", `${contract.code} — ${status}`);
              await notify(env, "customer", contract.customer_id, "maintenance_contract", "تحديث عقد الصيانة", `${contract.code} — ${status}`);
              return json({ ok: true }, 200, origin);
            }
            if (request.method === "POST" && contractMatch[2] === "visits") {
              if (!contract.provider_id) throw new HttpError(400, "اسند مزود للعقد قبل جدولة الزيارة");
              const body = await bodyJson(request);
              const id = crypto.randomUUID();
              await env.DB.prepare(`INSERT INTO maintenance_visits(id,contract_id,provider_id,scheduled_at,notes)
                VALUES (?,?,?,?,?)`).bind(id, contract.id, contract.provider_id,
                dateTimeValue(body.scheduledAt, "موعد الزيارة"), maskContactLeaks(body.notes, 500)).run();
              await logAdmin(env, "schedule_maintenance_visit", "maintenance_visit", id, contract.code, actor);
              await notify(env, "provider", contract.provider_id, "maintenance_visit", "زيارة صيانة مجدولة", contract.code);
              await notify(env, "customer", contract.customer_id, "maintenance_visit", "زيارة صيانة مجدولة", contract.code);
              return json({ ok: true, visit: { id } }, 201, origin);
            }
            if (request.method === "POST" && contractMatch[2] === "invoice") {
              requireAdminPermission(actor, "invoices");
              if (!contract.provider_id) throw new HttpError(400, "اسند مزود للعقد قبل فاتورة العمولة");
              const body = await bodyJson(request);
              const period = clean(body.period, 7) || new Date().toISOString().slice(0, 7);
              if (!/^\d{4}-\d{2}$/.test(period)) throw new HttpError(400, "فترة الفاتورة لازم تكون YYYY-MM");
              const provider = await env.DB.prepare("SELECT created_at FROM providers WHERE id=?").bind(contract.provider_id).first();
              const ageDays = (Date.now() - Date.parse(provider?.created_at || new Date().toISOString())) / 86400000;
              const rate = ageDays <= 31 ? 0.05 : 0.03;
              const amount = Math.round(Number(contract.monthly_price || 0) * rate * 100) / 100;
              const id = crypto.randomUUID();
              const invoiceNo = "INV-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + id.slice(0, 6).toUpperCase();
              const dueAt = commissionDueDate(await operationSettings(env));
              const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO invoices
                (id,invoice_no,provider_id,kind,amount,currency,payment_method,payment_url,due_at,notes,source_type,source_id,source_period,gross_amount,commission_rate)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, invoiceNo, contract.provider_id, "commission", amount, "SAR", "manual",
                await settingValue(env, "payment_link", ""), dueAt,
                `عمولة ${rate * 100}% من عقد صيانة شهري ${contract.code} لفترة ${period}; العميل يدفع للمزود مباشرة والعمولة بفاتورة`,
                "maintenance_contract", contract.id, period, Number(contract.monthly_price || 0), rate * 100).run();
              if (!inserted.meta?.changes) throw new HttpError(409, "فاتورة عمولة هالعقد لهالفترة موجودة من قبل");
              if (dueAt) await recordCollectionEvent(env, id, contract.provider_id, "due_scheduled", `${invoiceNo};due_at=${dueAt}`);
              await logAdmin(env, "create_maintenance_contract_invoice", "invoice", id, `${contract.code};${period}`, actor);
              await notify(env, "provider", contract.provider_id, "invoice", "فاتورة عمولة عقد صيانة",
                `${invoiceNo} — ${amount} SAR${dueAt ? ` — الاستحقاق ${dueAt}` : ""}`);
              return json({ ok: true, invoice: { id, invoiceNo, amount, period, dueAt } }, 201, origin);
            }
          }
          const visitMatch = path.match(/^\/api\/admin\/maintenance\/visits\/([^/]+)$/);
          if (request.method === "PATCH" && visitMatch) {
            const body = await bodyJson(request);
            const status = clean(body.status, 40);
            if (!["مجدولة", "تمت", "ملغاة"].includes(status)) throw new HttpError(400, "حالة الزيارة مو صالحة");
            const partsAmount = moneyAmount(body.partsAmount || 0, "قيمة قطع الغيار");
            const partsMarginPercent = Number(body.partsMarginPercent || 0);
            if (!Number.isFinite(partsMarginPercent) || partsMarginPercent < 0 || partsMarginPercent > 1000) throw new HttpError(400, "نسبة هامش قطع الغيار مو صالحة");
            const partsMarginAmount = body.partsMarginAmount === undefined
              ? Math.round(partsAmount * partsMarginPercent) / 100
              : moneyAmount(body.partsMarginAmount, "هامش قطع الغيار");
            const result = await env.DB.prepare(`UPDATE maintenance_visits SET status=?,
              completed_at=CASE WHEN ?='تمت' THEN datetime('now') ELSE completed_at END,
              notes=?,parts_amount=?,parts_margin_amount=?,parts_margin_percent=?,updated_at=datetime('now') WHERE id=?`)
              .bind(status, status, maskContactLeaks(body.notes, 500), partsAmount, partsMarginAmount, partsMarginPercent, visitMatch[1]).run();
            if (!result.meta?.changes) throw new HttpError(404, "الزيارة مو موجودة");
            await logAdmin(env, "update_maintenance_visit", "maintenance_visit", visitMatch[1], status, actor);
            return json({ ok: true }, 200, origin);
          }
          const visitFeeMatch = path.match(/^\/api\/admin\/maintenance\/requests\/([^/]+)\/visit-fee$/);
          if (request.method === "POST" && visitFeeMatch) {
            const body = await bodyJson(request);
            const outcome = clean(body.outcome, 40);
            if (!["completed_without_job", "waived", "due"].includes(outcome)) throw new HttpError(400, "نتيجة رسوم الزيارة مو صالحة");
            const row = await env.DB.prepare(`SELECT r.*,q.provider_id FROM requests r
              LEFT JOIN quotes q ON q.id=r.chosen_quote_id WHERE r.id=? AND r.request_type='صيانة'`).bind(visitFeeMatch[1]).first();
            if (!row) throw new HttpError(404, "طلب الصيانة مو موجود");
            if (outcome === "waived") {
              await env.DB.prepare("UPDATE requests SET visit_fee_status='تم التنازل عنها',updated_at=datetime('now') WHERE id=?").bind(row.id).run();
            } else if (outcome === "due") {
              await env.DB.prepare("UPDATE requests SET visit_fee_status='مستحقة للمزود مباشرة',updated_at=datetime('now') WHERE id=?").bind(row.id).run();
            } else {
              if (!row.provider_id || Number(row.visit_fee_amount || 0) <= 0) throw new HttpError(400, "ما فيه مزود مختار أو رسوم زيارة حتى نسجل العمولة");
              requireAdminPermission(actor, "invoices");
              const provider = await env.DB.prepare("SELECT created_at FROM providers WHERE id=?").bind(row.provider_id).first();
              const ageDays = (Date.now() - Date.parse(provider?.created_at || new Date().toISOString())) / 86400000;
              const rate = ageDays <= 31 ? 0.05 : 0.03;
              const amount = Math.round(Number(row.visit_fee_amount) * rate * 100) / 100;
              const id = crypto.randomUUID();
              const invoiceNo = "INV-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + id.slice(0, 6).toUpperCase();
              const dueAt = commissionDueDate(await operationSettings(env));
              const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO invoices
                (id,invoice_no,provider_id,request_id,kind,amount,currency,payment_method,payment_url,due_at,notes,source_type,source_id,source_period,gross_amount,commission_rate)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, invoiceNo, row.provider_id, row.id, "commission", amount, "SAR", "manual",
                await settingValue(env, "payment_link", ""), dueAt,
                `عمولة ${rate * 100}% من رسوم زيارة وكشف بدون تنفيذ شغل؛ العميل يدفع للمزود مباشرة`,
                "visit_fee", row.id, "", Number(row.visit_fee_amount), rate * 100).run();
              if (!inserted.meta?.changes) throw new HttpError(409, "عمولة رسوم الزيارة مسجلة من قبل");
              if (dueAt) await recordCollectionEvent(env, id, row.provider_id, "due_scheduled", `${invoiceNo};due_at=${dueAt}`);
              await notify(env, "provider", row.provider_id, "invoice", "فاتورة عمولة رسوم زيارة",
                `${invoiceNo} — ${amount} SAR${dueAt ? ` — الاستحقاق ${dueAt}` : ""}`);
            }
            await logAdmin(env, "maintenance_visit_fee_outcome", "request", row.id, outcome, actor);
            return json({ ok: true, outcome }, 200, origin);
          }
          throw new HttpError(404, "هالمسار مو موجود");
        }
        const approve = path.match(/^\/api\/admin\/providers\/([^/]+)\/approval$/);
        if (request.method === "PATCH" && approve) {
          requireAdminPermission(actor, "providers");
          const body = await bodyJson(request);
          if (typeof body.approved !== "boolean") throw new HttpError(400, "حدد الاعتماد أو الإيقاف صراحة");
          const approved = body.approved ? 1 : 0;
          try { await ensureOperationsSchema(env); } catch { /* تحديث احتياطي تحت */ }
          let result;
          try {
            result = approved
              ? await env.DB.prepare(`UPDATE providers SET approved=1,suspended_at=NULL,suspension_reason='',
                  suspended_for_invoice_id=NULL,updated_at=datetime('now') WHERE id=?`).bind(approve[1]).run()
              : await env.DB.prepare(`UPDATE providers SET approved=0,suspended_at=datetime('now'),
                  suspension_reason=?,suspended_for_invoice_id=NULL,updated_at=datetime('now') WHERE id=?`)
                  .bind(clean(body.reason, 300) || "إيقاف يدوي من الإدارة", approve[1]).run();
          } catch {
            result = await env.DB.prepare("UPDATE providers SET approved=?,updated_at=datetime('now') WHERE id=?").bind(approved, approve[1]).run();
          }
          if (!result.meta?.changes) throw new HttpError(404, "المزود مو موجود");
          await logAdmin(env, approved ? "approve_provider" : "suspend_provider", "provider", approve[1], "", actor);
          await notify(env, "provider", approve[1], approved ? "provider_approved" : "provider_suspended",
            approved ? "تم اعتمادك كمزود" : "تم إيقاف حسابك مؤقتاً",
            approved ? "الحين توصلك الطلبات اللي تناسب تخصصك للتسعير الأعمى" : "تواصل مع الدعم لمعرفة التفاصيل");
          await logEvent(env, approved ? "provider_approved" : "provider_suspended", "provider", approve[1]);
          return json({ ok: true }, 200, origin);
        }
        const activation = path.match(/^\/api\/admin\/providers\/([^/]+)\/activation-code$/);
        if (request.method === "POST" && activation) {
          requireAdminPermission(actor, "providers");
          const provider = await env.DB.prepare("SELECT id,name,phone,category FROM providers WHERE id=?").bind(activation[1]).first();
          if (!provider) throw new HttpError(404, "المزود مو موجود");
          const code = randomToken().replace(/[^A-Z0-9]/gi, "").slice(0, 10).toUpperCase();
          const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
          try {
            await env.DB.prepare(`UPDATE providers SET activation_code_hash=?,activation_expires_at=?,updated_at=datetime('now') WHERE id=?`)
              .bind(await sha256(code), expiresAt, provider.id).run();
          } catch { throw new HttpError(503, "تفعيل حسابات المزودين بانتظار migration 0006"); }
          await logAdmin(env, "issue_provider_activation_code", "provider", provider.id, provider.category, actor);
          return json({ ok: true, code, expiresAt, provider: { id: provider.id, name: provider.name, phone: provider.phone, category: provider.category } }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/whatsapp/process") {
          requireOwner(actor);
          const body = await bodyJson(request);
          if (body.resetFailed) {
            await ensureWhatsAppSchema(env);
            await env.DB.prepare(`UPDATE whatsapp_deliveries SET attempts=0,next_retry_at=NULL,
              status=CASE WHEN status='failed' THEN 'pending' ELSE status END,updated_at=datetime('now')
              WHERE status IN ('failed','waiting_config','pending')`).run();
          }
          const result = await processWhatsAppDeliveries(env, 50);
          await logAdmin(env, "process_whatsapp_deliveries", "whatsapp", "", JSON.stringify(result), actor);
          return json({ ok: true, result, whatsapp: await whatsappAdminData(env) }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/email/process") {
          requireOwner(actor);
          const body = await bodyJson(request);
          if (body.resetFailed) {
            await ensureEmailSchema(env);
            await env.DB.prepare(`UPDATE email_deliveries SET attempts=0,next_retry_at=NULL,
              status=CASE WHEN status='failed' THEN 'pending' ELSE status END,updated_at=datetime('now')
              WHERE status IN ('failed','waiting_config','pending')`).run();
          }
          const result = await processEmailDeliveries(env, 50);
          await logAdmin(env, "process_email_deliveries", "email", "", JSON.stringify(result), actor);
          return json({ ok: true, result, email: await emailAdminData(env) }, 200, origin);
        }
        if (request.method === "PUT" && path === "/api/admin/settings") {
          const body = await bodyJson(request);
          if (body.maxProviders !== undefined) requireOwner(actor); // حد المزودين قرار مالك فقط، والقيمة الحالية 12 بقرار المالك الصريح في 24 ديسمبر 2026
          if (body.paymentLink !== undefined) requireOwner(actor);
          if (body.maintenanceSettings !== undefined) requireAdminPermission(actor, "maintenance");
          if (body.whatsappSettings !== undefined) requireOwner(actor);
          if (body.emailSettings !== undefined) requireOwner(actor);
          if (body.operationsSettings !== undefined || body.operationSettings !== undefined) {
            requireAdminPermission(actor, "settings");
          }
          const out = { ok: true };
          if (body.maxProviders !== undefined) {
            const value = Number(body.maxProviders);
            if (![6, 12].includes(value)) throw new HttpError(400, "الحد المسموح 6 أو 12 بس");
            await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('max_providers',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
              .bind(String(value)).run();
            await logAdmin(env, "update_max_providers", "settings", "max_providers", String(value), actor);
            out.maxProviders = value;
          }
          if (body.paymentLink !== undefined) {
            const link = clean(body.paymentLink, 500);
            if (link && !/^https:\/\//i.test(link)) throw new HttpError(400, "رابط الدفع لازم يبدأ بـ https");
            await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('payment_link',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
              .bind(link).run();
            await logAdmin(env, "update_payment_link", "settings", "payment_link", link ? "set" : "cleared", actor);
            out.paymentLink = link;
          }
          if (body.maintenanceSettings !== undefined) {
            const ms = body.maintenanceSettings || {};
            const values = {
              maintenance_visit_fee_enabled: ms.visitFeeEnabled ? "1" : "0",
              maintenance_visit_fee_amount: String(moneyAmount(ms.visitFeeAmount || 0, "رسوم الزيارة والكشف")),
              maintenance_emergency_visit_fee_amount: String(moneyAmount(ms.emergencyVisitFeeAmount || 0, "رسوم الزيارة الطارئة")),
              maintenance_visit_fee_deduct_on_completion: ms.deductVisitFeeOnCompletion === false ? "0" : "1",
              payment_mode: "provider_direct",
              maintenance_emergency_sla_minutes: String(Math.min(1440, Math.max(5, Number(ms.emergencySlaMinutes || 60)))),
              normal_response_sla_minutes: String(Math.min(10080, Math.max(30, Number(ms.normalResponseSlaMinutes || 1440)))),
            };
            for (const [key, value] of Object.entries(values)) {
              await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES (?,?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
                .bind(key, value).run();
            }
            await logAdmin(env, "update_maintenance_settings", "settings", "maintenance",
              `enabled=${values.maintenance_visit_fee_enabled};fee=${values.maintenance_visit_fee_amount};emergency=${values.maintenance_emergency_visit_fee_amount};deduct=${values.maintenance_visit_fee_deduct_on_completion}`, actor);
            out.maintenanceSettings = await maintenanceSettings(env);
          }
          if (body.whatsappSettings !== undefined) {
            const ws = body.whatsappSettings || {};
            const templateName = clean(ws.templateName || "masnaek_new_request_ar", 100);
            const templateLanguage = clean(ws.templateLanguage || "ar", 20);
            if (!/^[a-z0-9_]+$/.test(templateName)) throw new HttpError(400, "اسم قالب واتساب لازم حروف إنجليزية صغيرة وأرقام وشرطة سفلية بس");
            if (!/^[a-z]{2}(_[A-Z]{2})?$/.test(templateLanguage)) throw new HttpError(400, "لغة قالب واتساب مو صالحة، مثال ar أو ar_SA");
            const values = {
              whatsapp_enabled: ws.enabled ? "1" : "0",
              whatsapp_template_name: templateName,
              whatsapp_template_language: templateLanguage,
            };
            for (const [key, value] of Object.entries(values)) {
              await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES (?,?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
                .bind(key, value).run();
            }
            await logAdmin(env, "update_whatsapp_settings", "settings", "whatsapp",
              `enabled=${values.whatsapp_enabled};template=${templateName};language=${templateLanguage}`, actor);
            out.whatsapp = await whatsappAdminData(env);
          }
          if (body.emailSettings !== undefined) {
            const enabled = body.emailSettings?.enabled ? "1" : "0";
            await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('email_notifications_enabled',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
              .bind(enabled).run();
            await logAdmin(env, "update_email_settings", "settings", "email", `enabled=${enabled}`, actor);
            out.email = await emailAdminData(env);
          }
          if (body.operationsSettings !== undefined || body.operationSettings !== undefined) {
            try { await ensureOperationsSchema(env); } catch { throw new HttpError(503, "إعدادات التشغيل بانتظار تجهيز قاعدة البيانات"); }
            const current = await operationSettings(env);
            const next = validateOperationSettings(body.operationsSettings ?? body.operationSettings, current);
            out.operationsSettings = await saveOperationSettings(env, next);
            out.operationSettings = out.operationsSettings;
            await logAdmin(env, "update_operations_settings", "settings", "operations",
              `escalation=${next.escalationEnabled}/${next.escalationAfterHours};reinvite=${next.reinviteEnabled}/${next.reinviteAfterHours}/${next.reinviteMaxRounds};due=${next.commissionDueDays};reminder=${next.commissionReminderAfterDays};suspend=${next.suspendOverdueEnabled}/${next.suspendWarningDays}/${next.suspendAfterOverdueDays}`, actor);
          }
          return json(out, 200, origin);
        }
        const verify = path.match(/^\/api\/admin\/providers\/([^/]+)\/verification$/);
        if (request.method === "PATCH" && verify) {
          requireAdminPermission(actor, "providers");
          const body = await bodyJson(request);
          const status = clean(body.status, 40);
          if (!["موثق", "مرفوض", "بانتظار التوثيق", "غير موثق"].includes(status)) throw new HttpError(400, "حالة التوثيق مو صالحة");
          let result;
          try {
            result = await env.DB.prepare(`UPDATE providers SET verification_status=?,
              verified_at=CASE WHEN ?='موثق' THEN datetime('now') ELSE NULL END,updated_at=datetime('now') WHERE id=?`)
              .bind(status, status, verify[1]).run();
          } catch { throw new HttpError(503, "التوثيق بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          if (!result.meta?.changes) throw new HttpError(404, "المزود مو موجود");
          await logAdmin(env, "provider_verification", "provider", verify[1], status, actor);
          await notify(env, "provider", verify[1], "verification", status === "موثق" ? "تم توثيق حسابك" : "تحديث حالة التوثيق",
            status === "موثق" ? "شارة «مزود موثق» تظهر للعملاء مع عروضك بدون كشف اسمك قبل الاختيار" : `حالة توثيقك الحين: ${status}`);
          await logEvent(env, "provider_verification", "provider", verify[1], status);
          return json({ ok: true, verificationStatus: status }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/invoices") {
          requireAdminPermission(actor, "invoices");
          const body = await bodyJson(request); requireFields(body, ["providerId"]);
          const amount = Number(body.amount);
          if (!Number.isFinite(amount) || amount <= 0 || amount > 100000000) throw new HttpError(400, "حط مبلغ صحيح أكبر من صفر");
          const currency = clean(body.currency, 20).toUpperCase();
          if (currency && !/^[A-Z]{3}$/.test(currency)) throw new HttpError(400, "اكتب رمز العملة بثلاثة حروف أو اتركه فاضي");
          const suppliedDueAt = clean(body.dueAt, 40);
          if (suppliedDueAt && !/^\d{4}-\d{2}-\d{2}$/.test(suppliedDueAt)) throw new HttpError(400, "تاريخ الاستحقاق مو صالح");
          const dueAt = suppliedDueAt || commissionDueDate(await operationSettings(env));
          const kind = ["commission", "subscription", "manual"].includes(body.kind) ? body.kind : "manual";
          const method = ["manual", "bank_transfer", "payment_link"].includes(body.paymentMethod) ? body.paymentMethod : "manual";
          const paymentUrl = clean(body.paymentUrl, 500) || (method === "payment_link" ? await settingValue(env, "payment_link", "") : "");
          if (paymentUrl && !/^https:\/\//i.test(paymentUrl)) throw new HttpError(400, "رابط الدفع لازم يبدأ بـ https");
          const provider = await env.DB.prepare("SELECT id FROM providers WHERE id=?").bind(body.providerId).first();
          if (!provider) throw new HttpError(404, "المزود مو موجود");
          if (body.requestId) {
            const owned = await env.DB.prepare(`SELECT r.id FROM requests r JOIN quotes q ON q.id=r.chosen_quote_id
              WHERE r.id=? AND q.provider_id=?`).bind(clean(body.requestId, 80), body.providerId).first();
            if (!owned) throw new HttpError(400, "هالطلب مو مختار لهالمزود، فما تنربط الفاتورة فيه");
          }
          const id = crypto.randomUUID();
          const invoiceNo = "INV-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + id.slice(0, 6).toUpperCase();
          try {
            await env.DB.prepare(`INSERT INTO invoices(id,invoice_no,provider_id,request_id,kind,amount,currency,payment_method,payment_url,due_at,notes)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(id, invoiceNo, body.providerId, clean(body.requestId, 80) || null, kind, amount,
              currency, method, paymentUrl, dueAt || null, clean(body.notes, 500)).run();
          } catch (e) {
            if (String(e).includes("UNIQUE")) throw new HttpError(409, "فيه فاتورة عمولة مسجلة لهالطلب من قبل، ما نكررها");
            throw new HttpError(503, "الفواتير بانتظار تفعيل migration 0003 على قاعدة البيانات");
          }
          if (dueAt) await recordCollectionEvent(env, id, body.providerId, "due_scheduled", `${invoiceNo};due_at=${dueAt}`);
          await logAdmin(env, "create_invoice", "invoice", id, invoiceNo, actor);
          await notify(env, "provider", body.providerId, "invoice", "عندك فاتورة جديدة",
            `${invoiceNo} — المبلغ ${amount}${currency ? " " + currency : ""}${dueAt ? ` — الاستحقاق ${dueAt}` : ""}`);
          await logEvent(env, "invoice_created", "invoice", id, invoiceNo);
          return json({ ok: true, invoice: { id, invoiceNo, dueAt } }, 201, origin);
        }
        const invoicePatch = path.match(/^\/api\/admin\/invoices\/([^/]+)$/);
        if (request.method === "PATCH" && invoicePatch) {
          requireAdminPermission(actor, "invoices");
          const body = await bodyJson(request);
          const status = clean(body.status, 40);
          if (!["غير مدفوعة", "بانتظار التأكيد", "مدفوعة", "ملغاة"].includes(status)) throw new HttpError(400, "حالة الدفع مو صالحة");
          const inv = await env.DB.prepare("SELECT provider_id,invoice_no,status FROM invoices WHERE id=?").bind(invoicePatch[1]).first();
          if (!inv) throw new HttpError(404, "الفاتورة مو موجودة");
          const transitions = {
            "غير مدفوعة": ["بانتظار التأكيد", "مدفوعة", "ملغاة"],
            "بانتظار التأكيد": ["مدفوعة", "غير مدفوعة", "ملغاة"],
            "مدفوعة": ["غير مدفوعة"],
            "ملغاة": [],
          };
          if (status !== inv.status && !(transitions[inv.status] || []).includes(status)) {
            throw new HttpError(409, `ما تقدر تنقل الفاتورة من «${inv.status}» إلى «${status}»`);
          }
          try {
            await env.DB.prepare(`UPDATE invoices SET status=?,
              paid_at=CASE WHEN ?='مدفوعة' THEN datetime('now') ELSE NULL END,updated_at=datetime('now') WHERE id=?`)
              .bind(status, status, invoicePatch[1]).run();
          } catch { throw new HttpError(503, "الفواتير بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          await recordCollectionEvent(env, invoicePatch[1], inv.provider_id,
            status === "مدفوعة" ? "paid" : status === "ملغاة" ? "cancelled" : "status_changed",
            `${inv.invoice_no};${inv.status}->${status}`);
          if (status === "مدفوعة") {
            try {
              const suspended = await env.DB.prepare(`SELECT id,name FROM providers
                WHERE suspended_for_invoice_id=? AND suspended_at IS NOT NULL`).bind(invoicePatch[1]).first();
              if (suspended) await notify(env, "admin", "", "provider_still_suspended_after_payment",
                "مزود سدد وما زال موقوفاً", `${suspended.name} — ${inv.invoice_no} — إعادة التفعيل بقرار الإدارة`);
            } catch { /* قبل 0010 */ }
          }
          await logAdmin(env, "update_invoice_status", "invoice", invoicePatch[1], status, actor);
          if (inv?.provider_id) await notify(env, "provider", inv.provider_id, "invoice_status", "تحديث حالة فاتورة", `${inv.invoice_no} — ${status}`);
          await logEvent(env, "invoice_status", "invoice", invoicePatch[1], status);
          return json({ ok: true }, 200, origin);
        }
        const ticketPatch = path.match(/^\/api\/admin\/support-tickets\/([^/]+)$/);
        if (request.method === "PATCH" && ticketPatch) {
          requireAdminPermission(actor, "support");
          const body = await bodyJson(request);
          const existingTicket = await env.DB.prepare("SELECT status,admin_reply FROM support_tickets WHERE id=?").bind(ticketPatch[1]).first();
          if (!existingTicket) throw new HttpError(404, "التذكرة مو موجودة");
          const status = body.status === undefined ? existingTicket.status : clean(body.status, 40);
          if (!["جديدة", "قيد المعالجة", "تم الرد", "مغلقة"].includes(status)) throw new HttpError(400, "حالة التذكرة مو صالحة");
          let result;
          try {
            result = await env.DB.prepare("UPDATE support_tickets SET status=?,admin_reply=?,updated_at=datetime('now') WHERE id=?")
              .bind(status, body.adminReply === undefined ? existingTicket.admin_reply : clean(body.adminReply, 2000), ticketPatch[1]).run();
          } catch { throw new HttpError(503, "الدعم بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          if (!result.meta?.changes) throw new HttpError(404, "التذكرة مو موجودة");
          const ticket = await env.DB.prepare("SELECT requester_type,requester_id,subject FROM support_tickets WHERE id=?").bind(ticketPatch[1]).first();
          await logAdmin(env, "update_support_ticket", "support_ticket", ticketPatch[1], status, actor);
          if (ticket && ticket.requester_id && ["customer", "provider"].includes(ticket.requester_type)) {
            await notify(env, ticket.requester_type, ticket.requester_id, "support_reply", "ردّينا على تذكرة الدعم", ticket.subject);
          }
          await logEvent(env, "support_ticket_updated", "support_ticket", ticketPatch[1], status);
          return json({ ok: true }, 200, origin);
        }
        if (request.method === "GET" && path === "/api/admin/export") {
          requireOwner(actor);
          const tables = ["customers", "providers", "requests", "request_invitations", "quotes", "ratings", "settings", "admin_accounts", "admin_actions",
            "notifications", "app_events", "error_events", "invoices", "support_tickets", "advertisements", "maintenance_plans", "maintenance_contracts", "maintenance_visits", "request_messages", "off_platform_reports", "whatsapp_deliveries", "email_deliveries", "guide_prices", "invoice_collection_events"];
          const backup = { exportedAt: new Date().toISOString(), service: "masnaek-plus", tables: {}, truncatedTables: [] };
          for (const table of tables) {
            try {
              const rows = await env.DB.prepare(`SELECT * FROM ${table} LIMIT 5001`).all();
              if ((rows.results || []).length > 5000) backup.truncatedTables.push(table);
              backup.tables[table] = (rows.results || []).slice(0, 5000).map((row) => {
                const copy = { ...row };
                delete copy.token_hash; delete copy.password_hash; delete copy.password_salt;
                return copy;
              });
            } catch { backup.tables[table] = []; }
          }
          await logAdmin(env, "export_backup", "backup", "", backup.exportedAt, actor);
          return json({ ok: true, backup }, 200, origin);
        }
        const reinvite = path.match(/^\/api\/admin\/requests\/([^/]+)\/invite$/);
        if (request.method === "POST" && reinvite) {
          requireAdminPermission(actor, "requests");
          const row = await env.DB.prepare("SELECT id,code,category,is_demo FROM requests WHERE id=? AND chosen_quote_id IS NULL AND status='بانتظار العروض'").bind(reinvite[1]).first();
          if (!row) throw new HttpError(404, "الطلب مو موجود أو مغلق");
          const invitedIds = await inviteProviders(env, row, "manual");
          for (const pid of invitedIds) await notify(env, "provider", pid, "new_request", "وصلك طلب جديد للتسعير الأعمى", `${row.code} — ${row.category}`, row.id);
          const whatsapp = row.is_demo ? { queued: 0, waitingConfig: 0, skippedNoOptIn: invitedIds.length, sent: 0, failed: 0 }
            : await queueWhatsAppForInvited(env, row, invitedIds);
          const email = row.is_demo ? { queued: 0, waitingConfig: 0, skippedNoOptIn: invitedIds.length, sent: 0, failed: 0 }
            : await queueEmailForInvited(env, row, invitedIds);
          await logAdmin(env, "invite_providers", "request", row.id, String(invitedIds.length), actor);
          return json({ ok: true, invited: invitedIds.length, whatsapp, email }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/demo/seed") {
          requireOwner(actor);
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
          await logAdmin(env, "seed_demo", "demo", requestId, "", actor);
          return json({ ok: true, seeded: true }, 201, origin);
        }
        if (request.method === "DELETE" && path === "/api/admin/demo") {
          requireOwner(actor);
          await env.DB.prepare(`UPDATE requests SET chosen_quote_id=NULL,status='بانتظار العروض',updated_at=datetime('now')
            WHERE is_demo=0 AND chosen_quote_id IN (SELECT id FROM quotes WHERE is_demo=1)`).run();
          await env.DB.batch([
            env.DB.prepare("DELETE FROM requests WHERE is_demo=1"),
            env.DB.prepare("DELETE FROM providers WHERE is_demo=1"),
            env.DB.prepare("DELETE FROM customers WHERE is_demo=1"),
          ]);
          await logAdmin(env, "delete_demo", "demo", "", "", actor);
          return json({ ok: true }, 200, origin);
        }
      }
      throw new HttpError(404, "هالمسار مو موجود");
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      if (status >= 500) {
        try {
          await env.DB.prepare("INSERT INTO error_events(id,path,method,message) VALUES (?,?,?,?)")
            .bind(crypto.randomUUID(), path, request.method, clean(error?.message || "error", 500)).run();
        } catch { /* قبل migration 0003 */ }
      }
      const hashUnsupported = error?.code === "ADMIN_PASSWORD_HASH_UNSUPPORTED" ||
        /pbkdf2|iteration counts above 100000/i.test(String(error?.message || ""));
      return json({
        ok: false,
        error: hashUnsupported
          ? "تعذر تجهيز كلمة سر الإدارة على الخادم، حدّث نسخة الخادم وحاول مرة ثانية"
          : status === 500 ? "صار خطأ بالخادم، حاول مرة ثانية وإذا تكرر تواصل مع الدعم" : error.message,
        errorCode: hashUnsupported ? "ADMIN_PASSWORD_HASH_UNSUPPORTED" : status === 500 ? "SERVER_ERROR" : (error.code || "REQUEST_ERROR"),
      }, status, origin);
    }
  },
};
