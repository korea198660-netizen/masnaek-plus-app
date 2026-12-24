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
  for (const field of fields) if (!clean(body[field])) throw new HttpError(400, `هالحقل مطلوب: ${field}`);
}
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
async function bodyJson(request) {
  const text = await request.text();
  if (text.length > 1_200_000) throw new HttpError(413, "حجم الطلب كبير، صغّر الصورة وحاول مرة ثانية");
  try { return text ? JSON.parse(text) : {}; } catch { throw new HttpError(400, "صيغة البيانات مو صالحة"); }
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
  if (!token) throw new HttpError(401, "لازم تسجّل كعميل أولاً");
  const row = await env.DB.prepare("SELECT id,name,phone,is_demo FROM customers WHERE token_hash=?").bind(await sha256(token)).first();
  if (!row) throw new HttpError(401, "جلسة العميل مو صالحة");
  return row;
}
async function providerAuth(request, env) {
  const token = request.headers.get("x-provider-token") || "";
  if (!token) throw new HttpError(401, "لازم تسجّل كمزود أولاً");
  let row;
  try {
    row = await env.DB.prepare(`SELECT id,name,category,phone,district,approved,is_demo,cr_number,portfolio_url,service_areas,verification_status
      FROM providers WHERE token_hash=?`).bind(await sha256(token)).first();
  } catch {
    row = await env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo FROM providers WHERE token_hash=?").bind(await sha256(token)).first();
  }
  if (!row) throw new HttpError(401, "جلسة المزود مو صالحة");
  return row;
}
// Cloudflare Workers Web Crypto يرفض PBKDF2 بأكثر من 100000 تكرار ويرمي
// NotSupportedError في الإنتاج، بينما Node المحلي يقبله. لا ترفع هالرقم.
const ADMIN_PASSWORD_ITERATIONS = 100000;
const ADMIN_PASSWORD_MAX_ITERATIONS = 100000;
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
  if (!session) throw new HttpError(401, "لازم تسجّل دخولك للإدارة باسم الحساب وكلمة السر");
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
  return (providers.results || []).map((p) => p.id);
}
async function logAdmin(env, action, entityType = "", entityId = "", details = "") {
  try {
    await env.DB.prepare("INSERT INTO admin_actions(id,action,entity_type,entity_id,details) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), action, entityType, entityId, clean(details, 500)).run();
  } catch { /* سجل التدقيق ما يكسر إنشاء الحساب أو الدخول بعد نجاح العملية الأساسية */ }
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
async function listNotifications(env, recipientType, recipientId) {
  try {
    const rows = await env.DB.prepare(`SELECT id,event_type,title,body,request_id,is_read,created_at FROM notifications
      WHERE recipient_type=? AND recipient_id=? ORDER BY created_at DESC LIMIT 50`).bind(recipientType, recipientId).all();
    return (rows.results || []).map((n) => ({ id: n.id, eventType: n.event_type, title: n.title, body: n.body, requestId: n.request_id, read: !!n.is_read, createdAt: n.created_at }));
  } catch { return []; }
}
function publicInvoice(v) {
  return { id: v.id, invoiceNo: v.invoice_no, providerId: v.provider_id, providerName: v.provider_name || null,
    requestId: v.request_id, kind: v.kind, amount: v.amount, currency: v.currency || "", status: v.status,
    paymentMethod: v.payment_method, paymentUrl: v.payment_url || "", dueAt: v.due_at, paidAt: v.paid_at,
    notes: v.notes || "", createdAt: v.created_at };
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
      const tokenHash = await sha256(`masnaek-import-token-v1|${category}|${phone}`);
      statements.push(env.DB.prepare(`INSERT OR IGNORE INTO providers
        (id,name,category,phone,district,token_hash,approved,is_demo,cr_number,portfolio_url,service_areas,verification_status)
        SELECT ?,?,?,?,?,?,0,0,'','',?,'بانتظار التوثيق'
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
             CASE WHEN r.chosen_quote_id=q.id THEN p.district ELSE NULL END AS provider_district,
             p.verification_status AS verification_status, p.service_areas AS service_areas,
             CASE WHEN r.chosen_quote_id=q.id THEN p.portfolio_url ELSE NULL END AS portfolio_url
      FROM quotes q JOIN requests r ON r.id=q.request_id JOIN providers p ON p.id=q.provider_id
      WHERE q.request_id=? ORDER BY q.created_at ASC`).bind(r.id).all();
    const rating = await env.DB.prepare("SELECT stars FROM ratings WHERE request_id=?").bind(r.id).first();
    out.push({ ...publicRequest(r), rating: rating?.stars || 0, quotes: (quotes.results || []).map((q) => ({
      id: q.id, price: q.price, duration: q.duration, warranty: q.warranty, demo: !!q.is_demo,
      providerName: q.provider_name, providerPhone: q.provider_phone, providerDistrict: q.provider_district,
      verified: q.verification_status === "موثق", verificationStatus: q.verification_status || "غير موثق",
      serviceAreas: q.service_areas || "", portfolioUrl: q.portfolio_url || null,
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
      if (!env.DB) throw new HttpError(503, "قاعدة البيانات ما ارتبطت للحين");
      if (request.method === "GET" && path === "/health") {
        const row = await env.DB.prepare("SELECT value FROM settings WHERE key='max_providers'").first();
        return json({ ok: true, service: "masnaek-plus-api", database: "connected", maxProviders: Number(row?.value || 6) }, 200, origin);
      }
      if (request.method === "GET" && path === "/api/bootstrap") {
        const result = { ok: true, maxProviders: await maxProviders(env), paymentLink: await settingValue(env, "payment_link", ""),
          customer: null, provider: null, customerRequests: [], providerRequests: [],
          customerNotifications: [], providerNotifications: [], providerInvoices: [], supportTickets: [],
          invalidCustomerSession: false, invalidProviderSession: false };
        if (bearer(request)) {
          try {
            result.customer = await customerAuth(request, env);
            result.customerRequests = await customerRequests(env, result.customer.id);
            result.customerNotifications = await listNotifications(env, "customer", result.customer.id);
            result.supportTickets = await myTickets(env, "customer", result.customer.id);
          } catch (e) {
            // جلسة عميل قديمة/محذوفة لا تكسر bootstrap ولا لوحة الإدارة؛
            // الواجهة تمسح الرمز المنتهي وتكمل كزائر.
            if (!(e instanceof HttpError) || e.status !== 401) throw e;
            result.invalidCustomerSession = true;
          }
        }
        if (request.headers.get("x-provider-token")) {
          try {
            result.provider = await providerAuth(request, env);
            result.providerRequests = await providerRequests(env, result.provider);
            result.providerNotifications = await listNotifications(env, "provider", result.provider.id);
            result.providerInvoices = await providerInvoices(env, result.provider.id);
            if (!result.supportTickets.length) result.supportTickets = await myTickets(env, "provider", result.provider.id);
          } catch (e) {
            if (!(e instanceof HttpError) || e.status !== 401) throw e;
            result.invalidProviderSession = true;
          }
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
        if (!CATEGORIES.has(body.category)) throw new HttpError(400, "التخصص مو صالح");
        const id = crypto.randomUUID(), token = randomToken();
        const crNumber = clean(body.crNumber, 40), portfolioUrl = clean(body.portfolioUrl, 500), serviceAreas = clean(body.serviceAreas, 300);
        if (portfolioUrl && !/^https?:\/\//i.test(portfolioUrl)) throw new HttpError(400, "رابط صور الأعمال لازم يبدأ بـ http أو https");
        const verificationStatus = (crNumber || portfolioUrl) ? "بانتظار التوثيق" : "غير موثق";
        try {
          await env.DB.prepare(`INSERT INTO providers(id,name,category,phone,district,token_hash,cr_number,portfolio_url,service_areas,verification_status)
            VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(id, clean(body.name, 160), body.category, clean(body.phone, 40), clean(body.district, 120),
            await sha256(token), crNumber, portfolioUrl, serviceAreas, verificationStatus).run();
        } catch (e) {
          if (!String(e).includes("cr_number")) throw e;
          await env.DB.prepare("INSERT INTO providers(id,name,category,phone,district,token_hash) VALUES (?,?,?,?,?,?)")
            .bind(id, clean(body.name, 160), body.category, clean(body.phone, 40), clean(body.district, 120), await sha256(token)).run();
        }
        await notify(env, "admin", "", "provider_registered", "مزود جديد بانتظار الاعتماد", `${clean(body.name, 160)} — ${body.category}`);
        await logEvent(env, "provider_registered", "provider", id, body.category);
        return json({ ok: true, provider: { id, name: clean(body.name, 160), category: body.category, approved: 0, verificationStatus }, token }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/requests") {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request); requireFields(body, ["type", "category", "description"]);
        if (!TYPES.has(body.type) || !CATEGORIES.has(body.category)) throw new HttpError(400, "نوع الطلب أو التخصص مو صالح");
        const photo = clean(body.photoDataUrl, 900_000);
        if (photo && !/^data:image\/(png|jpeg|jpg|webp);base64,/.test(photo)) throw new HttpError(400, "صيغة الصورة مو مدعومة");
        const id = crypto.randomUUID();
        const code = "MP-" + Math.floor(1000 + Math.random() * 9000) + "-" + id.slice(0, 4).toUpperCase();
        await env.DB.prepare(`INSERT INTO requests(id,code,customer_id,request_type,category,description,dimensions,district,photo_data_url,is_demo)
          VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(id, code, customer.id, body.type, body.category, clean(body.description, 2000),
          clean(body.dimensions, 200), clean(body.district, 200), photo || null, customer.is_demo ? 1 : 0).run();
        const invitedIds = await inviteProviders(env, { id, category: body.category });
        for (const pid of invitedIds) await notify(env, "provider", pid, "new_request", "وصلك طلب جديد للتسعير الأعمى", `${code} — ${body.type} ${body.category}`, id);
        await notify(env, "admin", "", "new_request", "طلب جديد", `${code} — ${body.type} ${body.category} — مدعوون: ${invitedIds.length}`, id);
        await logEvent(env, "request_created", "request", id, code);
        return json({ ok: true, request: { id, code, invited: invitedIds.length } }, 201, origin);
      }
      if (request.method === "POST" && path === "/api/quotes") {
        const provider = await providerAuth(request, env);
        if (!provider.approved) throw new HttpError(403, "المزود بانتظار اعتماد الإدارة");
        const body = await bodyJson(request); requireFields(body, ["requestId"]);
        const price = Number(body.price);
        if (!Number.isFinite(price) || price <= 0) throw new HttpError(400, "حط سعر صحيح");
        const invited = await env.DB.prepare(`SELECT r.id,r.is_demo,r.customer_id,r.code FROM request_invitations i JOIN requests r ON r.id=i.request_id
          WHERE i.request_id=? AND i.provider_id=? AND r.chosen_quote_id IS NULL AND r.status='بانتظار العروض'`)
          .bind(body.requestId, provider.id).first();
        if (!invited) throw new HttpError(403, "هالطلب مو متاح لهالمزود");
        const id = crypto.randomUUID();
        try {
          await env.DB.prepare("INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo) VALUES (?,?,?,?,?,?,?)")
            .bind(id, body.requestId, provider.id, price, clean(body.duration, 120), clean(body.warranty, 200), invited.is_demo || provider.is_demo ? 1 : 0).run();
        } catch (e) {
          if (String(e).includes("UNIQUE")) throw new HttpError(409, "قدّمت عرض على هالطلب من قبل");
          throw e;
        }
        await notify(env, "customer", invited.customer_id, "new_quote", "وصلك عرض أعمى جديد", `طلبك ${invited.code} — قارن العروض واختر الأنسب`, body.requestId);
        await logEvent(env, "quote_submitted", "quote", id, invited.code);
        return json({ ok: true, quote: { id } }, 201, origin);
      }
      const choose = path.match(/^\/api\/requests\/([^/]+)\/choose$/);
      if (request.method === "POST" && choose) {
        const customer = await customerAuth(request, env);
        const body = await bodyJson(request); requireFields(body, ["quoteId"]);
        const quote = await env.DB.prepare(`SELECT q.id,q.provider_id,r.code FROM quotes q JOIN requests r ON r.id=q.request_id
          WHERE q.id=? AND q.request_id=? AND r.customer_id=? AND r.chosen_quote_id IS NULL`)
          .bind(body.quoteId, choose[1], customer.id).first();
        if (!quote) throw new HttpError(404, "العرض مو موجود أو تم الاختيار من قبل");
        await env.DB.prepare("UPDATE requests SET chosen_quote_id=?,status='تم اختيار مزود',updated_at=datetime('now') WHERE id=? AND customer_id=?")
          .bind(body.quoteId, choose[1], customer.id).run();
        await notify(env, "provider", quote.provider_id, "quote_chosen", "تم اختيار عرضك", `طلب ${quote.code} — ظهرت بيانات التواصل بينك وبين العميل الحين`, choose[1]);
        await notify(env, "admin", "", "quote_chosen", "تم اختيار عرض", `طلب ${quote.code}`, choose[1]);
        await logEvent(env, "quote_chosen", "request", choose[1], quote.code);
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
        if (!row) throw new HttpError(404, "اختر عرض أولاً قبل التقييم");
        await env.DB.prepare(`INSERT INTO ratings(id,request_id,customer_id,provider_id,stars,is_demo) VALUES (?,?,?,?,?,?)
          ON CONFLICT(request_id) DO UPDATE SET stars=excluded.stars`)
          .bind(crypto.randomUUID(), row.id, customer.id, row.provider_id, stars, row.is_demo).run();
        await env.DB.prepare("UPDATE requests SET status='مكتمل',updated_at=datetime('now') WHERE id=?").bind(row.id).run();
        await notify(env, "provider", row.provider_id, "rating", "وصلك تقييم جديد", `تقييمك ${stars} من 5`, row.id);
        await logEvent(env, "rating_submitted", "request", row.id, String(stars));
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
        const body = await bodyJson(request); requireFields(body, ["subject", "message"]);
        let type = "guest", ownerId = "", name = clean(body.name, 120), phone = clean(body.phone, 40);
        if (bearer(request)) { const c = await customerAuth(request, env); type = "customer"; ownerId = c.id; name = name || c.name; phone = phone || c.phone; }
        else if (request.headers.get("x-provider-token")) { const pr = await providerAuth(request, env); type = "provider"; ownerId = pr.id; name = name || pr.name; phone = phone || pr.phone; }
        if (!name || !phone) throw new HttpError(400, "اكتب اسمك ورقم جوالك حتى نرد عليك");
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
          setupRequired = (await adminAccountCount(env)) === 0;
        } catch {
          throw new HttpError(503, "جداول حساب الإدارة مو جاهزة بقاعدة البيانات، طبّق ترحيل حسابات الإدارة ثم حاول مرة ثانية");
        }
        let account = null;
        try { account = await adminSessionAuth(request, env); } catch { account = null; }
        return json({ ok: true, setupRequired, authenticated: !!account, username: account?.username || null }, 200, origin);
      }
      if (request.method === "POST" && path === "/api/admin/setup") {
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز إعداد الإدارة مو صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.password);
        if ((await adminAccountCount(env)) > 0) throw new HttpError(409, "حساب الإدارة الأول موجود من قبل، سجّل دخولك أو استخدم الاسترداد");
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
        if (!valid) throw new HttpError(401, "اسم حساب الإدارة أو كلمة السر مو صحيحة");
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
        if (!account) throw new HttpError(401, "لازم تسجّل دخولك للإدارة أولاً");
        const body = await bodyJson(request);
        validateAdminCredentials(account.username_norm, body.newPassword);
        const stored = await env.DB.prepare("SELECT * FROM admin_accounts WHERE id=? AND active=1").bind(account.id).first();
        if (!(await verifyAdminPassword(body.currentPassword, stored))) throw new HttpError(401, "كلمة السر الحالية مو صحيحة");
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
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز استرداد الإدارة مو صالح");
        const body = await bodyJson(request);
        const username = normalizeAdminUsername(body.username);
        validateAdminCredentials(username, body.newPassword);
        const account = await env.DB.prepare("SELECT id,username FROM admin_accounts WHERE username_norm=?").bind(username).first();
        if (!account) throw new HttpError(404, "حساب الإدارة مو موجود");
        const hashed = await hashAdminPassword(body.newPassword);
        await env.DB.prepare(`UPDATE admin_accounts
          SET password_hash=?,password_salt=?,password_iterations=?,active=1,updated_at=datetime('now') WHERE id=?`)
          .bind(hashed.hash, hashed.salt, hashed.iterations, account.id).run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE admin_id=? AND revoked_at IS NULL")
          .bind(account.id).run();
        await logAdmin(env, "admin_recovery_reset_password", "admin_account", account.id, account.username);
        return json({ ok: true }, 200, origin);
      }

      if (request.method === "POST" && path === "/api/admin/import/providers-sheet") {
        if (!recoveryTokenValid(request, env)) throw new HttpError(401, "رمز إعداد الإدارة مو صالح");
        const counts = await importProvidersFromSheet(env);
        return json({ ok: true, message: "تم استيراد المزودين وهم بانتظار الاعتماد والتوثيق", counts }, 200, origin);
      }

      if (path.startsWith("/api/admin/")) {
        await adminAuth(request, env);
        if (request.method === "GET" && path === "/api/admin/overview") {
          let providers;
          try {
            providers = await env.DB.prepare(`SELECT id,name,category,phone,district,approved,is_demo,created_at,cr_number,portfolio_url,service_areas,verification_status,verified_at
              FROM providers ORDER BY approved ASC, created_at DESC LIMIT 500`).all();
          } catch {
            providers = await env.DB.prepare("SELECT id,name,category,phone,district,approved,is_demo,created_at FROM providers ORDER BY approved ASC, created_at DESC LIMIT 500").all();
          }
          const [requests, counts] = await Promise.all([
            env.DB.prepare(`SELECT r.*,c.name AS customer_name,c.phone AS customer_phone,
              (SELECT COUNT(*) FROM quotes q WHERE q.request_id=r.id) AS quote_count,
              (SELECT COUNT(*) FROM request_invitations i WHERE i.request_id=r.id) AS invited_count
              FROM requests r JOIN customers c ON c.id=r.customer_id ORDER BY r.created_at DESC LIMIT 200`).all(),
            env.DB.prepare(`SELECT (SELECT COUNT(*) FROM requests) AS requests,(SELECT COUNT(*) FROM providers) AS providers,
              (SELECT COUNT(*) FROM quotes) AS quotes,
              (SELECT COUNT(*) FROM requests WHERE chosen_quote_id IS NOT NULL) AS chosen,
              (SELECT COUNT(*) FROM requests WHERE status='مكتمل') AS completed,
              (SELECT COUNT(*) FROM providers WHERE approved=1) AS approved_providers,
              (SELECT COUNT(*) FROM providers WHERE approved=0) AS pending_providers,
              (SELECT COALESCE(AVG(stars),0) FROM ratings) AS avg_rating,
              (SELECT COUNT(*) FROM ratings) AS ratings`).first(),
          ]);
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
            invoices = (inv.results || []).map(publicInvoice);
            const tk = await env.DB.prepare("SELECT * FROM support_tickets ORDER BY created_at DESC LIMIT 100").all();
            tickets = (tk.results || []).map(publicTicket);
            const ev = await env.DB.prepare("SELECT * FROM app_events ORDER BY created_at DESC LIMIT 50").all();
            events = ev.results || [];
            const er = await env.DB.prepare("SELECT * FROM error_events ORDER BY created_at DESC LIMIT 50").all();
            errors = er.results || [];
            adminNotifications = await listNotifications(env, "admin", "");
          } catch { /* قبل migration 0003: لوحة الأرقام الأساسية بس */ }
          metrics.conversion = metrics.requests ? Math.round((Number(metrics.chosen || 0) / Number(metrics.requests)) * 1000) / 10 : 0;
          return json({ ok: true, maxProviders: await maxProviders(env), paymentLink: await settingValue(env, "payment_link", ""),
            counts, metrics, invoices, tickets, events, errors, adminNotifications,
            providers: providers.results || [],
            requests: (requests.results || []).map((r) => ({ ...publicRequest(r), customerName: r.customer_name, customerPhone: r.customer_phone, quoteCount: r.quote_count, invitedCount: r.invited_count })) }, 200, origin);
        }
        const approve = path.match(/^\/api\/admin\/providers\/([^/]+)\/approval$/);
        if (request.method === "PATCH" && approve) {
          const body = await bodyJson(request);
          const approved = body.approved ? 1 : 0;
          const result = await env.DB.prepare("UPDATE providers SET approved=?,updated_at=datetime('now') WHERE id=?").bind(approved, approve[1]).run();
          if (!result.meta?.changes) throw new HttpError(404, "المزود مو موجود");
          await logAdmin(env, approved ? "approve_provider" : "suspend_provider", "provider", approve[1]);
          await notify(env, "provider", approve[1], approved ? "provider_approved" : "provider_suspended",
            approved ? "تم اعتمادك كمزود" : "تم إيقاف حسابك مؤقتاً",
            approved ? "الحين توصلك الطلبات اللي تناسب تخصصك للتسعير الأعمى" : "تواصل مع الدعم لمعرفة التفاصيل");
          await logEvent(env, approved ? "provider_approved" : "provider_suspended", "provider", approve[1]);
          return json({ ok: true }, 200, origin);
        }
        if (request.method === "PUT" && path === "/api/admin/settings") {
          const body = await bodyJson(request);
          const out = { ok: true };
          if (body.maxProviders !== undefined) {
            const value = Number(body.maxProviders);
            if (![6, 12].includes(value)) throw new HttpError(400, "الحد المسموح 6 أو 12 بس");
            await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('max_providers',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
              .bind(String(value)).run();
            await logAdmin(env, "update_max_providers", "settings", "max_providers", String(value));
            out.maxProviders = value;
          }
          if (body.paymentLink !== undefined) {
            const link = clean(body.paymentLink, 500);
            if (link && !/^https:\/\//i.test(link)) throw new HttpError(400, "رابط الدفع لازم يبدأ بـ https");
            await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES ('payment_link',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=datetime('now')")
              .bind(link).run();
            await logAdmin(env, "update_payment_link", "settings", "payment_link", link ? "set" : "cleared");
            out.paymentLink = link;
          }
          return json(out, 200, origin);
        }
        const verify = path.match(/^\/api\/admin\/providers\/([^/]+)\/verification$/);
        if (request.method === "PATCH" && verify) {
          const body = await bodyJson(request);
          const status = clean(body.status, 40);
          if (!["موثق", "مرفوض", "بانتظار التوثيق", "غير موثق"].includes(status)) throw new HttpError(400, "حالة التوثيق مو صالحة");
          let result;
          try {
            result = await env.DB.prepare(`UPDATE providers SET verification_status=?,
              verified_at=CASE WHEN ?='موثق' THEN datetime('now') ELSE verified_at END,updated_at=datetime('now') WHERE id=?`)
              .bind(status, status, verify[1]).run();
          } catch { throw new HttpError(503, "التوثيق بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          if (!result.meta?.changes) throw new HttpError(404, "المزود مو موجود");
          await logAdmin(env, "provider_verification", "provider", verify[1], status);
          await notify(env, "provider", verify[1], "verification", status === "موثق" ? "تم توثيق حسابك" : "تحديث حالة التوثيق",
            status === "موثق" ? "شارة «مزود موثق» تظهر للعملاء مع عروضك بدون كشف اسمك قبل الاختيار" : `حالة توثيقك الحين: ${status}`);
          await logEvent(env, "provider_verification", "provider", verify[1], status);
          return json({ ok: true, verificationStatus: status }, 200, origin);
        }
        if (request.method === "POST" && path === "/api/admin/invoices") {
          const body = await bodyJson(request); requireFields(body, ["providerId"]);
          const amount = Number(body.amount);
          if (!Number.isFinite(amount) || amount < 0) throw new HttpError(400, "حط مبلغ صحيح");
          const kind = ["commission", "subscription", "manual"].includes(body.kind) ? body.kind : "manual";
          const method = ["manual", "bank_transfer", "payment_link"].includes(body.paymentMethod) ? body.paymentMethod : "manual";
          const paymentUrl = clean(body.paymentUrl, 500) || (method === "payment_link" ? await settingValue(env, "payment_link", "") : "");
          if (paymentUrl && !/^https:\/\//i.test(paymentUrl)) throw new HttpError(400, "رابط الدفع لازم يبدأ بـ https");
          const provider = await env.DB.prepare("SELECT id FROM providers WHERE id=?").bind(body.providerId).first();
          if (!provider) throw new HttpError(404, "المزود مو موجود");
          const id = crypto.randomUUID();
          const invoiceNo = "INV-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + id.slice(0, 6).toUpperCase();
          try {
            await env.DB.prepare(`INSERT INTO invoices(id,invoice_no,provider_id,request_id,kind,amount,currency,payment_method,payment_url,due_at,notes)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(id, invoiceNo, body.providerId, clean(body.requestId, 80) || null, kind, amount,
              clean(body.currency, 20), method, paymentUrl, clean(body.dueAt, 40) || null, clean(body.notes, 500)).run();
          } catch { throw new HttpError(503, "الفواتير بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          await logAdmin(env, "create_invoice", "invoice", id, invoiceNo);
          await notify(env, "provider", body.providerId, "invoice", "عندك فاتورة جديدة", `${invoiceNo} — المبلغ ${amount}${clean(body.currency, 20) ? " " + clean(body.currency, 20) : ""}`);
          await logEvent(env, "invoice_created", "invoice", id, invoiceNo);
          return json({ ok: true, invoice: { id, invoiceNo } }, 201, origin);
        }
        const invoicePatch = path.match(/^\/api\/admin\/invoices\/([^/]+)$/);
        if (request.method === "PATCH" && invoicePatch) {
          const body = await bodyJson(request);
          const status = clean(body.status, 40);
          if (!["غير مدفوعة", "بانتظار التأكيد", "مدفوعة", "ملغاة"].includes(status)) throw new HttpError(400, "حالة الدفع مو صالحة");
          let result;
          try {
            result = await env.DB.prepare(`UPDATE invoices SET status=?,
              paid_at=CASE WHEN ?='مدفوعة' THEN datetime('now') ELSE paid_at END,updated_at=datetime('now') WHERE id=?`)
              .bind(status, status, invoicePatch[1]).run();
          } catch { throw new HttpError(503, "الفواتير بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          if (!result.meta?.changes) throw new HttpError(404, "الفاتورة مو موجودة");
          const inv = await env.DB.prepare("SELECT provider_id,invoice_no FROM invoices WHERE id=?").bind(invoicePatch[1]).first();
          await logAdmin(env, "update_invoice_status", "invoice", invoicePatch[1], status);
          if (inv?.provider_id) await notify(env, "provider", inv.provider_id, "invoice_status", "تحديث حالة فاتورة", `${inv.invoice_no} — ${status}`);
          await logEvent(env, "invoice_status", "invoice", invoicePatch[1], status);
          return json({ ok: true }, 200, origin);
        }
        const ticketPatch = path.match(/^\/api\/admin\/support-tickets\/([^/]+)$/);
        if (request.method === "PATCH" && ticketPatch) {
          const body = await bodyJson(request);
          const status = clean(body.status, 40) || "تم الرد";
          if (!["جديدة", "قيد المعالجة", "تم الرد", "مغلقة"].includes(status)) throw new HttpError(400, "حالة التذكرة مو صالحة");
          let result;
          try {
            result = await env.DB.prepare("UPDATE support_tickets SET status=?,admin_reply=?,updated_at=datetime('now') WHERE id=?")
              .bind(status, clean(body.adminReply, 2000), ticketPatch[1]).run();
          } catch { throw new HttpError(503, "الدعم بانتظار تفعيل migration 0003 على قاعدة البيانات"); }
          if (!result.meta?.changes) throw new HttpError(404, "التذكرة مو موجودة");
          const ticket = await env.DB.prepare("SELECT requester_type,requester_id,subject FROM support_tickets WHERE id=?").bind(ticketPatch[1]).first();
          await logAdmin(env, "update_support_ticket", "support_ticket", ticketPatch[1], status);
          if (ticket && ticket.requester_id && ["customer", "provider"].includes(ticket.requester_type)) {
            await notify(env, ticket.requester_type, ticket.requester_id, "support_reply", "ردّينا على تذكرة الدعم", ticket.subject);
          }
          await logEvent(env, "support_ticket_updated", "support_ticket", ticketPatch[1], status);
          return json({ ok: true }, 200, origin);
        }
        if (request.method === "GET" && path === "/api/admin/export") {
          const tables = ["customers", "providers", "requests", "request_invitations", "quotes", "ratings", "settings", "admin_actions",
            "notifications", "app_events", "error_events", "invoices", "support_tickets"];
          const backup = { exportedAt: new Date().toISOString(), service: "masnaek-plus", tables: {} };
          for (const table of tables) {
            try {
              const rows = await env.DB.prepare(`SELECT * FROM ${table} LIMIT 5000`).all();
              backup.tables[table] = (rows.results || []).map((row) => {
                const copy = { ...row };
                delete copy.token_hash; delete copy.password_hash; delete copy.password_salt;
                return copy;
              });
            } catch { backup.tables[table] = []; }
          }
          await logAdmin(env, "export_backup", "backup", "", backup.exportedAt);
          return json({ ok: true, backup }, 200, origin);
        }
        const reinvite = path.match(/^\/api\/admin\/requests\/([^/]+)\/invite$/);
        if (request.method === "POST" && reinvite) {
          const row = await env.DB.prepare("SELECT id,category FROM requests WHERE id=? AND chosen_quote_id IS NULL").bind(reinvite[1]).first();
          if (!row) throw new HttpError(404, "الطلب مو موجود أو مغلق");
          const invitedIds = await inviteProviders(env, row);
          await logAdmin(env, "invite_providers", "request", row.id, String(invitedIds.length));
          return json({ ok: true, invited: invitedIds.length }, 200, origin);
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
        errorCode: hashUnsupported ? "ADMIN_PASSWORD_HASH_UNSUPPORTED" : status === 500 ? "SERVER_ERROR" : "REQUEST_ERROR",
      }, status, origin);
    }
  },
};
