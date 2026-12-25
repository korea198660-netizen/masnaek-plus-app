import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";

// حاكِ حد Cloudflare Workers الحقيقي: PBKDF2 بأكثر من 100000 تكرار يرمي
// NotSupportedError في الإنتاج بينما Node يقبله، وهذا كان سبب فشل إنشاء الأدمن حياً.
const originalDeriveBits = crypto.subtle.deriveBits.bind(crypto.subtle);
crypto.subtle.deriveBits = (algorithm, key, length) => {
  if (algorithm?.name === "PBKDF2" && Number(algorithm.iterations) > 100000) {
    const error = new Error(`Pbkdf2 failed: iteration counts above 100000 are not supported (requested ${algorithm.iterations})`);
    error.name = "NotSupportedError";
    throw error;
  }
  return originalDeriveBits(algorithm, key, length);
};

const sqlite = new DatabaseSync(":memory:");
sqlite.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0002_admin_accounts.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0003_notifications_verification_billing_support.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0004_admin_roles_permissions.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0005_rate_limits_indexes.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0006_provider_activation_integrity.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0007_ads_maintenance.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0008_whatsapp_notifications.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0009_email_notifications.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0010_operations.sql", import.meta.url), "utf8"));

class Statement {
  constructor(sql) { this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  async first() { return sqlite.prepare(this.sql).get(...this.values) || null; }
  async all() { return { results: sqlite.prepare(this.sql).all(...this.values) }; }
  async run() {
    const result = sqlite.prepare(this.sql).run(...this.values);
    return { success: true, meta: { changes: Number(result.changes) } };
  }
}
const env = {
  DB: {
    prepare: (sql) => new Statement(sql),
    batch: async (statements) => Promise.all(statements.map((s) => s.run())),
  },
  ADMIN_TOKEN: "test-admin-token",
  ALLOWED_ORIGIN: "https://korea198660-netizen.github.io",
};
async function call(path, options = {}) {
  const response = await worker.fetch(new Request("https://api.example" + path, {
    ...options,
    headers: { origin: env.ALLOWED_ORIGIN, "content-type": "application/json", ...(options.headers || {}) },
  }), env);
  return { status: response.status, data: await response.json() };
}

let r = await call("/health");
assert.equal(r.status, 200); assert.equal(r.data.maxProviders, 12); // قرار المالك الصريح في 24 ديسمبر 2026


// حساب إدارة باسم مستخدم وكلمة سر: الإعداد الأول محمي برمز الاسترداد فقط
r = await call("/api/admin/auth/status");
assert.equal(r.status, 200); assert.equal(r.data.setupRequired, true); assert.equal(r.data.authenticated, false);
r = await call("/api/admin/setup", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "correct horse battery" }) });
assert.equal(r.status, 401);
for (const username of ["bad name@example.com", "admin@@example.com", "a".repeat(81)]) {
  r = await call("/api/admin/setup", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ username, password: "correct horse battery" }) });
  assert.equal(r.status, 400);
}
r = await call("/api/admin/setup", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ username: "Admin@Example.COM", password: "correct horse battery" }) });
assert.equal(r.status, 201); assert.equal(r.data.username, "admin@example.com");
let adminSession = r.data.sessionToken;
const storedAdmin = sqlite.prepare("SELECT * FROM admin_accounts WHERE username_norm='admin@example.com'").get();
assert.ok(storedAdmin.password_hash); assert.ok(storedAdmin.password_salt);
assert.equal(storedAdmin.password_iterations, 100000);
assert.equal(JSON.stringify(storedAdmin).includes("correct horse battery"), false);
r = await call("/api/admin/setup", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ username: "second", password: "another strong password" }) });
assert.equal(r.status, 409);
r = await call("/api/admin/overview");
assert.equal(r.status, 401);
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 200);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "wrong password value" }) });
assert.equal(r.status, 401);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "correct horse battery" }) });
assert.equal(r.status, 200); adminSession = r.data.sessionToken;
r = await call("/api/admin/change-password", { method: "POST", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ currentPassword: "correct horse battery", newPassword: "new correct horse battery" }) });
assert.equal(r.status, 200);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "correct horse battery" }) });
assert.equal(r.status, 401);
r = await call("/api/admin/logout", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
assert.equal(r.status, 200);
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 401);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "new correct horse battery" }) });
assert.equal(r.status, 200); adminSession = r.data.sessionToken;
// انتهاء الجلسة يمنع الإدارة
sqlite.prepare("UPDATE admin_sessions SET expires_at=datetime('now','-1 minute') WHERE token_hash IS NOT NULL AND revoked_at IS NULL").run();
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 401);

r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "new correct horse battery" }) });
assert.equal(r.status, 200); assert.equal(r.data.account.role, "owner"); adminSession = r.data.sessionToken;
const ownerId = r.data.account.id;
r = await call("/api/providers", { method: "POST", body: JSON.stringify({ name: "ورشة اختبار", category: "حديد", phone: "0501111111", district: "الرياض", crNumber: "1010000000", portfolioUrl: "https://example.com/work", serviceAreas: "شمال الرياض" }) });
assert.equal(r.data.provider.verificationStatus, "بانتظار التوثيق");
assert.equal(r.status, 201);
const provider = r.data.provider, providerToken = r.data.token;

r = await call(`/api/admin/providers/${provider.id}/approval`, { method: "PATCH", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ approved: true }) });
assert.equal(r.status, 200);

r = await call(`/api/admin/providers/${provider.id}/verification`, { method: "PATCH", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ status: "موثق" }) });
assert.equal(r.status, 200);

r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "عميل اختبار", phone: "0502222222", phoneConfirmed: true, confirmPhone: "0502222222" }) });
assert.equal(r.status, 201);
assert.equal(r.data.customer.phoneConfirmed, true);
assert.equal(r.data.customer.phoneConfirmationMethod, "self_confirmed");
const customerToken = r.data.token;

r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
  body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "باب حديد", dimensions: "120×220", district: "النرجس", photoDataUrl: "data:image/jpeg;base64,/9j/2Q==" }) });
assert.equal(r.status, 201); assert.equal(r.data.request.invited, 1);
const requestId = r.data.request.id;

// جلسة مستقلة للمزود تقرأ الطلب من قاعدة البيانات دون بيانات العميل
r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
assert.equal(r.data.providerRequests.length, 1);
assert.equal(JSON.stringify(r.data.providerRequests).includes("0502222222"), false);
assert.equal(JSON.stringify(r.data.providerRequests).includes("عميل اختبار"), false);

// الصورة ما تنرسل في القوائم؛ تنجاب عند الطلب لصاحب الطلب والمزود المدعو بس
assert.equal(r.data.providerRequests[0].hasPhoto, true);
assert.equal(r.data.providerRequests[0].photoDataUrl, "");
r = await call(`/api/requests/${requestId}/photo`, { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.status, 200); assert.ok(r.data.photoDataUrl.startsWith("data:image/jpeg"));
r = await call(`/api/requests/${requestId}/photo`, { headers: { "x-provider-token": providerToken } });
assert.equal(r.status, 200);
r = await call(`/api/requests/${requestId}/photo`);
assert.equal(r.status, 403);
r = await call("/api/bootstrap?limit=1&offset=0", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.customerRequests.length, 1);
assert.equal(r.data.customerRequests[0].hasPhoto, true);
assert.equal(r.data.customerRequests[0].photoDataUrl, "");
r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
  body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "صورة كبيرة", district: "النرجس", photoDataUrl: "data:image/jpeg;base64," + "A".repeat(530000) }) });
assert.equal(r.status, 413);

r = await call("/api/quotes", { method: "POST", headers: { "x-provider-token": providerToken },
  body: JSON.stringify({ requestId, price: 1800, duration: "7 أيام", warranty: "سنة" }) });
assert.equal(r.status, 201);

// جلسة العميل ترى العرض أعمى قبل الاختيار
r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.customerRequests[0].quotes.length, 1);
assert.equal(r.data.customerRequests[0].quotes[0].providerName, null);
assert.equal(r.data.customerRequests[0].quotes[0].verified, true);
assert.equal(r.data.customerRequests[0].quotes[0].portfolioUrl, null);
assert.equal(JSON.stringify(r.data.customerRequests).includes("1010000000"), false);
assert.ok(r.data.customerNotifications.some((n) => n.eventType === "new_quote"));
const quoteId = r.data.customerRequests[0].quotes[0].id;

r = await call(`/api/requests/${requestId}/choose`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ quoteId }) });
assert.equal(r.status, 200);
r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.customerRequests[0].quotes[0].providerName, "ورشة اختبار");
assert.equal(r.data.customerRequests[0].quotes[0].portfolioUrl, "https://example.com/work");
r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
assert.ok(r.data.providerNotifications.some((n) => n.eventType === "quote_chosen"));

r = await call(`/api/requests/${requestId}/rating`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ stars: 5, completed: true, finalAmount: 1800 }) });
assert.equal(r.status, 409); // لا عمولة قبل تأكيد المزود لقيمة الشغل
r = await call(`/api/requests/${requestId}/confirm-amount`, { method: "POST", headers: { "x-provider-token": providerToken }, body: JSON.stringify({ finalAmount: 1800 }) });
assert.equal(r.status, 200);
r = await call(`/api/requests/${requestId}/messages`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ body: "تمام، نكمل داخل التطبيق. رقمي 0502222222" }) });
assert.equal(r.status, 201); assert.equal(r.data.message.body.includes("0502222222"), false);
r = await call(`/api/requests/${requestId}/rating`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ stars: 5, completed: true, finalAmount: 1800 }) });
assert.equal(r.status, 200);

// فواتير وعمولة ودعم ولوحة أرقام ونسخة احتياطية
r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ paymentLink: "https://pay.example/masnaek" }) });
assert.equal(r.status, 200); assert.equal(r.data.paymentLink, "https://pay.example/masnaek");
r = await call("/api/admin/invoices", { method: "POST", headers: { "x-admin-session": adminSession },
  body: JSON.stringify({ providerId: provider.id, requestId, kind: "commission", amount: 90, paymentMethod: "payment_link" }) });
assert.equal(r.status, 409); // عمولة تلقائية 5% من 1800 عند الإكمال، لا تكرار يدوي
r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
assert.equal(r.data.providerInvoices.length, 1);
assert.equal(r.data.providerInvoices[0].amount, 90);
assert.equal(r.data.providerInvoices[0].currency, "SAR");
assert.ok(r.data.providerInvoices[0].dueAt); // due_at تلقائي حسب إعداد الاستحقاق
assert.equal(r.data.providerChosenRequests.length, 1);
assert.equal(r.data.providerChosenRequests[0].customerPhone, "0502222222");
const invoiceId = r.data.providerInvoices[0].id;
r = await call(`/api/admin/invoices/${invoiceId}`, { method: "PATCH", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ status: "مدفوعة" }) });
assert.equal(r.status, 200);
r = await call("/api/support-tickets", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
  body: JSON.stringify({ subject: "استفسار", message: "متى توصل العروض؟" }) });
assert.equal(r.status, 201); const ticketId = r.data.ticket.id;
r = await call(`/api/admin/support-tickets/${ticketId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
  body: JSON.stringify({ status: "تم الرد", adminReply: "توصلك إشعارات داخل التطبيق عند كل عرض." }) });
assert.equal(r.status, 200);
r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.supportTickets[0].status, "تم الرد");
assert.ok(r.data.customerNotifications.some((n) => n.eventType === "support_reply"));
r = await call("/api/notifications/read", { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: "{}" });
assert.equal(r.status, 200);
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 200);
assert.equal(r.data.metrics.verified_providers, 1);
assert.equal(r.data.metrics.commission_paid, 90);
assert.equal(r.data.metrics.conversion, 100);
assert.ok(r.data.events.length > 0);
r = await call("/api/admin/export", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 200);
assert.equal(JSON.stringify(r.data.backup).includes("token_hash"), false);
assert.ok(r.data.backup.tables.invoices.length >= 1);

// استيراد مزودين من شيت بأقسام جنباً إلى جنب: محمي بسر الإعداد فقط وبلا أرقام في الاستجابة
{
  const specs = [
    ["قسم الحديد", 25, 2, 3], ["قسم الالومنيوم", 32, 0, 0], ["قسم الاخشاب", 26, 0, 2],
    ["قسم الزجاج", 24, 0, 2], ["قسم الستانلس ستيل", 16, 1, 0],
  ];
  let seq = 10000000;
  const nextPhone = () => "05" + String(seq++);
  const sectionRows = specs.map(([label, valid, duplicates, invalid]) => {
    const rows = [];
    let firstPhone = "";
    for (let i = 0; i < valid; i++) {
      const phone = nextPhone();
      if (!firstPhone) firstPhone = phone;
      rows.push(["الصناعية القديمة", "فئة", i === 0 ? `${phone.slice(1)} / ${nextPhone()}` : phone, "مسئول", `مصنع ${label} ${i}`]);
    }
    for (let i = 0; i < duplicates; i++) rows.push(["السلي", "فئة", firstPhone, "مسئول", "مكرر"]);
    for (let i = 0; i < invalid; i++) rows.push(["السلي", "فئة", i === 0 ? "" : "114552094", "مسئول", "رقم غير صالح"]);
    return rows;
  });
  const maxRows = Math.max(...sectionRows.map((rows) => rows.length));
  const csvRows = [
    specs.map(([label]) => label).join(",,,,,,"),
    "",
    specs.map(() => "الموقع,الفئة الفرعية,رقم التواصل,المسئول,المصنع").join(",,"),
  ];
  for (let i = 0; i < maxRows; i++) {
    csvRows.push(sectionRows.map((rows) => (rows[i] || ["", "", "", "", ""]).join(",")).join(",,"));
  }
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    assert.match(String(url), /export\?format=csv&gid=121035770/);
    return new Response(csvRows.join("\n"), { status: 200, headers: { "content-type": "text/csv" } });
  };
  try {
    r = await call("/api/admin/import/providers-sheet", { method: "POST", body: "{}" });
    assert.equal(r.status, 401);
    r = await call("/api/admin/import/providers-sheet", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: "{}" });
    assert.equal(r.status, 200);
    assert.deepEqual(
      [r.data.counts.total, r.data.counts.valid, r.data.counts.inserted, r.data.counts.duplicatesInSheet, r.data.counts.invalidOrMissingPhone],
      [133, 123, 123, 3, 7]);
    assert.deepEqual(r.data.counts.byCategory, { "حديد": 25, "ألومنيوم": 32, "خشب": 26, "زجاج": 24, "ستانلس ستيل": 16 });
    assert.equal(JSON.stringify(r.data).includes("0510000000"), false);
    r = await call("/api/admin/import/providers-sheet", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: "{}" });
    assert.equal(r.status, 200);
    assert.equal(r.data.counts.inserted, 0);
    assert.equal(r.data.counts.skippedExisting, 123);
  } finally {
    globalThis.fetch = originalFetch;
  }
  const imported = sqlite.prepare(`SELECT COUNT(*) AS n FROM providers
    WHERE approved=0 AND is_demo=0 AND verification_status='بانتظار التوثيق'`).get();
  assert.equal(imported.n, 123);
  // لوحة الإدارة ترى المعلّقين كلهم (لا فلتر approved)، حتى مع رموز عميل/مزود قديمة مرافقة.
  r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin@example.com", password: "new correct horse battery" }) });
  assert.equal(r.status, 200); adminSession = r.data.sessionToken;
  r = await call("/api/admin/overview", { headers: {
    "x-admin-session": adminSession,
    authorization: "Bearer stale-customer-token",
    "x-provider-token": "stale-provider-token",
  } });
  assert.equal(r.status, 200);
  const pending = r.data.providers.filter((p) => !p.approved && !p.is_demo && p.verification_status === "بانتظار التوثيق");
  assert.equal(pending.length, 123);
  assert.equal(r.data.counts.pending_providers, 123);
  assert.ok(r.data.providers.length >= 124);
  // bootstrap بجلسات منتهية ينجح كزائر ويعلّم الرموز للمسح بدل كسر اللوحة ببانر انقطاع.
  r = await call("/api/bootstrap", { headers: {
    authorization: "Bearer stale-customer-token",
    "x-provider-token": "stale-provider-token",
  } });
  assert.equal(r.status, 200);
  assert.equal(r.data.invalidCustomerSession, true);
  assert.equal(r.data.invalidProviderSession, true);
  assert.equal(r.data.customer, null);
  assert.equal(r.data.provider, null);
  assert.equal(JSON.stringify(r.data).includes("0510000000"), false);
}


// تعدد الأدمن وحماية المالك: المالك يضيف، الإضافي بصلاحياته فقط، ولا حذف للتطبيق/المالك/البيانات
{
  r = await call("/api/admin/accounts", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 200); assert.equal(r.data.accounts.length, 1); assert.equal(r.data.accounts[0].role, "owner");
  r = await call("/api/admin/accounts", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ username: "Helper@Example.com", password: "temporary helper password", permissions: ["support"] }) });
  assert.equal(r.status, 201); assert.equal(r.data.account.role, "admin");
  assert.deepEqual(r.data.account.permissions, ["support"]); assert.equal(r.data.account.mustChangePassword, true);
  const helperId = r.data.account.id;
  r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "helper@example.com", password: "temporary helper password" }) });
  assert.equal(r.status, 200); assert.equal(r.data.mustChangePassword, true);
  let helperSession = r.data.sessionToken;
  // كلمة السر المؤقتة لا تفتح اللوحة قبل تغييرها
  r = await call("/api/admin/overview", { headers: { "x-admin-session": helperSession } });
  assert.equal(r.status, 403);
  r = await call("/api/admin/change-password", { method: "POST", headers: { "x-admin-session": helperSession },
    body: JSON.stringify({ currentPassword: "temporary helper password", newPassword: "helper own strong password" }) });
  assert.equal(r.status, 200);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": helperSession } });
  assert.equal(r.status, 200);
  assert.equal(r.data.providers.length, 0); assert.equal(r.data.requests.length, 0);
  assert.equal(r.data.invoices.length, 0); assert.ok(r.data.tickets.length >= 1);
  assert.equal(r.data.paymentLink, "");
  // ممنوع من إدارة الحسابات وحذف/إيقاف/تخفيض المالك وحذف نفسه والتطبيق والبيانات والنسخ الاحتياطي والتجريبي
  for (const attempt of [
    ["/api/admin/accounts", { method: "POST", body: JSON.stringify({ username: "x@example.com", password: "another strong password", permissions: [] }) }],
    [`/api/admin/accounts/${ownerId}`, { method: "DELETE" }],
    [`/api/admin/accounts/${ownerId}`, { method: "PATCH", body: JSON.stringify({ active: false, permissions: [] }) }],
    [`/api/admin/accounts/${ownerId}/reset-password`, { method: "POST", body: JSON.stringify({ password: "attacker strong password" }) }],
    [`/api/admin/accounts/${helperId}`, { method: "DELETE" }],
    ["/api/admin/app", { method: "DELETE" }],
    ["/api/admin/database", { method: "DELETE" }],
    ["/api/admin/data", { method: "DELETE" }],
    ["/api/admin/export", {}],
    ["/api/admin/demo", { method: "DELETE" }],
    ["/api/admin/demo/seed", { method: "POST", body: "{}" }],
    ["/api/admin/settings", { method: "PUT", body: JSON.stringify({ paymentLink: "https://evil.example" }) }],
    [`/api/admin/providers/${provider.id}/approval`, { method: "PATCH", body: JSON.stringify({ approved: false }) }],
    ["/api/admin/advertisements", { method: "POST", body: JSON.stringify({ kind: "banner", title: "إعلان", startsAt: new Date().toISOString(), endsAt: new Date(Date.now() + 86400000).toISOString() }) }],
    ["/api/admin/maintenance/plans", { method: "POST", body: JSON.stringify({ name: "خطة", category: "حديد", monthlyPrice: 100 }) }],
    ["/api/admin/settings", { method: "PUT", body: JSON.stringify({ maxProviders: 6 }) }],
  ]) {
    r = await call(attempt[0], { ...attempt[1], headers: { "x-admin-session": helperSession } });
    assert.equal(r.status, 403, attempt[0]);
  }
  // حتى المالك لا يحذف نفسه/آخر مالك من إدارة الحسابات، وقاعدة البيانات تمنع الحذف المباشر
  r = await call(`/api/admin/accounts/${ownerId}`, { method: "DELETE", headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 403);
  assert.throws(() => sqlite.prepare("DELETE FROM admin_accounts WHERE id=?").run(ownerId), /owner/);
  assert.throws(() => sqlite.prepare("UPDATE admin_accounts SET active=0 WHERE id=?").run(ownerId), /owner/);
  assert.throws(() => sqlite.prepare("UPDATE admin_accounts SET role='admin' WHERE id=?").run(ownerId), /owner/);
  // المالك يغيّر الصلاحية ثم يوقف الإضافي فيفقد جلسته ودخوله
  r = await call(`/api/admin/accounts/${helperId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ permissions: ["support", "requests"] }) });
  assert.equal(r.status, 200); assert.deepEqual(r.data.account.permissions, ["support", "requests"]);
  r = await call(`/api/admin/accounts/${helperId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ active: false }) });
  assert.equal(r.status, 200); assert.equal(r.data.account.active, false);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": helperSession } });
  assert.equal(r.status, 401);
  r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "helper@example.com", password: "helper own strong password" }) });
  assert.equal(r.status, 401);
  // إعادة تعيين من المالك + تفعيل، ثم حذف الإضافي فقط
  r = await call(`/api/admin/accounts/${helperId}/reset-password`, { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ password: "reset helper password" }) });
  assert.equal(r.status, 200);
  r = await call(`/api/admin/accounts/${helperId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ active: true }) });
  assert.equal(r.status, 200);
  r = await call(`/api/admin/accounts/${helperId}`, { method: "DELETE", headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 200);
  r = await call("/api/admin/accounts", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.data.accounts.length, 1);
  assert.ok(r.data.audit.some((a) => a.action === "create_admin_account" && a.actor_username === "admin@example.com"));
  assert.ok(r.data.audit.some((a) => a.action === "disable_admin_account" && a.actor_id === ownerId));
  assert.ok(r.data.audit.some((a) => a.action === "delete_admin_account"));
  assert.equal(JSON.stringify(r.data.audit).includes("temporary helper password"), false);
  assert.equal(JSON.stringify(r.data.audit).includes("reset helper password"), false);
}

// إعلانات موسومة + كسب صيانة + عقود وزيارات وقطع غيار + قياس إقفال
{
  const now = Date.now();
  r = await call("/api/admin/advertisements", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ kind: "featured_provider", placement: "provider_directory", providerId: provider.id,
      title: "ورشة مميزة", body: "إعلان اختبار", imageUrl: "https://example.com/ad.png",
      linkUrl: "https://example.com", category: "حديد", city: "الرياض", price: 500,
      startsAt: new Date(now - 60000).toISOString(), endsAt: new Date(now + 86400000).toISOString(), active: true }) });
  assert.equal(r.status, 201); assert.equal(r.data.advertisement.label, "مميز");
  const adId = r.data.advertisement.id;
  r = await call("/api/admin/advertisements", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ kind: "banner", placement: "home", title: "رابط غلط", linkUrl: "http://example.com",
      startsAt: new Date(now).toISOString(), endsAt: new Date(now + 86400000).toISOString() }) });
  assert.equal(r.status, 400);
  r = await call("/api/bootstrap");
  assert.equal(r.data.advertisements.length, 1);
  assert.match(r.data.advertisements[0].disclosure, /ما يغيّر ترتيب العروض العمياء/);
  assert.equal(JSON.stringify(r.data.advertisements).includes("0501111111"), false);
  r = await call(`/api/admin/advertisements/${adId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ active: false }) });
  assert.equal(r.status, 200);
  r = await call("/api/bootstrap");
  assert.equal(r.data.advertisements.length, 0);

  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ maintenanceSettings: { visitFeeEnabled: true, visitFeeAmount: 100,
      emergencyVisitFeeAmount: 200, deductVisitFeeOnCompletion: true, emergencySlaMinutes: 45 } }) });
  assert.equal(r.status, 200); assert.equal(r.data.maintenanceSettings.emergencyVisitFeeAmount, 200);
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "صيانة", maintenanceUrgency: "طارئ", category: "حديد",
      description: "باب ما يقفل", district: "النرجس" }) });
  assert.equal(r.status, 201); assert.equal(r.data.request.visitFeeAmount, 200);
  assert.equal(r.data.request.slaMinutes, 45); assert.ok(r.data.request.responseDueAt);
  const maintenanceRequestId = r.data.request.id;
  r = await call("/api/quotes", { method: "POST", headers: { "x-provider-token": providerToken },
    body: JSON.stringify({ requestId: maintenanceRequestId, price: 1000, duration: "اليوم", warranty: "6 شهور",
      partsAmount: 300, partsMarginPercent: 20 }) });
  assert.equal(r.status, 201);
  r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
  const maintenanceRequest = r.data.customerRequests.find((x) => x.id === maintenanceRequestId);
  assert.equal(maintenanceRequest.visitFeeAmount, 200);
  assert.ok(maintenanceRequest.firstQuoteAt);
  assert.equal(maintenanceRequest.quotes[0].partsAmount, 300);
  assert.equal(maintenanceRequest.quotes[0].ratingCount, 1);
  assert.equal(maintenanceRequest.quotes[0].completedJobs, 1);
  const maintenanceQuoteId = maintenanceRequest.quotes[0].id;
  r = await call(`/api/requests/${maintenanceRequestId}/choose`, { method: "POST",
    headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ quoteId: maintenanceQuoteId }) });
  assert.equal(r.status, 200);
  r = await call(`/api/requests/${maintenanceRequestId}/confirm-amount`, { method: "POST",
    headers: { "x-provider-token": providerToken }, body: JSON.stringify({ finalAmount: 1000 }) });
  assert.equal(r.status, 200);
  r = await call(`/api/requests/${maintenanceRequestId}/rating`, { method: "POST",
    headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ stars: 4, completed: true, finalAmount: 900 }) });
  assert.equal(r.status, 409); // اختلاف قيمة يوقف العمولة
  r = await call(`/api/requests/${maintenanceRequestId}/rating`, { method: "POST",
    headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ stars: 4, completed: true, finalAmount: 1000 }) });
  assert.equal(r.status, 200);
  const maintenanceInvoice = sqlite.prepare("SELECT * FROM invoices WHERE request_id=? AND kind='commission'").get(maintenanceRequestId);
  assert.equal(maintenanceInvoice.amount, 50); // 5% من القيمة المؤكدة
  assert.match(maintenanceInvoice.notes, /رسوم زيارة 200.*مخصومة/);
  assert.match(maintenanceInvoice.notes, /قطع غيار 300.*هامش مسجل 60/);
  assert.equal(sqlite.prepare("SELECT visit_fee_status FROM requests WHERE id=?").get(maintenanceRequestId).visit_fee_status,
    "مخصومة من قيمة الشغل");

  r = await call("/api/admin/maintenance/plans", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ name: "صيانة منشآت", category: "حديد", city: "الرياض",
      monthlyPrice: 1000, visitsPerMonth: 2, description: "زيارتان شهرياً" }) });
  assert.equal(r.status, 201);
  const planId = r.data.plan.id;
  r = await call("/api/maintenance/contracts", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ planId, facilityName: "منشأة اختبار", category: "حديد", district: "النرجس" }) });
  assert.equal(r.status, 201); assert.equal(r.data.contract.paymentMode, "provider_direct");
  const contractId = r.data.contract.id;
  r = await call(`/api/admin/maintenance/contracts/${contractId}`, { method: "PATCH",
    headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ providerId: provider.id, status: "نشط", paymentStatus: "بانتظار التأكيد" }) });
  assert.equal(r.status, 200);
  r = await call(`/api/admin/maintenance/contracts/${contractId}/visits`, { method: "POST",
    headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ scheduledAt: new Date(now + 86400000).toISOString(), notes: "فحص دوري" }) });
  assert.equal(r.status, 201);
  const visitId = r.data.visit.id;
  r = await call(`/api/maintenance/visits/${visitId}/complete`, { method: "POST",
    headers: { "x-provider-token": providerToken },
    body: JSON.stringify({ partsAmount: 200, partsMarginPercent: 25, notes: "تم الفحص" }) });
  assert.equal(r.status, 200);
  r = await call(`/api/admin/maintenance/contracts/${contractId}/invoice`, { method: "POST",
    headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.status, 201); assert.equal(r.data.invoice.amount, 50);
  r = await call(`/api/admin/maintenance/contracts/${contractId}/invoice`, { method: "POST",
    headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.status, 409);
  r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
  assert.equal(r.data.customerMaintenanceContracts[0].visits[0].partsMarginAmount, 50);
  assert.equal(JSON.stringify(r.data.customerMaintenanceContracts).includes("0501111111"), false);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 200);
  assert.ok(r.data.metrics.maintenance_requests >= 1);
  assert.ok(r.data.metrics.emergency_requests >= 1);
  assert.equal(r.data.metrics.active_contracts, 1);
  assert.ok(r.data.metrics.avg_minutes_first_quote >= 0);
  assert.ok(r.data.metrics.parts_margin_amount >= 110);
  assert.equal(r.data.maintenanceSettings.paymentMode, "provider_direct");
}


// واتساب تلقائي: موافقة صريحة، انتظار ربط، إرسال قالب دون رقم العميل، فشل وإعادة، وإيقاف
{
  r = await call("/health");
  assert.equal(r.data.whatsapp.status, "waiting_config");
  assert.equal(r.data.whatsapp.configured, false);
  r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
  assert.equal(r.data.provider.whatsapp_opt_in, 0);
  assert.equal(r.data.whatsapp.status, "waiting_config");
  r = await call("/api/providers/whatsapp-opt-in", { method: "POST", headers: { "x-provider-token": providerToken },
    body: JSON.stringify({ optIn: true }) });
  assert.equal(r.status, 200); assert.equal(r.data.whatsappOptIn, true);
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "بوابة حديد", district: "الياسمين" }) });
  assert.equal(r.status, 201); assert.equal(r.data.request.whatsapp.queued, 1);
  assert.equal(r.data.request.whatsapp.waitingConfig, 1); assert.equal(r.data.request.whatsapp.sent, 0);
  const waiting = sqlite.prepare("SELECT * FROM whatsapp_deliveries WHERE request_id=?").get(r.data.request.id);
  assert.equal(waiting.status, "waiting_config"); assert.equal(waiting.attempts, 0);
  assert.equal(JSON.stringify(waiting).includes("0502222222"), false);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.data.whatsapp.settings.status, "waiting_config");
  assert.equal(r.data.whatsapp.counts.waiting_config, 1);
  assert.equal(r.data.whatsapp.optInProviders, 1);
  assert.equal(JSON.stringify(r.data.whatsapp).includes("0502222222"), false);

  // ربط وهمي في الاختبار فقط: قالب رسمي، والمستلم مزود موافق، ولا رقم عميل في الحمولة
  env.WHATSAPP_ACCESS_TOKEN = "test-whatsapp-token";
  env.WHATSAPP_PHONE_NUMBER_ID = "123456789";
  env.WHATSAPP_WEBHOOK_VERIFY_TOKEN = "verify-test";
  const originalFetch = globalThis.fetch;
  let sentPayload = null;
  globalThis.fetch = async (url, options) => {
    assert.match(String(url), /graph\.facebook\.com\/v23\.0\/123456789\/messages/);
    assert.equal(options.headers.authorization, "Bearer test-whatsapp-token");
    sentPayload = JSON.parse(options.body);
    return new Response(JSON.stringify({ messages: [{ id: "wamid.test123" }] }), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    r = await call("/api/admin/whatsapp/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
    assert.equal(r.status, 200); assert.equal(r.data.result.sent, 1);
    assert.equal(sentPayload.to, "966501111111");
    assert.equal(sentPayload.type, "template");
    assert.equal(sentPayload.template.name, "masnaek_new_request_ar");
    assert.equal(JSON.stringify(sentPayload).includes("0502222222"), false);
    assert.equal(JSON.stringify(sentPayload).includes("عميل اختبار"), false);
    assert.equal(sqlite.prepare("SELECT status FROM whatsapp_deliveries WHERE id=?").get(waiting.id).status, "sent");
    // لا تكرار عند إعادة المعالجة
    r = await call("/api/admin/whatsapp/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
    assert.equal(r.data.result.sent, 0);
  } finally { globalThis.fetch = originalFetch; }

  // فشل مؤقت يسجل محاولة وموعد إعادة، ثم نجاح بعد تصفير إعادة المحاولة من الإدارة
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "صيانة", category: "حديد", description: "مفصلة باب", district: "النرجس" }) });
  assert.equal(r.status, 201);
  // إنشاء الطلب حاول الإرسال الحقيقي في بيئة الاختبار وفشل الشبكة أو نجح؟ لا نعتمد عليه: نعيد الحالة لفشل مضبوط.
  const failedId = sqlite.prepare("SELECT id FROM whatsapp_deliveries WHERE request_id=?").get(r.data.request.id).id;
  sqlite.prepare("UPDATE whatsapp_deliveries SET status='failed',attempts=1,error_code='130429',error_message='rate limit',next_retry_at=datetime('now','+5 minutes') WHERE id=?").run(failedId);
  r = await call("/api/admin/whatsapp/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.sent, 0); // موعد الإعادة ما جاء
  globalThis.fetch = async () => new Response(JSON.stringify({ messages: [{ id: "wamid.retry456" }] }), { status: 200, headers: { "content-type": "application/json" } });
  try {
    r = await call("/api/admin/whatsapp/process", { method: "POST", headers: { "x-admin-session": adminSession },
      body: JSON.stringify({ resetFailed: true }) });
    assert.equal(r.data.result.sent, 1);
    assert.equal(sqlite.prepare("SELECT status FROM whatsapp_deliveries WHERE id=?").get(failedId).status, "sent");
  } finally { globalThis.fetch = originalFetch; }

  // Webhook: تحقق، حالة تسليم، وإيقاف بالرد
  let webhook = await worker.fetch(new Request("https://api.example/api/whatsapp/webhook?hub.mode=subscribe&hub.verify_token=verify-test&hub.challenge=abc123"), env);
  assert.equal(webhook.status, 200); assert.equal(await webhook.text(), "abc123");
  webhook = await worker.fetch(new Request("https://api.example/api/whatsapp/webhook", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ entry: [{ changes: [{ value: {
      statuses: [{ id: "wamid.retry456", status: "delivered" }],
      messages: [{ from: "966501111111", text: { body: "إيقاف" } }],
    } }] }] }),
  }), env);
  assert.equal(webhook.status, 200);
  assert.equal(sqlite.prepare("SELECT status FROM whatsapp_deliveries WHERE id=?").get(failedId).status, "delivered");
  assert.equal(sqlite.prepare("SELECT whatsapp_opt_in FROM providers WHERE id=?").get(provider.id).whatsapp_opt_in, 0);
  delete env.WHATSAPP_ACCESS_TOKEN; delete env.WHATSAPP_PHONE_NUMBER_ID; delete env.WHATSAPP_WEBHOOK_VERIFY_TOKEN;
}


// إيميل تلقائي: بريد وموافقة، انتظار ربط، إرسال Resend دون رقم العميل، إعادة، وإيقاف
{
  r = await call("/health");
  assert.equal(r.data.email.status, "waiting_config");
  r = await call("/api/providers/email-opt-in", { method: "POST", headers: { "x-provider-token": providerToken },
    body: JSON.stringify({ optIn: true, email: "provider@example.com" }) });
  assert.equal(r.status, 200); assert.equal(r.data.emailOptIn, true);
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "توريد", category: "حديد", description: "زوايا حديد", district: "حطين" }) });
  assert.equal(r.status, 201); assert.equal(r.data.request.email.queued, 1);
  assert.equal(r.data.request.email.waitingConfig, 1); assert.equal(r.data.request.email.sent, 0);
  const waiting = sqlite.prepare("SELECT * FROM email_deliveries WHERE request_id=?").get(r.data.request.id);
  assert.equal(waiting.status, "waiting_config");
  assert.equal(JSON.stringify(waiting).includes("0502222222"), false);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.data.email.settings.status, "waiting_config");
  assert.equal(r.data.email.optInProviders, 1);
  assert.equal(JSON.stringify(r.data.email).includes("0502222222"), false);

  env.RESEND_API_KEY = "test-resend-key";
  env.EMAIL_FROM = "مصنعك بلس <notify@example.com>";
  const originalFetch = globalThis.fetch;
  let sentPayload = null;
  globalThis.fetch = async (url, options) => {
    assert.equal(String(url), "https://api.resend.com/emails");
    assert.equal(options.headers.authorization, "Bearer test-resend-key");
    sentPayload = JSON.parse(options.body);
    return new Response(JSON.stringify({ id: "email_test123" }), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    r = await call("/api/admin/email/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
    assert.equal(r.status, 200); assert.equal(r.data.result.sent, 1);
    assert.deepEqual(sentPayload.to, ["provider@example.com"]);
    assert.match(sentPayload.subject, /طلب جديد في مصنعك بلس/);
    assert.equal(JSON.stringify(sentPayload).includes("0502222222"), false);
    assert.equal(JSON.stringify(sentPayload).includes("عميل اختبار"), false);
    assert.match(sentPayload.text, /بيانات العميل ورقمه ما تظهر/);
    assert.equal(sqlite.prepare("SELECT status FROM email_deliveries WHERE id=?").get(waiting.id).status, "sent");
    r = await call("/api/admin/email/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
    assert.equal(r.data.result.sent, 0);
  } finally { globalThis.fetch = originalFetch; }

  // إيقاف من رابط الإيميل الموقّع
  const unsubscribePath = sentPayload.text.match(/\/api\/email\/unsubscribe\?[^\s]+/)[0];
  let unsub = await worker.fetch(new Request("https://api.example" + unsubscribePath), env);
  assert.equal(unsub.status, 200);
  assert.equal(sqlite.prepare("SELECT email_opt_in FROM providers WHERE id=?").get(provider.id).email_opt_in, 0);
  delete env.RESEND_API_KEY; delete env.EMAIL_FROM;
}

r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ maxProviders: 12 }) });
assert.equal(r.data.maxProviders, 12);
r = await call("/api/admin/demo/seed", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
assert.equal(r.status, 201);
r = await call("/api/admin/demo", { method: "DELETE", headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 200);



// تفعيل مزود مستورد برمز من الإدارة، ولا دعوة قبل التفعيل
{
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.data.providers.some(p => p.account_activated === 0), true);
  const importedId = sqlite.prepare("SELECT id,phone,category FROM providers WHERE account_activated=0 LIMIT 1").get();
  assert.ok(importedId);
  r = await call(`/api/admin/providers/${importedId.id}/activation-code`, { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.status, 200); assert.ok(r.data.code);
  r = await call("/api/providers/claim", { method: "POST", body: JSON.stringify({ phone: importedId.phone, category: importedId.category, code: "WRONGCODE" }) });
  assert.equal(r.status, 401);
  const claimCode = sqlite.prepare("SELECT activation_code_hash FROM providers WHERE id=?").get(importedId.id).activation_code_hash;
  assert.ok(claimCode && !claimCode.includes("WRONG"));
  // نعيد الإصدار لأننا لا نحتفظ بالرمز الصحيح في متغير بعد محاولة خاطئة مقصودة
  r = await call(`/api/admin/providers/${importedId.id}/activation-code`, { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  const code = r.data.code;
  r = await call("/api/providers/claim", { method: "POST", body: JSON.stringify({ phone: importedId.phone, category: importedId.category, code }) });
  assert.equal(r.status, 200); assert.ok(r.data.token);
  assert.equal(sqlite.prepare("SELECT account_activated FROM providers WHERE id=?").get(importedId.id).account_activated, 1);
}

// إصلاحات خبير: أصل غير مصرح، جوال، رمز مستورد متوقع، وحد الدعوات
{
  r = await call("/api/customers", { method: "POST", headers: { origin: "https://evil.example" },
    body: JSON.stringify({ name: "مهاجم", phone: "0503333333" }) });
  assert.equal(r.status, 403);
  r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "رقم غلط", phone: "123" }) });
  assert.equal(r.status, 400);
  r = await call("/api/bootstrap", { headers: { "x-provider-token": "masnaek-import-token-v1|test|0510000000" } });
  assert.equal(r.status, 200); assert.equal(r.data.invalidProviderSession, true); assert.equal(r.data.provider, null);
  // إعادة الدعوة لا تتجاوز حد 6 حتى لو تغير الحد ثم رجع
  const inviteCount = sqlite.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=?").get(requestId).n;
  assert.ok(inviteCount <= 6);
}


// عمليات 0010: إعدادات عقد الواجهة، أسعار إرشادية، خطط بلا سعر وهمي، تأكيد جوال
{
  r = await call("/api/bootstrap");
  assert.deepEqual(r.data.guidePrices, []); // لا أسعار افتراضية وهمية
  assert.equal(r.data.providerAvailability.byCategory["زجاج"], 0);
  assert.ok(r.data.providerAvailability.approvedActiveProviders >= 1);
  assert.ok(r.data.providerAvailability.approvedActiveProviders < 123); // المستوردون ما ينحسبون
  assert.equal(r.data.operationsSettings.escalationEnabled, true);
  assert.equal(r.data.operationsSettings.reinviteMaxRounds, null); // null = غير مضبوط

  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ operationsSettings: { escalationAfterHours: 1, reinviteAfterHours: 1,
      reinviteMaxRounds: 1, commissionDueDays: 7, commissionReminderAfterDays: 1,
      suspendOverdueEnabled: false, suspendWarningDays: 1, suspendAfterOverdueDays: 3 } }) });
  assert.equal(r.status, 200);
  assert.equal(r.data.operationsSettings.escalationAfterHours, 1);
  assert.equal(r.data.operationsSettings.suspendOverdueEnabled, false);
  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ operationsSettings: { escalationAfterHours: 0 } }) });
  assert.equal(r.status, 400);

  // أسعار إرشادية: مسودة لا تظهر، منشورة تظهر، إيقاف يخفي، وحذف
  r = await call("/api/admin/guide-prices", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ title: "باب حديد إرشادي", category: "حديد", city: "الرياض",
      minPrice: 1000, maxPrice: 2000, unit: "باب", description: "سعر إرشادي من الإدارة", published: false }) });
  assert.equal(r.status, 201); assert.equal(r.data.guidePrice.published, false);
  const guideId = r.data.guidePrice.id;
  r = await call("/api/bootstrap");
  assert.equal(r.data.guidePrices.some((g) => g.id === guideId), false);
  r = await call(`/api/admin/guide-prices/${guideId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ published: true }) });
  assert.equal(r.status, 200); assert.equal(r.data.guidePrice.active, true);
  r = await call("/api/bootstrap");
  const publishedGuide = r.data.guidePrices.find((g) => g.id === guideId);
  assert.ok(publishedGuide); assert.equal(publishedGuide.minPrice, 1000); assert.equal(publishedGuide.maxPrice, 2000);
  r = await call("/api/admin/guide-prices", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ title: "غلط", category: "حديد", minPrice: 2000, maxPrice: 1000, published: true }) });
  assert.equal(r.status, 400);
  r = await call("/api/admin/guide-prices", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ title: "بلا سعر", category: "حديد", minPrice: 0, published: true }) });
  assert.equal(r.status, 400);
  r = await call(`/api/admin/guide-prices/${guideId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ active: false }) });
  assert.equal(r.status, 200);
  r = await call("/api/bootstrap");
  assert.equal(r.data.guidePrices.some((g) => g.id === guideId), false);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.ok(r.data.guidePrices.some((g) => g.id === guideId)); // الإدارة ترى الكل
  assert.equal(r.data.operationsSettings.commissionDueDays, 7);
  r = await call(`/api/admin/guide-prices/${guideId}`, { method: "DELETE", headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 200);

  // خطط صيانة: حفظ بلا سعر monthlyPrice:null مسودة، والنشر يرفض بلا سعر
  r = await call("/api/admin/maintenance/plans", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ name: "خطة مسودة", category: "خشب", monthlyPrice: null, published: false }) });
  assert.equal(r.status, 201); assert.equal(r.data.plan.monthlyPrice, null); assert.equal(r.data.plan.published, false);
  const draftPlanId = r.data.plan.id;
  r = await call("/api/bootstrap");
  assert.equal(r.data.maintenancePlans.some((plan) => plan.id === draftPlanId), false);
  r = await call(`/api/admin/maintenance/plans/${draftPlanId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ published: true }) });
  assert.equal(r.status, 400);
  r = await call(`/api/admin/maintenance/plans/${draftPlanId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ monthlyPrice: 800, published: true }) });
  assert.equal(r.status, 200); assert.equal(r.data.plan.monthlyPrice, 800); assert.equal(r.data.plan.published, true);
  r = await call("/api/bootstrap");
  assert.ok(r.data.maintenancePlans.some((plan) => plan.id === draftPlanId));
  r = await call(`/api/admin/maintenance/plans/${draftPlanId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ published: false, monthlyPrice: null }) });
  assert.equal(r.status, 200); assert.equal(r.data.plan.monthlyPrice, null);
  r = await call("/api/bootstrap");
  assert.equal(r.data.maintenancePlans.some((plan) => plan.id === draftPlanId), false);

  // تأكيد جوال: تسجيل بلا تأكيد ثم رفض طلب، مطابقة خاطئة، ثم checkbox
  r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "عميل بلا تأكيد", phone: "0504444444" }) });
  assert.equal(r.status, 201); assert.equal(r.data.customer.phoneConfirmed, false);
  const unconfirmedToken = r.data.token;
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${unconfirmedToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "باب", district: "النرجس" }) });
  assert.equal(r.status, 400); assert.equal(r.data.errorCode, "PHONE_CONFIRMATION_REQUIRED");
  r = await call("/api/customers/phone-confirmation", { method: "POST", headers: { authorization: `Bearer ${unconfirmedToken}` },
    body: JSON.stringify({ confirmPhone: "0505555555" }) });
  assert.equal(r.status, 400); assert.equal(r.data.errorCode, "PHONE_CONFIRMATION_MISMATCH");
  r = await call("/api/customers/phone-confirmation", { method: "POST", headers: { authorization: `Bearer ${unconfirmedToken}` },
    body: JSON.stringify({ phoneConfirmed: true }) });
  assert.equal(r.status, 200); assert.equal(r.data.customer.phoneConfirmationMethod, "self_confirmed");
  assert.equal(JSON.stringify(r.data).includes("OTP") && r.data.customer.phoneConfirmationMethod === "otp", false);
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${unconfirmedToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "باب بعد التأكيد", district: "النرجس" }) });
  assert.equal(r.status, 201);
  r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "مطابقة غلط", phone: "0506666666", confirmPhone: "0507777777" }) });
  assert.equal(r.status, 400);
  r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "مطابقة صح", phone: "0506666666", confirmPhone: "0506666666" }) });
  assert.equal(r.status, 201); assert.equal(r.data.customer.phoneConfirmed, true);
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "باب", district: "النرجس", confirmPhone: "0509999999" }) });
  assert.equal(r.status, 400); assert.equal(r.data.errorCode, "PHONE_CONFIRMATION_MISMATCH");
}

// تصعيد أول عرض مرة واحدة + بدلاء عند عدم الرد ضمن حد 12 + استبعاد غير المؤهل
{
  let seq = 20000000;
  const insertProvider = (category, { approved = 1, activated = 1, suspended = false } = {}) => {
    const id = crypto.randomUUID();
    sqlite.prepare(`INSERT INTO providers(id,name,category,phone,district,token_hash,approved,is_demo,account_activated,suspended_at,suspension_reason)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(id, `مزود ${category} ${seq}`, category, "05" + String(seq++),
      "الرياض", "hash-" + id, approved, 0, activated, suspended ? "2026-12-25 00:00:00" : null,
      suspended ? "إيقاف يدوي من الإدارة" : "");
    return id;
  };

  insertProvider("زجاج"); insertProvider("زجاج");
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "زجاج", description: "واجهة زجاج", district: "حطين" }) });
  assert.equal(r.status, 201); assert.equal(r.data.request.invited, 2);
  const glassRequestId = r.data.request.id;
  sqlite.prepare("UPDATE requests SET created_at=datetime('now','-2 days') WHERE id=?").run(glassRequestId);
  sqlite.prepare("UPDATE request_invitations SET invited_at=datetime('now','-2 days') WHERE request_id=?").run(glassRequestId);
  insertProvider("زجاج"); insertProvider("زجاج"); insertProvider("زجاج");
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.status, 200);
  assert.equal(r.data.result.escalated, 1);
  assert.equal(r.data.result.replacementInvited, 3);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=?").get(glassRequestId).n, 5);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=? AND invitation_kind='replacement'").get(glassRequestId).n, 3);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM notifications WHERE recipient_type='admin' AND event_type='first_quote_escalation' AND request_id=?").get(glassRequestId).n, 1);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.escalated, 0); // دون تكرار
  assert.equal(r.data.result.replacementInvited, 0);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM notifications WHERE recipient_type='admin' AND event_type='first_quote_escalation' AND request_id=?").get(glassRequestId).n, 1);

  // حد 12 إجمالاً: 12 مؤهلاً + غير معتمد + غير مفعّل + موقوف، ولا بديل يتجاوز الحد
  for (let i = 0; i < 12; i++) insertProvider("خشب");
  const unapprovedId = insertProvider("خشب", { approved: 0 });
  const unactivatedId = insertProvider("خشب", { approved: 1, activated: 0 });
  const suspendedId = insertProvider("خشب", { approved: 1, suspended: true });
  r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
    body: JSON.stringify({ type: "تصنيع", category: "خشب", description: "باب خشب", district: "الياسمين" }) });
  assert.equal(r.status, 201); assert.equal(r.data.request.invited, 12);
  const woodRequestId = r.data.request.id;
  sqlite.prepare("UPDATE requests SET created_at=datetime('now','-2 days') WHERE id=?").run(woodRequestId);
  sqlite.prepare("UPDATE request_invitations SET invited_at=datetime('now','-2 days') WHERE request_id=?").run(woodRequestId);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.status, 200);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=?").get(woodRequestId).n, 12);
  for (const badId of [unapprovedId, unactivatedId, suspendedId]) {
    assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM request_invitations WHERE request_id=? AND provider_id=?")
      .get(woodRequestId, badId).n, 0);
  }
  r = await call("/api/bootstrap");
  assert.equal(r.data.providerAvailability.byCategory["زجاج"], 5);
  assert.equal(r.data.providerAvailability.byCategory["خشب"], 12);

  // تقرير تشغيل: 3 عروض على طلب الزجاج ثم حقول العقد
  const glassInvitees = sqlite.prepare("SELECT provider_id FROM request_invitations WHERE request_id=? LIMIT 3").all(glassRequestId);
  for (const [index, invitee] of glassInvitees.entries()) {
    sqlite.prepare("INSERT INTO quotes(id,request_id,provider_id,price,duration,warranty,is_demo,created_at) VALUES (?,?,?,?,?,?,0,datetime('now','-2 days','+30 minutes'))")
      .run(crypto.randomUUID(), glassRequestId, invitee.provider_id, 1000 + index * 100, "5 أيام", "سنة");
  }
  sqlite.prepare("UPDATE requests SET first_quote_at=datetime(created_at,'+30 minutes') WHERE id=?").run(glassRequestId);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.equal(r.status, 200);
  const report = r.data.operationsReport;
  assert.ok(report.requestsTotal >= 8);
  assert.ok(report.requestsWithQuotes >= 3);
  assert.ok(report.requestsWithThreePlusQuotes >= 1);
  assert.ok(report.chosenRequests >= 2);
  assert.ok(report.completedRequests >= 2);
  assert.ok(report.conversionRate > 0);
  assert.ok(report.quotesTotal >= 5);
  assert.ok(report.avgMinutesFirstQuote > 0);
  assert.ok(report.overdueFirstResponse >= 1); // طلب الخشب المصعّد بلا عرض
  assert.ok(report.reinvitedRequests >= 1);
  assert.equal(typeof report.overdueInvoices, "number");
  assert.equal(typeof report.commissionDue, "number");
  assert.ok(report.commissionPaid >= 90);
  assert.equal(typeof report.suspendedOverdueProviders, "number");
}

// تحصيل عمولة: due_at تلقائي، تذكير، انتهاء مهلة، إيقاف فقط عند تفعيل السياسة
{
  r = await call("/api/admin/invoices", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ providerId: provider.id, kind: "commission", amount: 100 }) });
  assert.equal(r.status, 201); assert.ok(r.data.invoice.dueAt);
  const collectionInvoiceId = r.data.invoice.id;
  const dueDiff = sqlite.prepare("SELECT CAST(julianday(due_at)-julianday(date('now')) AS INTEGER) AS d FROM invoices WHERE id=?")
    .get(collectionInvoiceId).d;
  assert.equal(dueDiff, 7);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM invoice_collection_events WHERE invoice_id=? AND event_type='due_scheduled'")
    .get(collectionInvoiceId).n, 1);

  sqlite.prepare("UPDATE invoices SET due_at=date('now','-1 day') WHERE id=?").run(collectionInvoiceId);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.commissionOverdue, 1);
  assert.equal(sqlite.prepare("SELECT approved FROM providers WHERE id=?").get(provider.id).approved, 1);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.commissionOverdue, 0); // تذكير دون تكرار
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM invoice_collection_events WHERE invoice_id=? AND event_type='overdue'")
    .get(collectionInvoiceId).n, 1);

  sqlite.prepare("UPDATE invoices SET due_at=date('now','-10 days') WHERE id=?").run(collectionInvoiceId);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.providersSuspended, 0); // السياسة غير مفعّلة
  assert.equal(sqlite.prepare("SELECT approved FROM providers WHERE id=?").get(provider.id).approved, 1);

  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ operationsSettings: { suspendOverdueEnabled: true } }) });
  assert.equal(r.status, 200);
  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.providersSuspended, 1);
  const suspendedProvider = sqlite.prepare("SELECT * FROM providers WHERE id=?").get(provider.id);
  assert.equal(suspendedProvider.approved, 0);
  assert.ok(suspendedProvider.suspended_at);
  assert.match(suspendedProvider.suspension_reason, /تأخر سداد فاتورة العمولة/);
  assert.equal(suspendedProvider.suspended_for_invoice_id, collectionInvoiceId);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM invoice_collection_events WHERE invoice_id=? AND event_type='suspend_warning'")
    .get(collectionInvoiceId).n, 1);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM invoice_collection_events WHERE invoice_id=? AND event_type='provider_suspended'")
    .get(collectionInvoiceId).n, 1);
  r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
  assert.ok(r.data.operationsReport.suspendedOverdueProviders >= 1);
  assert.ok(r.data.operationsReport.overdueInvoices >= 1);
  assert.ok(r.data.operationsReport.commissionOverdue >= 100);
  assert.ok(r.data.collectionEvents.some((e) => e.eventType === "provider_suspended"));

  r = await call("/api/admin/operations/process", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
  assert.equal(r.data.result.providersSuspended, 0);
  r = await call(`/api/admin/invoices/${collectionInvoiceId}`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ status: "مدفوعة" }) });
  assert.equal(r.status, 200);
  assert.equal(sqlite.prepare("SELECT approved FROM providers WHERE id=?").get(provider.id).approved, 0); // لا إعادة تفعيل تلقائية
  r = await call(`/api/admin/providers/${provider.id}/approval`, { method: "PATCH", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ approved: true }) });
  assert.equal(r.status, 200);
  const reactivated = sqlite.prepare("SELECT approved,suspended_at,suspended_for_invoice_id FROM providers WHERE id=?").get(provider.id);
  assert.equal(reactivated.approved, 1); assert.equal(reactivated.suspended_at, null);
  assert.equal(reactivated.suspended_for_invoice_id, null);

  // فاتورة عمولة عقد صيانة جديدة تأخذ due_at تلقائياً أيضاً
  const contractRow = sqlite.prepare("SELECT id FROM maintenance_contracts LIMIT 1").get();
  r = await call(`/api/admin/maintenance/contracts/${contractRow.id}/invoice`, { method: "POST",
    headers: { "x-admin-session": adminSession }, body: JSON.stringify({ period: "2027-01" }) });
  assert.equal(r.status, 201); assert.ok(r.data.invoice.dueAt);

  // commissionDueDays=null يعني غير مضبوط: فاتورة جديدة بلا due_at تلقائي
  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ operationsSettings: { commissionDueDays: null, suspendOverdueEnabled: false } }) });
  assert.equal(r.data.operationsSettings.commissionDueDays, null);
  r = await call("/api/admin/invoices", { method: "POST", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ providerId: provider.id, kind: "manual", amount: 10 }) });
  assert.equal(r.status, 201); assert.equal(r.data.invoice.dueAt, null);
  r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-session": adminSession },
    body: JSON.stringify({ operationsSettings: { commissionDueDays: 14 } }) });
  assert.equal(r.status, 200);
}

// ensureOperationsSchema دفاعي: قاعدة بلا migration 0010 تعمل bootstrap/عميل/scheduled
{
  const fresh = new DatabaseSync(":memory:");
  for (const file of ["0001_init.sql", "0002_admin_accounts.sql",
    "0003_notifications_verification_billing_support.sql", "0004_admin_roles_permissions.sql",
    "0005_rate_limits_indexes.sql", "0006_provider_activation_integrity.sql",
    "0007_ads_maintenance.sql", "0008_whatsapp_notifications.sql", "0009_email_notifications.sql"]) {
    fresh.exec(readFileSync(new URL("../migrations/" + file, import.meta.url), "utf8"));
  }
  class FreshStatement {
    constructor(sql) { this.sql = sql; this.values = []; }
    bind(...values) { this.values = values; return this; }
    async first() { return fresh.prepare(this.sql).get(...this.values) || null; }
    async all() { return { results: fresh.prepare(this.sql).all(...this.values) }; }
    async run() {
      const result = fresh.prepare(this.sql).run(...this.values);
      return { success: true, meta: { changes: Number(result.changes) } };
    }
  }
  const freshEnv = {
    DB: { prepare: (sql) => new FreshStatement(sql),
      batch: async (statements) => Promise.all(statements.map((s) => s.run())) },
    ADMIN_TOKEN: "fresh-admin-token",
    ALLOWED_ORIGIN: env.ALLOWED_ORIGIN,
  };
  const freshCall = async (path, options = {}) => {
    const response = await worker.fetch(new Request("https://api.example" + path, {
      ...options,
      headers: { origin: env.ALLOWED_ORIGIN, "content-type": "application/json", ...(options.headers || {}) },
    }), freshEnv);
    return { status: response.status, data: await response.json() };
  };
  let fr = await freshCall("/api/bootstrap");
  assert.equal(fr.status, 200);
  assert.deepEqual(fr.data.guidePrices, []);
  assert.equal(fr.data.providerAvailability.approvedActiveProviders, 0);
  assert.equal(fr.data.operationsSettings.escalationAfterHours, 4);
  fr = await freshCall("/api/customers", { method: "POST",
    body: JSON.stringify({ name: "عميل قاعدة قديمة", phone: "0508888888", confirmPhone: "0508888888" }) });
  assert.equal(fr.status, 201); assert.equal(fr.data.customer.phoneConfirmed, true);
  let scheduledPromise = null;
  await worker.scheduled({}, freshEnv, { waitUntil: (promise) => { scheduledPromise = promise; } });
  const settled = await scheduledPromise;
  assert.equal(settled[0].status, "fulfilled"); // processOperations
  assert.ok(fresh.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='guide_prices'").get());
  assert.ok(fresh.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='invoice_collection_events'").get());
  assert.ok(fresh.prepare("PRAGMA table_info(customers)").all().some((c) => c.name === "phone_confirmed_at"));
  assert.ok(fresh.prepare("PRAGMA table_info(requests)").all().some((c) => c.name === "replacement_rounds"));
  assert.equal(fresh.prepare("SELECT value FROM settings WHERE key='ops_escalation_after_hours'").get().value, "4");
}


console.log("worker integration test passed");
