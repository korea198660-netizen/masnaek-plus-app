import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";

const sqlite = new DatabaseSync(":memory:");
sqlite.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0002_admin_accounts.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0003_notifications_verification_billing_support.sql", import.meta.url), "utf8"));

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
assert.equal(r.status, 200); assert.equal(r.data.maxProviders, 6);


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

r = await call("/api/providers", { method: "POST", body: JSON.stringify({ name: "ورشة اختبار", category: "حديد", phone: "0501111111", district: "الرياض", crNumber: "1010000000", portfolioUrl: "https://example.com/work", serviceAreas: "شمال الرياض" }) });
assert.equal(r.data.provider.verificationStatus, "بانتظار التوثيق");
assert.equal(r.status, 201);
const provider = r.data.provider, providerToken = r.data.token;

r = await call(`/api/admin/providers/${provider.id}/approval`, { method: "PATCH", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ approved: true }) });
assert.equal(r.status, 200);

r = await call(`/api/admin/providers/${provider.id}/verification`, { method: "PATCH", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ status: "موثق" }) });
assert.equal(r.status, 200);

r = await call("/api/customers", { method: "POST", body: JSON.stringify({ name: "عميل اختبار", phone: "0502222222" }) });
assert.equal(r.status, 201);
const customerToken = r.data.token;

r = await call("/api/requests", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
  body: JSON.stringify({ type: "تصنيع", category: "حديد", description: "باب حديد", dimensions: "120×220", district: "النرجس" }) });
assert.equal(r.status, 201); assert.equal(r.data.request.invited, 1);
const requestId = r.data.request.id;

// جلسة مستقلة للمزود تقرأ الطلب من قاعدة البيانات دون بيانات العميل
r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
assert.equal(r.data.providerRequests.length, 1);
assert.equal(JSON.stringify(r.data.providerRequests).includes("0502222222"), false);
assert.equal(JSON.stringify(r.data.providerRequests).includes("عميل اختبار"), false);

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

r = await call(`/api/requests/${requestId}/rating`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ stars: 5 }) });
assert.equal(r.status, 200);

// فواتير وعمولة ودعم ولوحة أرقام ونسخة احتياطية
r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ paymentLink: "https://pay.example/masnaek" }) });
assert.equal(r.status, 200); assert.equal(r.data.paymentLink, "https://pay.example/masnaek");
r = await call("/api/admin/invoices", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN },
  body: JSON.stringify({ providerId: provider.id, requestId, kind: "commission", amount: 90, paymentMethod: "payment_link" }) });
assert.equal(r.status, 201); const invoiceId = r.data.invoice.id;
r = await call("/api/bootstrap", { headers: { "x-provider-token": providerToken } });
assert.equal(r.data.providerInvoices.length, 1);
assert.equal(r.data.providerInvoices[0].paymentUrl, "https://pay.example/masnaek");
assert.equal(r.data.providerInvoices[0].currency, "");
r = await call(`/api/admin/invoices/${invoiceId}`, { method: "PATCH", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ status: "مدفوعة" }) });
assert.equal(r.status, 200);
r = await call("/api/support-tickets", { method: "POST", headers: { authorization: `Bearer ${customerToken}` },
  body: JSON.stringify({ subject: "استفسار", message: "متى توصل العروض؟" }) });
assert.equal(r.status, 201); const ticketId = r.data.ticket.id;
r = await call(`/api/admin/support-tickets/${ticketId}`, { method: "PATCH", headers: { "x-admin-token": env.ADMIN_TOKEN },
  body: JSON.stringify({ status: "تم الرد", adminReply: "توصلك إشعارات داخل التطبيق عند كل عرض." }) });
assert.equal(r.status, 200);
r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.supportTickets[0].status, "تم الرد");
assert.ok(r.data.customerNotifications.some((n) => n.eventType === "support_reply"));
r = await call("/api/notifications/read", { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: "{}" });
assert.equal(r.status, 200);
r = await call("/api/admin/overview", { headers: { "x-admin-token": env.ADMIN_TOKEN } });
assert.equal(r.status, 200);
assert.equal(r.data.metrics.verified_providers, 1);
assert.equal(r.data.metrics.commission_paid, 90);
assert.equal(r.data.metrics.conversion, 100);
assert.ok(r.data.events.length > 0);
r = await call("/api/admin/export", { headers: { "x-admin-token": env.ADMIN_TOKEN } });
assert.equal(r.status, 200);
assert.equal(JSON.stringify(r.data.backup).includes("token_hash"), false);
assert.ok(r.data.backup.tables.invoices.length >= 1);

r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ maxProviders: 12 }) });
assert.equal(r.data.maxProviders, 12);
r = await call("/api/admin/demo/seed", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: "{}" });
assert.equal(r.status, 201);
r = await call("/api/admin/demo", { method: "DELETE", headers: { "x-admin-token": env.ADMIN_TOKEN } });
assert.equal(r.status, 200);

console.log("worker integration test passed");
