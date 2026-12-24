import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";

const sqlite = new DatabaseSync(":memory:");
sqlite.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
sqlite.exec(readFileSync(new URL("../migrations/0002_admin_accounts.sql", import.meta.url), "utf8"));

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
r = await call("/api/admin/setup", { method: "POST", body: JSON.stringify({ username: "admin", password: "correct horse battery" }) });
assert.equal(r.status, 401);
r = await call("/api/admin/setup", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ username: "Admin", password: "correct horse battery" }) });
assert.equal(r.status, 201); assert.equal(r.data.username, "admin");
let adminSession = r.data.sessionToken;
const storedAdmin = sqlite.prepare("SELECT * FROM admin_accounts WHERE username_norm='admin'").get();
assert.ok(storedAdmin.password_hash); assert.ok(storedAdmin.password_salt);
assert.equal(JSON.stringify(storedAdmin).includes("correct horse battery"), false);
r = await call("/api/admin/setup", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ username: "second", password: "another strong password" }) });
assert.equal(r.status, 409);
r = await call("/api/admin/overview");
assert.equal(r.status, 401);
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 200);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "wrong password value" }) });
assert.equal(r.status, 401);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "correct horse battery" }) });
assert.equal(r.status, 200); adminSession = r.data.sessionToken;
r = await call("/api/admin/change-password", { method: "POST", headers: { "x-admin-session": adminSession }, body: JSON.stringify({ currentPassword: "correct horse battery", newPassword: "new correct horse battery" }) });
assert.equal(r.status, 200);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "correct horse battery" }) });
assert.equal(r.status, 401);
r = await call("/api/admin/logout", { method: "POST", headers: { "x-admin-session": adminSession }, body: "{}" });
assert.equal(r.status, 200);
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 401);
r = await call("/api/admin/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "new correct horse battery" }) });
assert.equal(r.status, 200); adminSession = r.data.sessionToken;
// انتهاء الجلسة يمنع الإدارة
sqlite.prepare("UPDATE admin_sessions SET expires_at=datetime('now','-1 minute') WHERE token_hash IS NOT NULL AND revoked_at IS NULL").run();
r = await call("/api/admin/overview", { headers: { "x-admin-session": adminSession } });
assert.equal(r.status, 401);

r = await call("/api/providers", { method: "POST", body: JSON.stringify({ name: "ورشة اختبار", category: "حديد", phone: "0501111111", district: "الرياض" }) });
assert.equal(r.status, 201);
const provider = r.data.provider, providerToken = r.data.token;

r = await call(`/api/admin/providers/${provider.id}/approval`, { method: "PATCH", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ approved: true }) });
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
const quoteId = r.data.customerRequests[0].quotes[0].id;

r = await call(`/api/requests/${requestId}/choose`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ quoteId }) });
assert.equal(r.status, 200);
r = await call("/api/bootstrap", { headers: { authorization: `Bearer ${customerToken}` } });
assert.equal(r.data.customerRequests[0].quotes[0].providerName, "ورشة اختبار");

r = await call(`/api/requests/${requestId}/rating`, { method: "POST", headers: { authorization: `Bearer ${customerToken}` }, body: JSON.stringify({ stars: 5 }) });
assert.equal(r.status, 200);

r = await call("/api/admin/settings", { method: "PUT", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: JSON.stringify({ maxProviders: 12 }) });
assert.equal(r.data.maxProviders, 12);
r = await call("/api/admin/demo/seed", { method: "POST", headers: { "x-admin-token": env.ADMIN_TOKEN }, body: "{}" });
assert.equal(r.status, 201);
r = await call("/api/admin/demo", { method: "DELETE", headers: { "x-admin-token": env.ADMIN_TOKEN } });
assert.equal(r.status, 200);

console.log("worker integration test passed");
