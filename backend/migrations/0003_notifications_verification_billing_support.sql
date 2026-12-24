PRAGMA foreign_keys = ON;

-- توثيق المزودين: سجل تجاري وصور أعمال ومناطق خدمة وحالة توثيق
ALTER TABLE providers ADD COLUMN cr_number TEXT NOT NULL DEFAULT '';
ALTER TABLE providers ADD COLUMN portfolio_url TEXT NOT NULL DEFAULT '';
ALTER TABLE providers ADD COLUMN service_areas TEXT NOT NULL DEFAULT '';
ALTER TABLE providers ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'غير موثق'
  CHECK (verification_status IN ('غير موثق','بانتظار التوثيق','موثق','مرفوض'));
ALTER TABLE providers ADD COLUMN verified_at TEXT;

-- صندوق إشعارات داخل التطبيق
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  recipient_type TEXT NOT NULL CHECK (recipient_type IN ('customer','provider','admin')),
  recipient_id TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  request_id TEXT,
  is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- سجل أحداث وأخطاء
CREATE TABLE IF NOT EXISTS app_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  entity_type TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS error_events (
  id TEXT PRIMARY KEY,
  path TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- فواتير وعمولات واشتراكات: تسجيل يدوي/تحويل/رابط دفع قابل للضبط، بدون بوابة مفترضة
CREATE TABLE IF NOT EXISTS invoices (
  id TEXT PRIMARY KEY,
  invoice_no TEXT NOT NULL UNIQUE,
  provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
  request_id TEXT REFERENCES requests(id) ON DELETE SET NULL,
  kind TEXT NOT NULL DEFAULT 'commission'
    CHECK (kind IN ('commission','subscription','manual')),
  amount REAL NOT NULL CHECK (amount >= 0),
  currency TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'غير مدفوعة'
    CHECK (status IN ('غير مدفوعة','بانتظار التأكيد','مدفوعة','ملغاة')),
  payment_method TEXT NOT NULL DEFAULT 'manual'
    CHECK (payment_method IN ('manual','bank_transfer','payment_link')),
  payment_url TEXT NOT NULL DEFAULT '',
  due_at TEXT,
  paid_at TEXT,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- تذاكر دعم فني
CREATE TABLE IF NOT EXISTS support_tickets (
  id TEXT PRIMARY KEY,
  requester_type TEXT NOT NULL DEFAULT 'guest'
    CHECK (requester_type IN ('customer','provider','guest')),
  requester_id TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'جديدة'
    CHECK (status IN ('جديدة','قيد المعالجة','تم الرد','مغلقة')),
  admin_reply TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO settings(key, value) VALUES ('payment_link', '');
INSERT OR IGNORE INTO settings(key, value) VALUES ('commission_first_month_percent', '5');
INSERT OR IGNORE INTO settings(key, value) VALUES ('commission_after_percent', '3');

CREATE INDEX IF NOT EXISTS idx_notifications_recipient
  ON notifications(recipient_type, recipient_id, is_read, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_app_events_created ON app_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_error_events_created ON error_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_provider_status ON invoices(provider_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_support_status_created ON support_tickets(status, created_at DESC);
