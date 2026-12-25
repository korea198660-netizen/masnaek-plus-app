PRAGMA foreign_keys = ON;

-- عمليات مصنعك بلس: تصعيد أول عرض، بدلاء ضمن حد الدعوات، أسعار إرشادية
-- تنشرها الإدارة فقط، تحصيل عمولة بمواعيد وسماح وإيقاف اختياري، وتأكيد جوال
-- ذاتي من العميل (مو OTP). لا أسعار إرشادية افتراضية ولا اعتماد/مراسلة
-- للمزودين المستوردين في هذه الـmigration.
--
-- تنبيه ترتيب النشر: Worker فيه ensureOperationsSchema دفاعي يضيف نفس
-- الأعمدة/الجداول إذا تأخر تطبيق هذه الـmigration. إذا اشتغل الـensure قبل
-- تطبيقها يدوياً، لا تعيد تشغيل عبارات ALTER على أعمدة موجودة؛ تحقق بـ
-- PRAGMA table_info وسجّل الـmigration كمطبقة في d1_migrations بدل إعادة
-- تشغيلها كاملة. الطريق الرسمي المفضل: طبّق 0010 أولاً ثم انشر Worker.

-- تأكيد جوال العميل صراحة من العميل نفسه؛ لا ادعاء تحقق OTP.
ALTER TABLE customers ADD COLUMN phone_confirmed_at TEXT;
ALTER TABLE customers ADD COLUMN phone_confirmation_method TEXT
  CHECK (phone_confirmation_method IS NULL OR phone_confirmation_method = 'self_confirmed');

-- إيقاف مزود بسبب تأخر عمولة: سبب وتاريخ وفاتورة، دون حذف أي بيانات.
ALTER TABLE providers ADD COLUMN suspended_at TEXT;
ALTER TABLE providers ADD COLUMN suspension_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE providers ADD COLUMN suspended_for_invoice_id TEXT;

-- تصعيد تأخر أول عرض مرة واحدة لكل طلب، وتتبع آخر دعوة بديلة.
ALTER TABLE requests ADD COLUMN first_quote_escalated_at TEXT;
ALTER TABLE requests ADD COLUMN last_replacement_invited_at TEXT;
ALTER TABLE requests ADD COLUMN replacement_rounds INTEGER NOT NULL DEFAULT 0;

-- نوع الدعوة ووقت رد المزود بعرض؛ إجمالي دعوات الطلب يبقى ضمن max_providers.
ALTER TABLE request_invitations ADD COLUMN invitation_kind TEXT NOT NULL DEFAULT 'initial'
  CHECK (invitation_kind IN ('initial','replacement','manual'));
ALTER TABLE request_invitations ADD COLUMN responded_at TEXT;

-- إشعارات مراحل تحصيل الفاتورة مرة واحدة لكل مرحلة.
ALTER TABLE invoices ADD COLUMN overdue_notified_at TEXT;
ALTER TABLE invoices ADD COLUMN grace_expired_notified_at TEXT;

-- أسعار إرشادية تدخلها الإدارة وتنشرها بنفسها؛ الجدول يبدأ فاضياً تماماً.
CREATE TABLE IF NOT EXISTS guide_prices (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  request_type TEXT NOT NULL DEFAULT ''
    CHECK (request_type IN ('','تصنيع','صيانة','توريد')),
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  unit TEXT NOT NULL DEFAULT '',
  min_price REAL NOT NULL CHECK (min_price >= 0),
  max_price REAL CHECK (max_price IS NULL OR max_price >= min_price),
  currency TEXT NOT NULL DEFAULT 'SAR',
  city TEXT NOT NULL DEFAULT 'الرياض',
  active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1)),
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_by TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_guide_prices_public
  ON guide_prices(active, category, request_type, sort_order, created_at DESC);

-- سجل أحداث تحصيل العمولة؛ مراحل التصعيد/السماح/الإيقاف لا تتكرر للفاتورة.
CREATE TABLE IF NOT EXISTS invoice_collection_events (
  id TEXT PRIMARY KEY,
  invoice_id TEXT NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoice_collection_stage_unique
  ON invoice_collection_events(invoice_id, event_type)
  WHERE event_type IN ('due_scheduled','overdue','suspend_warning','grace_expired','provider_suspended');
CREATE INDEX IF NOT EXISTS idx_invoice_collection_invoice_created
  ON invoice_collection_events(invoice_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_invoice_collection_created
  ON invoice_collection_events(created_at DESC);

-- إعدادات تشغيل قابلة للإدارة من اللوحة. الإيقاف التلقائي للمتأخر مقفل
-- افتراضياً ولا يعمل إلا إذا فعّلته الإدارة صراحة.
-- null في عقد الواجهة = قيمة فارغة هنا = غير مضبوط.
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_escalation_enabled', '1');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_escalation_after_hours', '4');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_reinvite_enabled', '1');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_reinvite_after_hours', '6');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_reinvite_max_rounds', '');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_commission_due_days', '14');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_commission_reminder_after_days', '1');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_suspend_overdue_enabled', '0');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_suspend_warning_days', '3');
INSERT OR IGNORE INTO settings(key, value) VALUES ('ops_suspend_after_overdue_days', '7');

CREATE INDEX IF NOT EXISTS idx_requests_escalation
  ON requests(status, first_quote_at, first_quote_escalated_at, created_at);
CREATE INDEX IF NOT EXISTS idx_invitations_request_kind
  ON request_invitations(request_id, invitation_kind, invited_at);
CREATE INDEX IF NOT EXISTS idx_invoices_collection_due
  ON invoices(kind, status, due_at);
CREATE INDEX IF NOT EXISTS idx_providers_suspended
  ON providers(suspended_at, approved, category);
