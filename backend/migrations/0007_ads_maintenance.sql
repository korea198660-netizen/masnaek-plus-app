PRAGMA foreign_keys = ON;

-- إعلانات مدفوعة موسومة بوضوح. لا علاقة لها بدعوات الطلبات أو ترتيب العروض العمياء.
CREATE TABLE IF NOT EXISTS advertisements (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('featured_provider','banner','category_sponsorship')),
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
  image_url TEXT NOT NULL DEFAULT '',
  link_url TEXT NOT NULL DEFAULT '',
  placement TEXT NOT NULL DEFAULT 'home'
    CHECK (placement IN ('home','category','provider_directory')),
  category TEXT CHECK (category IS NULL OR category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  city TEXT NOT NULL DEFAULT 'الرياض',
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0 CHECK (price >= 0),
  currency TEXT NOT NULL DEFAULT 'SAR',
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created_by TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_ads_active_window
  ON advertisements(active, starts_at, ends_at, placement, category);

-- نموذج كسب الصيانة: عادي/طارئ، رسوم زيارة وكشف، دفع مباشر للمزود حالياً.
ALTER TABLE requests ADD COLUMN maintenance_urgency TEXT NOT NULL DEFAULT 'عادي'
  CHECK (maintenance_urgency IN ('عادي','طارئ'));
ALTER TABLE requests ADD COLUMN visit_fee_amount REAL NOT NULL DEFAULT 0 CHECK (visit_fee_amount >= 0);
ALTER TABLE requests ADD COLUMN visit_fee_deduct_on_completion INTEGER NOT NULL DEFAULT 0
  CHECK (visit_fee_deduct_on_completion IN (0,1));
ALTER TABLE requests ADD COLUMN visit_fee_status TEXT NOT NULL DEFAULT 'غير مستحقة'
  CHECK (visit_fee_status IN ('غير مستحقة','مستحقة للمزود مباشرة','مخصومة من قيمة الشغل','تم التنازل عنها'));
ALTER TABLE requests ADD COLUMN payment_mode TEXT NOT NULL DEFAULT 'provider_direct'
  CHECK (payment_mode IN ('provider_direct','platform_future'));

-- قطع الغيار وهامشها تُسجل مع العرض المختار/الزيارة، ولا تغيّر سعر العرض الأعمى بعد الاختيار.
ALTER TABLE quotes ADD COLUMN parts_amount REAL NOT NULL DEFAULT 0 CHECK (parts_amount >= 0);
ALTER TABLE quotes ADD COLUMN parts_margin_amount REAL NOT NULL DEFAULT 0 CHECK (parts_margin_amount >= 0);
ALTER TABLE quotes ADD COLUMN parts_margin_percent REAL NOT NULL DEFAULT 0 CHECK (parts_margin_percent >= 0);

-- تفاصيل مصدر الفاتورة حتى لا تتكرر عمولة عقد/زيارة/إعلان.
ALTER TABLE invoices ADD COLUMN source_type TEXT NOT NULL DEFAULT '';
ALTER TABLE invoices ADD COLUMN source_id TEXT NOT NULL DEFAULT '';
ALTER TABLE invoices ADD COLUMN source_period TEXT NOT NULL DEFAULT '';
ALTER TABLE invoices ADD COLUMN gross_amount REAL;
ALTER TABLE invoices ADD COLUMN commission_rate REAL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_source_unique
  ON invoices(source_type, source_id, source_period, kind)
  WHERE source_type <> '' AND source_id <> '';

INSERT OR IGNORE INTO settings(key, value) VALUES ('maintenance_visit_fee_enabled', '0');
INSERT OR IGNORE INTO settings(key, value) VALUES ('maintenance_visit_fee_amount', '0');
INSERT OR IGNORE INTO settings(key, value) VALUES ('maintenance_emergency_visit_fee_amount', '0');
INSERT OR IGNORE INTO settings(key, value) VALUES ('maintenance_visit_fee_deduct_on_completion', '1');
INSERT OR IGNORE INTO settings(key, value) VALUES ('payment_mode', 'provider_direct');

-- خطط وعقود صيانة شهرية للمنشآت، بحالة دفع يدوية وبدون بوابة دفع مفترضة.
CREATE TABLE IF NOT EXISTS maintenance_plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  city TEXT NOT NULL DEFAULT 'الرياض',
  monthly_price REAL NOT NULL CHECK (monthly_price >= 0),
  currency TEXT NOT NULL DEFAULT 'SAR',
  visits_per_month INTEGER NOT NULL DEFAULT 1 CHECK (visits_per_month BETWEEN 1 AND 31),
  description TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS maintenance_contracts (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
  plan_id TEXT REFERENCES maintenance_plans(id) ON DELETE SET NULL,
  facility_name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  city TEXT NOT NULL DEFAULT 'الرياض',
  district TEXT NOT NULL DEFAULT '',
  monthly_price REAL NOT NULL CHECK (monthly_price >= 0),
  currency TEXT NOT NULL DEFAULT 'SAR',
  visits_per_month INTEGER NOT NULL DEFAULT 1 CHECK (visits_per_month BETWEEN 1 AND 31),
  starts_at TEXT,
  ends_at TEXT,
  status TEXT NOT NULL DEFAULT 'بانتظار التفعيل'
    CHECK (status IN ('بانتظار التفعيل','نشط','موقوف','منتهي')),
  payment_status TEXT NOT NULL DEFAULT 'غير مدفوعة'
    CHECK (payment_status IN ('غير مدفوعة','بانتظار التأكيد','مدفوعة')),
  payment_mode TEXT NOT NULL DEFAULT 'provider_direct'
    CHECK (payment_mode IN ('provider_direct','platform_future')),
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_maintenance_contracts_customer
  ON maintenance_contracts(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_maintenance_contracts_provider
  ON maintenance_contracts(provider_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS maintenance_visits (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES maintenance_contracts(id) ON DELETE CASCADE,
  provider_id TEXT REFERENCES providers(id) ON DELETE SET NULL,
  scheduled_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'مجدولة'
    CHECK (status IN ('مجدولة','تمت','ملغاة')),
  notes TEXT NOT NULL DEFAULT '',
  parts_amount REAL NOT NULL DEFAULT 0 CHECK (parts_amount >= 0),
  parts_margin_amount REAL NOT NULL DEFAULT 0 CHECK (parts_margin_amount >= 0),
  parts_margin_percent REAL NOT NULL DEFAULT 0 CHECK (parts_margin_percent >= 0),
  completed_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_maintenance_visits_contract
  ON maintenance_visits(contract_id, scheduled_at);

-- قياس السرعة والإقفال وتأكيد قيمة الشغل قبل العمولة.
ALTER TABLE requests ADD COLUMN response_due_at TEXT;
ALTER TABLE requests ADD COLUMN emergency_sla_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN first_quote_at TEXT;
ALTER TABLE requests ADD COLUMN chosen_at TEXT;
ALTER TABLE requests ADD COLUMN completed_at TEXT;
ALTER TABLE requests ADD COLUMN final_amount REAL;
ALTER TABLE requests ADD COLUMN customer_confirmed_amount REAL;
ALTER TABLE requests ADD COLUMN provider_confirmed_amount REAL;
ALTER TABLE requests ADD COLUMN amount_status TEXT NOT NULL DEFAULT 'بانتظار التأكيد'
  CHECK (amount_status IN ('بانتظار التأكيد','مؤكدة من الطرفين','فيه اختلاف يحتاج مراجعة الإدارة'));
INSERT OR IGNORE INTO settings(key, value) VALUES ('maintenance_emergency_sla_minutes', '60');
INSERT OR IGNORE INTO settings(key, value) VALUES ('normal_response_sla_minutes', '1440');

-- تواصل داخل التطبيق بعد الاختيار فقط، وتقارير محاولة الخروج بره التطبيق.
CREATE TABLE IF NOT EXISTS request_messages (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  sender_type TEXT NOT NULL CHECK (sender_type IN ('customer','provider','admin')),
  sender_id TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_request_messages_request
  ON request_messages(request_id, created_at);
CREATE TABLE IF NOT EXISTS off_platform_reports (
  id TEXT PRIMARY KEY,
  request_id TEXT REFERENCES requests(id) ON DELETE SET NULL,
  reporter_type TEXT NOT NULL CHECK (reporter_type IN ('customer','provider')),
  reporter_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'جديد'
    CHECK (status IN ('جديد','قيد المراجعة','تم التعامل','مغلق')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- حد المزودين 12 لكل طلب باختيار أحمد الصريح في 24 ديسمبر 2026، وتغييره من لوحة المالك فقط.
INSERT INTO settings(key, value) VALUES ('max_providers', '12')
ON CONFLICT(key) DO UPDATE SET value='12', updated_at=datetime('now');
