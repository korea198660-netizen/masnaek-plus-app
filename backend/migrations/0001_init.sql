PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS customers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  phone TEXT NOT NULL,
  district TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,
  approved INTEGER NOT NULL DEFAULT 0 CHECK (approved IN (0,1)),
  is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  request_type TEXT NOT NULL CHECK (request_type IN ('تصنيع','صيانة','توريد')),
  category TEXT NOT NULL CHECK (category IN ('حديد','ألومنيوم','خشب','زجاج','ستانلس ستيل')),
  description TEXT NOT NULL,
  dimensions TEXT NOT NULL DEFAULT '',
  district TEXT NOT NULL DEFAULT '',
  photo_data_url TEXT,
  status TEXT NOT NULL DEFAULT 'بانتظار العروض'
    CHECK (status IN ('بانتظار العروض','تم اختيار مزود','مكتمل','ملغي')),
  chosen_quote_id TEXT,
  is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS request_invitations (
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  invited_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (request_id, provider_id)
);

CREATE TABLE IF NOT EXISTS quotes (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  price REAL NOT NULL CHECK (price > 0),
  duration TEXT NOT NULL DEFAULT '',
  warranty TEXT NOT NULL DEFAULT '',
  is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (request_id, provider_id)
);

CREATE TABLE IF NOT EXISTS ratings (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES requests(id) ON DELETE CASCADE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5),
  is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS admin_actions (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO settings(key, value) VALUES ('max_providers', '6');

CREATE INDEX IF NOT EXISTS idx_providers_category_approved ON providers(category, approved);
CREATE INDEX IF NOT EXISTS idx_requests_customer_created ON requests(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_invitations_provider ON request_invitations(provider_id, request_id);
CREATE INDEX IF NOT EXISTS idx_quotes_request ON quotes(request_id, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_actions_created ON admin_actions(created_at DESC);
