PRAGMA foreign_keys = ON;

-- موافقة صريحة من المزود على إشعارات واتساب التلقائية. المستوردون يبدأون دون موافقة.
ALTER TABLE providers ADD COLUMN whatsapp_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (whatsapp_opt_in IN (0,1));
ALTER TABLE providers ADD COLUMN whatsapp_opted_at TEXT;
ALTER TABLE providers ADD COLUMN whatsapp_opt_out_at TEXT;

-- سجل إرسال واتساب: لا رقم عميل هنا، ولا توكن، ولا نص كامل حساس.
CREATE TABLE IF NOT EXISTS whatsapp_deliveries (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL DEFAULT 'new_request',
  status TEXT NOT NULL DEFAULT 'waiting_config'
    CHECK (status IN ('waiting_config','pending','sending','sent','delivered','read','failed','skipped')),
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
);

INSERT OR IGNORE INTO settings(key, value) VALUES ('whatsapp_enabled', '1');
INSERT OR IGNORE INTO settings(key, value) VALUES ('whatsapp_template_name', 'masnaek_new_request_ar');
INSERT OR IGNORE INTO settings(key, value) VALUES ('whatsapp_template_language', 'ar');

CREATE INDEX IF NOT EXISTS idx_whatsapp_deliveries_status_retry
  ON whatsapp_deliveries(status, next_retry_at, created_at);
CREATE INDEX IF NOT EXISTS idx_whatsapp_deliveries_provider
  ON whatsapp_deliveries(provider_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_providers_whatsapp_opt_in
  ON providers(whatsapp_opt_in, approved, category);
