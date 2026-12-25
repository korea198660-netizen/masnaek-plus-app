PRAGMA foreign_keys = ON;

-- بريد المزود وموافقته الصريحة على إشعارات الإيميل. المستوردون يبدأون دون بريد ودون موافقة.
ALTER TABLE providers ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE providers ADD COLUMN email_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (email_opt_in IN (0,1));
ALTER TABLE providers ADD COLUMN email_opted_at TEXT;
ALTER TABLE providers ADD COLUMN email_opt_out_at TEXT;

CREATE TABLE IF NOT EXISTS email_deliveries (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL DEFAULT 'new_request',
  status TEXT NOT NULL DEFAULT 'waiting_config'
    CHECK (status IN ('waiting_config','pending','sending','sent','delivered','opened','bounced','complained','failed','skipped')),
  attempts INTEGER NOT NULL DEFAULT 0,
  provider_message_id TEXT,
  error_code TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  next_retry_at TEXT,
  sent_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(request_id, provider_id, event_type)
);

INSERT OR IGNORE INTO settings(key, value) VALUES ('email_notifications_enabled', '1');

CREATE INDEX IF NOT EXISTS idx_email_deliveries_status_retry
  ON email_deliveries(status, next_retry_at, created_at);
CREATE INDEX IF NOT EXISTS idx_email_deliveries_provider
  ON email_deliveries(provider_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_providers_email_opt_in
  ON providers(email_opt_in, approved, category);
