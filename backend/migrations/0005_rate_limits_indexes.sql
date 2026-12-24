CREATE TABLE IF NOT EXISTS rate_limits (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_lookup
  ON rate_limits(action, ip_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_providers_phone_category
  ON providers(phone, category);
CREATE INDEX IF NOT EXISTS idx_providers_approved_category_created
  ON providers(approved, category, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_requests_customer_created
  ON requests(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_created
  ON notifications(recipient_type, recipient_id, created_at DESC);
