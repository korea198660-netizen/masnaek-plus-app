ALTER TABLE providers ADD COLUMN account_activated INTEGER NOT NULL DEFAULT 1
  CHECK (account_activated IN (0,1));
ALTER TABLE providers ADD COLUMN activation_code_hash TEXT;
ALTER TABLE providers ADD COLUMN activation_expires_at TEXT;

-- المستوردون بانتظار الاعتماد/التوثيق لا يملكون رمز دخول معروفاً؛
-- لا يُدعون للطلبات إلا بعد مطالبة الحساب برمز تفعيل من الإدارة.
-- من سجّل بنفسه ونجح دخوله يُفعَّل تلقائياً من الكود عند أول مصادقة ناجحة.
UPDATE providers
SET account_activated=0
WHERE approved=0 AND is_demo=0 AND verification_status='بانتظار التوثيق';

CREATE UNIQUE INDEX IF NOT EXISTS idx_providers_phone_category_unique
  ON providers(phone, category);
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_commission_request_unique
  ON invoices(request_id, kind) WHERE kind='commission' AND request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_requests_status_category_created
  ON requests(status, category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ratings_provider
  ON ratings(provider_id);
