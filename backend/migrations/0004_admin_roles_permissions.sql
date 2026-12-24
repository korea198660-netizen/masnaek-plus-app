PRAGMA foreign_keys = ON;

-- تعدد حسابات الإدارة مع مالك رئيسي محمي.
-- الحساب الحالي الأقدم يصير owner، وأي حساب لاحق admin بصلاحيات محدودة.
ALTER TABLE admin_accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'
  CHECK (role IN ('owner','admin'));
ALTER TABLE admin_accounts ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]';
ALTER TABLE admin_accounts ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0
  CHECK (must_change_password IN (0,1));
ALTER TABLE admin_accounts ADD COLUMN created_by TEXT;
ALTER TABLE admin_actions ADD COLUMN actor_id TEXT;
ALTER TABLE admin_actions ADD COLUMN actor_username TEXT;

UPDATE admin_accounts
SET role='owner', permissions='["*"]', must_change_password=0
WHERE id=(SELECT id FROM admin_accounts ORDER BY created_at ASC, id ASC LIMIT 1);

CREATE INDEX IF NOT EXISTS idx_admin_accounts_role_active
  ON admin_accounts(role, active);
CREATE INDEX IF NOT EXISTS idx_admin_actions_actor_created
  ON admin_actions(actor_id, created_at DESC);

-- حماية على مستوى قاعدة البيانات، لا الواجهة فقط:
-- لا حذف للمالك، لا إيقافه، لا تخفيض دوره، ولا حذف آخر مالك.
CREATE TRIGGER IF NOT EXISTS trg_admin_owner_no_delete
BEFORE DELETE ON admin_accounts
WHEN OLD.role='owner'
BEGIN
  SELECT RAISE(ABORT, 'owner account cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_admin_owner_no_demote_or_disable
BEFORE UPDATE OF role, active ON admin_accounts
WHEN OLD.role='owner' AND (NEW.role<>'owner' OR NEW.active<>1)
BEGIN
  SELECT RAISE(ABORT, 'owner account cannot be demoted or disabled');
END;

CREATE TRIGGER IF NOT EXISTS trg_admin_last_owner_no_delete
BEFORE DELETE ON admin_accounts
WHEN OLD.role='owner'
  AND (SELECT COUNT(*) FROM admin_accounts WHERE role='owner' AND active=1) <= 1
BEGIN
  SELECT RAISE(ABORT, 'last owner cannot be deleted');
END;
