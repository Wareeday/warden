-- Defense-in-depth for sql_query: even if the SQL guard had a bug, Postgres itself refuses
-- writes and (for non-PII roles) refuses to read PII columns. The app role must be a MEMBER of
-- these NOLOGIN roles so `SET LOCAL ROLE` works. Applied best-effort by scripts/seed.py.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'copilot_ro_pii') THEN CREATE ROLE copilot_ro_pii NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'copilot_ro_nopii') THEN CREATE ROLE copilot_ro_nopii NOLOGIN; END IF;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM copilot_ro_pii, copilot_ro_nopii;
GRANT USAGE ON SCHEMA public TO copilot_ro_pii, copilot_ro_nopii;

-- PII-capable read role: SELECT on business tables only (never users / approvals / audit_log / runs).
GRANT SELECT ON customers, deals, crm_notes, products, orders, order_items, purchase_orders TO copilot_ro_pii;

-- Non-PII role: same, but customers is column-restricted (no email / phone).
GRANT SELECT ON deals, crm_notes, products, orders, order_items, purchase_orders TO copilot_ro_nopii;
GRANT SELECT (id, name, company, segment, country, owner_id, created_at) ON customers TO copilot_ro_nopii;
