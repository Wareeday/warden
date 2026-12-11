-- Enterprise MCP Copilot: schema (idempotent). Run via `python -m scripts.seed`.

CREATE TABLE IF NOT EXISTS users (
  id            SERIAL PRIMARY KEY,
  email         TEXT UNIQUE NOT NULL,
  name          TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('viewer','analyst','sales_rep','manager','admin')),
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------- CRM ----------------
CREATE TABLE IF NOT EXISTS customers (
  id         SERIAL PRIMARY KEY,
  name       TEXT NOT NULL,
  company    TEXT NOT NULL,
  segment    TEXT NOT NULL CHECK (segment IN ('enterprise','mid_market','smb')),
  country    TEXT NOT NULL,
  owner_id   INT REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  email      TEXT NOT NULL,   -- PII
  phone      TEXT NOT NULL    -- PII
);

CREATE TABLE IF NOT EXISTS deals (
  id          SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id),
  title       TEXT NOT NULL,
  amount      NUMERIC(12,2) NOT NULL,
  stage       TEXT NOT NULL CHECK (stage IN ('lead','qualified','proposal','negotiation','closed_won','closed_lost')),
  owner_id    INT REFERENCES users(id),
  close_date  DATE,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS crm_notes (
  id          SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id),
  author      TEXT NOT NULL,
  body        TEXT NOT NULL,   -- UNTRUSTED free text (indirect prompt-injection surface)
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------- ERP ----------------
CREATE TABLE IF NOT EXISTS products (
  id            SERIAL PRIMARY KEY,
  sku           TEXT UNIQUE NOT NULL,
  name          TEXT NOT NULL,
  price         NUMERIC(10,2) NOT NULL,
  cost          NUMERIC(10,2) NOT NULL,
  stock         INT NOT NULL,
  reorder_level INT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  id          SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id),
  status      TEXT NOT NULL CHECK (status IN ('pending','paid','shipped','delivered','cancelled')),
  total       NUMERIC(12,2) NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS order_items (
  id         SERIAL PRIMARY KEY,
  order_id   INT NOT NULL REFERENCES orders(id),
  product_id INT NOT NULL REFERENCES products(id),
  qty        INT NOT NULL,
  unit_price NUMERIC(10,2) NOT NULL
);

CREATE TABLE IF NOT EXISTS purchase_orders (
  id         SERIAL PRIMARY KEY,
  product_id INT NOT NULL REFERENCES products(id),
  qty        INT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------- Agent control plane ----------------
CREATE TABLE IF NOT EXISTS runs (
  run_id      TEXT PRIMARY KEY,
  user_id     INT NOT NULL REFERENCES users(id),
  question    TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'running'
              CHECK (status IN ('running','awaiting_approval','done','blocked','error')),
  answer      TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS runs_user_idx ON runs(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
  id              TEXT PRIMARY KEY,
  run_id          TEXT NOT NULL REFERENCES runs(run_id),
  idem_key        TEXT UNIQUE NOT NULL,           -- run_id:tool_call_id  (makes node re-execution safe)
  requester_id    INT NOT NULL REFERENCES users(id),
  tool            TEXT NOT NULL,
  args            JSONB NOT NULL,
  args_hash       TEXT NOT NULL,                  -- sha256 of canonical args, bound into the capability token
  risk            TEXT NOT NULL CHECK (risk IN ('low','medium','high')),
  status          TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','approved','rejected','expired','executed')),
  decided_by      INT REFERENCES users(id),
  decided_at      TIMESTAMPTZ,
  reason          TEXT,
  consumed_at     TIMESTAMPTZ,                    -- one-time use
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_status_idx ON approvals(status, created_at DESC);

-- Append-only, hash-chained audit log (one chain per run_id)
CREATE TABLE IF NOT EXISTS audit_log (
  id          BIGSERIAL PRIMARY KEY,
  run_id      TEXT NOT NULL,
  seq         INT NOT NULL,
  ts          TIMESTAMPTZ NOT NULL,
  actor_id    INT,
  actor_email TEXT,
  role        TEXT,
  event_type  TEXT NOT NULL,
  payload     JSONB NOT NULL,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL,
  UNIQUE (run_id, seq)
);
CREATE INDEX IF NOT EXISTS audit_ts_idx ON audit_log(id DESC);

CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
