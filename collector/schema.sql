-- LeakWatch collector schema (Cloudflare D1 / SQLite)

-- One row per bait credential. The raw secret is never stored, only its SHA-256.
CREATE TABLE IF NOT EXISTS tokens (
  id          TEXT PRIMARY KEY,          -- e.g. "r7k2-llm"
  token_hash  TEXT NOT NULL UNIQUE,      -- sha256(secret), hex
  kind        TEXT NOT NULL,             -- llm-key | saas-key | aws-canary
  placement   TEXT,                      -- file the secret was planted in (".env", "src/client.py", ...)
  strategy    TEXT,                      -- head | history
  repo        TEXT,                      -- bait repo (never exposed publicly)
  leaked_at   INTEGER,                   -- ms epoch when the push completed
  created_at  INTEGER NOT NULL
);

-- One row per observed request / alert.
CREATE TABLE IF NOT EXISTS events (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts        INTEGER NOT NULL,            -- ms epoch
  token_id  TEXT REFERENCES tokens(id),  -- NULL = request without a known bait credential (background scan)
  source    TEXT NOT NULL,               -- http | canarytoken
  ip        TEXT,
  country   TEXT,
  asn       INTEGER,
  as_org    TEXT,
  ua        TEXT,
  method    TEXT,
  host      TEXT,
  path      TEXT,
  body      TEXT                         -- first 1000 chars of request body (e.g. prompts sent to the fake LLM API)
);

CREATE INDEX IF NOT EXISTS idx_events_token_ts ON events(token_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(ts);
