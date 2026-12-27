CREATE TABLE IF NOT EXISTS access_code_requests (
  id TEXT PRIMARY KEY,
  mode TEXT NOT NULL CHECK (mode IN ('register', 'login')),
  first_name TEXT,
  last_name TEXT,
  user_id INTEGER,
  code TEXT NOT NULL CHECK (length(code) = 6),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved')),
  created_at TEXT NOT NULL,
  approved_at TEXT,
  FOREIGN KEY (user_id) REFERENCES app_users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS access_code_requests_status_created_idx
  ON access_code_requests (status, created_at DESC);
