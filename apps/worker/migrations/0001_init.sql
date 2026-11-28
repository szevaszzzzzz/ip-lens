CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  ip TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  usage_country TEXT NOT NULL DEFAULT '-',
  asn TEXT,
  is_native INTEGER,
  purity_score INTEGER NOT NULL DEFAULT 0,
  payload TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at DESC);
