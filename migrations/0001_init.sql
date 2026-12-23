CREATE TABLE audits (
  id TEXT PRIMARY KEY NOT NULL,
  title TEXT NOT NULL,
  report_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX audits_created_idx ON audits(created_at);

CREATE TABLE audit_quota (
  ip_hash TEXT NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (ip_hash, day)
);
