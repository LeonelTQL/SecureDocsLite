CREATE TABLE IF NOT EXISTS data_imports (
 source text PRIMARY KEY,
 imported_at timestamptz NOT NULL DEFAULT now()
);
