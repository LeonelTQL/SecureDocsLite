ALTER TABLE users
  ADD COLUMN state text NOT NULL DEFAULT 'active',
  ADD CONSTRAINT users_state_check CHECK (state IN ('active', 'revoked', 'deleted'));
