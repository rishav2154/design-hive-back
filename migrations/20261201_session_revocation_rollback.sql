-- Stop the new backend and back up the revocation state before rollback.
ALTER TABLE users DROP COLUMN disabled_at, DROP COLUMN token_version;
