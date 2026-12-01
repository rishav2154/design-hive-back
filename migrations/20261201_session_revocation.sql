-- Inspect SHOW CREATE TABLE users and back up the table before applying.
ALTER TABLE users
  ADD COLUMN token_version INT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN disabled_at DATETIME NULL DEFAULT NULL;
