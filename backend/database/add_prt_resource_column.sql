-- Migration: add PRT resource column to captured_tokens
--
-- WHY THIS EXISTS
-- GraphSpy fix commit 30bdd96: store resource per-token so token refresh
-- uses the correct resource instead of a hardcoded default, avoiding
-- AADSTS65002 (client_id not preauthorized for this tenant).
--
-- Every ALTER ends with a semicolon because the runner splits on semicolons.
-- Re-running is safe (try/catch ignores "Duplicate column name").

ALTER TABLE captured_tokens ADD COLUMN resource VARCHAR(512) NULL;