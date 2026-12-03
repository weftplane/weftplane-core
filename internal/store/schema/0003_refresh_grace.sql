-- S-core-3.2 (2026-11-16) refresh reuse-grace amendment: distinguishing a
-- racing retry (one-time grace <= 30 s) from theft (family kill) requires
-- remembering the immediately-superseded refresh token. Deviation D6: two
-- additive columns beyond the §4.1 sessions sketch; 0001 stays §4.1-verbatim.
alter table iam.sessions
  add column if not exists prev_refresh_token_hash bytea,
  add column if not exists grace_used_at timestamptz;

create index if not exists idx_sessions_prev_hash
  on iam.sessions (prev_refresh_token_hash)
  where prev_refresh_token_hash is not null;
