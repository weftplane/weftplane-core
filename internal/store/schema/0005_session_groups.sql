-- §6.1: group-derived access is evaluated at session creation only
-- ("IdP-group removal takes effect at next login, not mid-session"), so the
-- session must snapshot the group set it was created with — the alternative
-- would re-read live group_members per request and violate that rule.
-- Deviation D9: §4.1 has no such column.
alter table iam.sessions
  add column if not exists groups uuid[] not null default '{}';
