-- §6.2 snapshot-cache invalidation: a singleton version stamp bumped on
-- every binding/role write; each request's stamp read is one cheap indexed
-- read (O(1)). Deviation D7: §4.1 has no such table; the amendment names
-- the mechanism ("schema_version bump checked per request") without a home.
create table if not exists iam.rbac_version (
  id boolean primary key default true check (id),
  version bigint not null default 0,
  bumped_at timestamptz not null default now()
);
insert into iam.rbac_version (id) values (true) on conflict do nothing;
