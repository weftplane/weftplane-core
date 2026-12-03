-- Sec-review INFO-4 (delta APPROVE): dedupe keys on (source, id), not the
-- bare id — correct while Gate is the sole producer (the source prefix is
-- enforced), and this makes a second producer namespace a no-op rather
-- than a migration. The gate_events table is fresh (SHA-4); the PK swap
-- is a rewrite of a handful of rows.
alter table events.gate_events drop constraint if exists gate_events_pkey;
-- Existing rows all carry source weftplane://gate/...; no dedupe collisions
-- are possible (ids were unique), so the constraint cannot fail. The add is
-- guarded because the schema_migrations record is a separate statement from
-- the apply: a crash in between re-runs this file, and a bare ADD PRIMARY
-- KEY would fail with "multiple primary keys".
do $$ begin
	if not exists (
		select 1 from pg_constraint
		where conname = 'gate_events_pkey'
		  and conrelid = 'events.gate_events'::regclass
	) then
		alter table events.gate_events add primary key (source, id);
	end if;
end $$;
create index if not exists idx_gate_events_id on events.gate_events (id);
