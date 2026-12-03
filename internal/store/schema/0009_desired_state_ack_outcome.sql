-- Persist the per-revision ack outcome (§5.5). acked_at alone strands
-- non-applied revisions: the replay pool selects acked_at is null, so a
-- rejected revision was never redelivered (fleet T2 e2e finding B).
alter table events.agent_desired_state add column if not exists ack_outcome text;
