// Package store is Core's Postgres access layer: Core's DB role
// writes exactly the iam and events schemas. Queries are hand-written pgx
// (sqlc unavailable in this environment); all statements are
// parameterized, and state transitions / replay-critical writes are
// conditional (WHERE guard + rows-affected).
package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema/*.sql
var schemaFS embed.FS

// Store wraps the pgx pool.
type Store struct {
	Pool *pgxpool.Pool
}

// New connects and verifies reachability.
func New(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return &Store{Pool: pool}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.Pool.Close() }

// Ping verifies reachability (readyz).
func (s *Store) Ping(ctx context.Context) error { return s.Pool.Ping(ctx) }

// Migrate applies embedded migrations in filename order, expand-only
// (design §9). Applied files are recorded in events.schema_migrations —
// the only extra table, inside the two writable schemas.
func (s *Store) Migrate(ctx context.Context) error {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx,
		`create schema if not exists iam; create schema if not exists events;
		 create table if not exists events.schema_migrations (
		   name text primary key,
		   applied_at timestamptz not null default now())`); err != nil {
		return fmt.Errorf("store: bootstrap: %w", err)
	}

	entries, err := fs.Glob(schemaFS, "schema/*.sql")
	if err != nil {
		return fmt.Errorf("store: glob: %w", err)
	}
	sort.Strings(entries)
	for _, name := range entries {
		var exists bool
		if err := conn.QueryRow(ctx,
			`select exists(select 1 from events.schema_migrations where name = $1)`, name,
		).Scan(&exists); err != nil {
			return fmt.Errorf("store: check %s: %w", name, err)
		}
		if exists {
			continue
		}
		sql, err := fs.ReadFile(schemaFS, name)
		if err != nil {
			return fmt.Errorf("store: read %s: %w", name, err)
		}
		if _, err := conn.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("store: apply %s: %w", name, err)
		}
		if _, err := conn.Exec(ctx,
			`insert into events.schema_migrations (name) values ($1)`, name); err != nil {
			return fmt.Errorf("store: record %s: %w", name, err)
		}
	}
	return nil
}
