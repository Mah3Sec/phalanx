package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	// postgres driver — add to go.mod with: go get github.com/lib/pq
	// then uncomment the line below:
	// _ "github.com/lib/pq"

	"github.com/Mah3sec/phalanx/internal/analyzer"
)

// Store handles all database operations for phalanx.
type Store struct {
	db *sql.DB
}

// Alert is a high-risk finding stored in the database.
type Alert struct {
	ID          int64
	Ecosystem   string
	Package     string
	Version     string
	PrevVersion string
	Score       float64
	Signals     []analyzer.Signal
	CreatedAt   time.Time
}

// New opens a PostgreSQL connection and runs migrations.
func New(dsn string) (*Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("migrating: %w", err)
	}
	return s, nil
}

// migrate creates tables if they don't exist.
func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS scan_events (
			id            BIGSERIAL PRIMARY KEY,
			ecosystem     TEXT NOT NULL,
			package       TEXT NOT NULL,
			version       TEXT NOT NULL,
			prev_version  TEXT,
			score         NUMERIC(5,2) NOT NULL DEFAULT 0,
			signals       JSONB NOT NULL DEFAULT '[]',
			published_at  TIMESTAMPTZ,
			scanned_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);

		CREATE INDEX IF NOT EXISTS idx_scan_events_package
			ON scan_events(ecosystem, package);
		CREATE INDEX IF NOT EXISTS idx_scan_events_score
			ON scan_events(score DESC);
		CREATE INDEX IF NOT EXISTS idx_scan_events_scanned_at
			ON scan_events(scanned_at DESC);

		CREATE TABLE IF NOT EXISTS alerts (
			id            BIGSERIAL PRIMARY KEY,
			scan_event_id BIGINT REFERENCES scan_events(id),
			ecosystem     TEXT NOT NULL,
			package       TEXT NOT NULL,
			version       TEXT NOT NULL,
			prev_version  TEXT,
			score         NUMERIC(5,2) NOT NULL,
			signals       JSONB NOT NULL DEFAULT '[]',
			created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			acknowledged  BOOLEAN NOT NULL DEFAULT FALSE
		);

		CREATE INDEX IF NOT EXISTS idx_alerts_created_at
			ON alerts(created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_alerts_score
			ON alerts(score DESC);
	`)
	if err != nil {
		return fmt.Errorf("creating tables: %w", err)
	}
	log.Println("[store] migrations applied")
	return nil
}

// SaveFinding persists every scan result regardless of score.
// Returns the scan event ID.
func (s *Store) SaveFinding(ctx context.Context, f analyzer.Finding) (int64, error) {
	signalsJSON, err := json.Marshal(f.Signals)
	if err != nil {
		return 0, fmt.Errorf("marshalling signals: %w", err)
	}

	var publishedAt *time.Time
	if !f.Snapshot.PublishedAt.IsZero() {
		t := f.Snapshot.PublishedAt
		publishedAt = &t
	}

	var id int64
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO scan_events
			(ecosystem, package, version, prev_version, score, signals, published_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING id`,
		f.Snapshot.Ecosystem,
		f.Snapshot.Name,
		f.Snapshot.Version,
		nullableString(f.Snapshot.PrevVersion),
		f.Score,
		signalsJSON,
		publishedAt,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("inserting scan event: %w", err)
	}
	return id, nil
}

// SaveAlert persists a high-risk finding as an alert.
func (s *Store) SaveAlert(ctx context.Context, f analyzer.Finding, scanEventID int64) (int64, error) {
	signalsJSON, err := json.Marshal(f.Signals)
	if err != nil {
		return 0, fmt.Errorf("marshalling signals: %w", err)
	}

	var id int64
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO alerts
			(scan_event_id, ecosystem, package, version, prev_version, score, signals)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING id`,
		scanEventID,
		f.Snapshot.Ecosystem,
		f.Snapshot.Name,
		f.Snapshot.Version,
		nullableString(f.Snapshot.PrevVersion),
		f.Score,
		signalsJSON,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("inserting alert: %w", err)
	}
	return id, nil
}

// RecentAlerts returns the most recent n alerts ordered by creation time.
func (s *Store) RecentAlerts(ctx context.Context, limit int) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ecosystem, package, version, prev_version,
		       score, signals, created_at
		FROM alerts
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("querying alerts: %w", err)
	}
	defer rows.Close()

	var alerts []Alert
	for rows.Next() {
		var a Alert
		var signalsJSON []byte
		var prevVersion sql.NullString
		if err := rows.Scan(
			&a.ID, &a.Ecosystem, &a.Package, &a.Version,
			&prevVersion, &a.Score, &signalsJSON, &a.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		if prevVersion.Valid {
			a.PrevVersion = prevVersion.String
		}
		if err := json.Unmarshal(signalsJSON, &a.Signals); err != nil {
			return nil, fmt.Errorf("unmarshalling signals: %w", err)
		}
		alerts = append(alerts, a)
	}
	return alerts, rows.Err()
}

// Stats returns summary counts for the dashboard.
func (s *Store) Stats(ctx context.Context) (map[string]int64, error) {
	stats := map[string]int64{}

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE score >= 70)  AS critical,
			COUNT(*) FILTER (WHERE score >= 40 AND score < 70) AS medium,
			COUNT(*) FILTER (WHERE score < 40)   AS low,
			COUNT(*)                              AS total
		FROM scan_events
		WHERE scanned_at > NOW() - INTERVAL '24 hours'
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if rows.Next() {
		var critical, medium, low, total int64
		rows.Scan(&critical, &medium, &low, &total)
		stats["critical"] = critical
		stats["medium"] = medium
		stats["low"] = low
		stats["total"] = total
	}
	return stats, rows.Err()
}

func nullableString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
