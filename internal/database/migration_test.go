package database

import (
	"database/sql"
	"testing"

	_ "github.com/glebarez/go-sqlite"
)

func TestRunMigrationsFromLegacyNotificationSchema(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE dns_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		query_name TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}

	_, err = db.Exec(`CREATE TABLE notification_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		webhook_url TEXT NOT NULL,
		secret TEXT,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notification_configs
		(name, type, webhook_url, secret, enabled, created_at, updated_at)
		VALUES ('legacy', 'wechat', 'https://example.invalid', '', 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}

	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	// 必须可重复执行，第二次不能重复添加字段或改坏数据。
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}

	var interval int
	var selectedDomains string
	if err := db.QueryRow("SELECT check_interval, selected_domains FROM notification_configs WHERE name = 'legacy'").Scan(&interval, &selectedDomains); err != nil {
		t.Fatal(err)
	}
	if interval != 5 || selectedDomains != "[]" {
		t.Fatalf("legacy row migrated to interval=%d selected_domains=%q", interval, selectedDomains)
	}

	var applied int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != len(schemaMigrations) {
		t.Fatalf("applied migrations=%d, want %d", applied, len(schemaMigrations))
	}

	// v3 必须让旧数据库在不丢失原有数据的前提下直接获得API Key表。
	if _, err := db.Exec(`INSERT INTO api_keys
		(name, key_prefix, key_hash, enabled, created_at, last_used_at)
		VALUES ('migration-test', 'dlg_test...', 'hash', 1, 1, 0)`); err != nil {
		t.Fatalf("api_keys migration is not usable: %v", err)
	}
}
