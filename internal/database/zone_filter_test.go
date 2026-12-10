package database

import (
	"database/sql"
	"strings"
	"testing"
)

func TestZoneListUsesPartialIndex(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE dns_records(id INTEGER PRIMARY KEY, query_name TEXT, created_at INTEGER);
		INSERT INTO dns_records VALUES(1,'x.Example.COM.',1),(2,'example.com',2),(3,'notexample.com',3);
		CREATE INDEX test_zone ON dns_records(created_at DESC,id DESC)
		WHERE (LOWER(RTRIM(query_name, '.')) = 'example.com' OR LOWER(RTRIM(query_name, '.')) GLOB '*.example.com')`)
	if err != nil {
		t.Fatal(err)
	}
	where, args := dnsZoneFilter("example.com")
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM dns_records "+where, args...).Scan(&count); err != nil || count != 2 {
		t.Fatalf("zone count=%d err=%v", count, err)
	}
	var id, parent, aux int
	var detail string
	err = db.QueryRow("EXPLAIN QUERY PLAN SELECT id FROM dns_records "+where+" ORDER BY created_at DESC,id DESC LIMIT 1", args...).Scan(&id, &parent, &aux, &detail)
	if err != nil || !strings.Contains(detail, "test_zone") {
		t.Fatalf("plan=%s err=%v", detail, err)
	}
	where, args = dnsZoneFilter("odd'zone")
	if strings.Contains(where, "odd'zone") || len(args) == 0 {
		t.Fatal("non-label input must be bound as a parameter")
	}
}

func TestZoneCountFollowsCommittedChanges(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE dns_records(id INTEGER PRIMARY KEY, query_name TEXT)"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateZoneCounts(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO dns_zone_counts VALUES ('example.com',0),('nested.example.com',0)"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		stmt        string
		root, child int
	}{
		{"INSERT INTO dns_records VALUES(1,'DNS.NESTED.EXAMPLE.COM.')", 1, 1},
		{"UPDATE dns_records SET query_name='example.com' WHERE id=1", 1, 0},
		{"INSERT INTO dns_records VALUES(2,'notexample.com')", 1, 0},
		{"DELETE FROM dns_records", 0, 0},
	} {
		if _, err := db.Exec(step.stmt); err != nil {
			t.Fatal(err)
		}
		var root, child int
		err := db.QueryRow("SELECT (SELECT total FROM dns_zone_counts WHERE zone='example.com'), (SELECT total FROM dns_zone_counts WHERE zone='nested.example.com')").Scan(&root, &child)
		if err != nil || root != step.root || child != step.child {
			t.Fatalf("%s: counts=%d,%d err=%v", step.stmt, root, child, err)
		}
	}
}
