package database

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentDNSWritesAndAPIQueries(t *testing.T) {
	db, err := openDatabase(filepath.ToSlash(filepath.Join(t.TempDir(), "dnslog.db")))
	if err != nil {
		t.Fatal(err)
	}
	oldDB := DB
	DB = db
	t.Cleanup(func() { DB = oldDB; _ = db.Close() })
	if err := createTables(); err != nil {
		t.Fatal(err)
	}
	if got := db.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("max connections=%d, want 1 SQLite writer", got)
	}
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode=%q err=%v", mode, err)
	}
	if _, err := InsertAPIKey("test", "dlg_test", "test-hash"); err != nil {
		t.Fatal(err)
	}
	if err := InsertDomainConfig("example.com"); err != nil {
		t.Fatal(err)
	}

	const workers, perWorker = 16, 20
	start := make(chan struct{})
	errors := make(chan error, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			for i := 0; i < perWorker; i++ {
				name := fmt.Sprintf("w%d-%d.example.com", worker, i)
				if err := InsertDnsRecord(DnsRecord{QueryName: name, QueryType: "A", ClientIP: "127.0.0.1", CreatedAt: 1}); err != nil {
					errors <- err
					return
				}
				if key, err := GetEnabledAPIKeyByHash("test-hash"); err != nil || key == nil {
					errors <- fmt.Errorf("API key lookup: key=%v err=%v", key, err)
					return
				}
				if valid, err := IsEnabledDomain("example.com"); err != nil || !valid {
					errors <- fmt.Errorf("domain validation: valid=%v err=%v", valid, err)
					return
				}
				result, err := GetDNSRecordsForAPI(context.Background(), 1, 20, "example.com", strings.ToUpper(name)+".")
				if err != nil || result.Pagination.Total != 1 {
					errors <- fmt.Errorf("query %s: result=%+v err=%v", name, result, err)
					return
				}
			}
		}(worker)
	}
	close(start)
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM dns_records").Scan(&count); err != nil || count != workers*perWorker {
		t.Fatalf("persisted records=%d, want %d; err=%v", count, workers*perWorker, err)
	}

	// Legacy mixed-case names and trailing dots must still match the indexed query.
	if _, err := db.Exec("INSERT INTO dns_records (query_name,query_type,client_ip,created_at) VALUES ('LEGACY.Example.COM.', 'A', '127.0.0.1', 2)"); err != nil {
		t.Fatal(err)
	}
	result, err := GetDNSRecordsForAPI(context.Background(), 1, 20, "example.com", "legacy.example.com")
	if err != nil || result.Pagination.Total != 1 {
		t.Fatalf("legacy normalized lookup result=%+v err=%v", result, err)
	}
	if _, err := GetDNSRecordsForAPI(context.Background(), 1, 20, "example.com", "otherexample.com"); err == nil {
		t.Fatal("out-of-domain query was accepted")
	}
	rows, err := db.Query(`EXPLAIN QUERY PLAN SELECT id FROM dns_records
		WHERE LOWER(RTRIM(query_name, '.')) = ? ORDER BY created_at DESC, id DESC LIMIT 20`, "legacy.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "USING INDEX idx_dns_records_name_created") || strings.Contains(plan.String(), "TEMP B-TREE") {
		t.Fatalf("exact DNS lookup must use its index without a temporary sort: %s", plan.String())
	}
}
