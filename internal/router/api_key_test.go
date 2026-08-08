package router

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	_ "github.com/glebarez/go-sqlite"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

func TestDNSRecordAPIUsesOnlyAPIKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	testDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	testDB.SetMaxOpenConns(1)
	defer testDB.Close()
	for _, statement := range []string{
		`CREATE TABLE api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, key_prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, enabled BOOLEAN NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE domain_configs (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT UNIQUE NOT NULL, enabled BOOLEAN NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE dns_records (id INTEGER PRIMARY KEY AUTOINCREMENT, query_name TEXT NOT NULL, query_type TEXT NOT NULL, client_ip TEXT NOT NULL, ip_location TEXT, user_token TEXT, created_at INTEGER NOT NULL)`,
	} {
		if _, err := testDB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	oldDB := database.DB
	oldEnable := config.Config.BasicAuth.Enable
	oldConsoleDisable := config.Config.Http.ConsoleDisable
	t.Cleanup(func() {
		database.DB = oldDB
		config.Config.BasicAuth.Enable = oldEnable
		config.Config.Http.ConsoleDisable = oldConsoleDisable
	})
	database.DB = testDB
	enabled := true
	config.Config.BasicAuth.Enable = &enabled
	config.Config.Http.ConsoleDisable = true

	plainKey := "dlg_test_key"
	hash := sha256.Sum256([]byte(plainKey))
	if _, err := database.InsertAPIKey("test", "dlg_test...", hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec("INSERT INTO domain_configs (domain, enabled, created_at, updated_at) VALUES ('example.com', 1, 1, 1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec("INSERT INTO dns_records (query_name, query_type, client_ip, created_at) VALUES ('token.example.com', 'A', '127.0.0.1', 1)"); err != nil {
		t.Fatal(err)
	}

	router := SetupRouter()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dns-records?domain=example.com&query=token.example.com", nil)
	request.Header.Set("X-API-Key", plainKey)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "token.example.com") {
		t.Fatalf("API key request status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/dns-records?domain=example.com", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("missing API key status=%d, want 401", unauthorized.Code)
	}
}
