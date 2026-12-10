package dns

import (
	"database/sql"
	"net"
	"testing"
	"time"

	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/logger"
	"go.uber.org/zap"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDelegatedZoneResponsesAreAuthoritative(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	oldDB, oldLogger := database.DB, logger.Logger
	database.DB, logger.Logger = db, zap.NewNop()
	t.Cleanup(func() { database.DB, logger.Logger = oldDB, oldLogger; _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE domain_configs (domain TEXT, enabled BOOLEAN, created_at INTEGER)`,
		`INSERT INTO domain_configs VALUES ('example.com', 1, 1)`,
		`CREATE TABLE dns_records (query_name TEXT, query_type TEXT, client_ip TEXT, ip_location TEXT, user_token TEXT, created_at INTEGER)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, tt := range []struct {
		name          string
		typeCode      dnsmessage.Type
		authoritative bool
	}{
		{"token.example.com.", dnsmessage.TypeA, true},
		{"token.example.com.", dnsmessage.TypeAAAA, true},
		{"outside.invalid.", dnsmessage.TypeAAAA, false},
		{"example.com.outside.invalid.", dnsmessage.TypeAAAA, false},
		{"otherexample.com.", dnsmessage.TypeAAAA, false},
	} {
		t.Run(tt.name+tt.typeCode.String(), func(t *testing.T) {
			name, err := dnsmessage.NewName(tt.name)
			if err != nil {
				t.Fatal(err)
			}
			request := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: 123, RecursionDesired: true, RecursionAvailable: true},
				Questions: []dnsmessage.Question{{Name: name, Type: tt.typeCode, Class: dnsmessage.ClassINET}},
			}
			serverDNS(client.LocalAddr().(*net.UDPAddr), server, request)
			if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			n, _, err := client.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			var response dnsmessage.Message
			if err := response.Unpack(buf[:n]); err != nil {
				t.Fatal(err)
			}
			if !response.Response || response.ID != request.ID || !response.RecursionDesired || response.RecursionAvailable || response.Authoritative != tt.authoritative {
				t.Fatalf("unexpected DNS response header: %+v", response.Header)
			}
		})
	}
}
