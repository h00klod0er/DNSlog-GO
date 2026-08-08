package notification

import (
	"reflect"
	"testing"

	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

func TestFilterDNSRecords(t *testing.T) {
	records := []database.DnsRecord{
		{ID: 1, QueryName: "example.com"},
		{ID: 2, QueryName: "a.example.com."},
		{ID: 3, QueryName: "example.com.attacker.test"},
		{ID: 4, QueryName: "a.test.org"},
	}

	all := filterDNSRecords(records, nil)
	if !reflect.DeepEqual(all, records) {
		t.Fatalf("empty selection should include all records: %+v", all)
	}

	filtered := filterDNSRecords(records, []string{"Example.COM."})
	wantIDs := []int{1, 2}
	gotIDs := make([]int, 0, len(filtered))
	for _, record := range filtered {
		gotIDs = append(gotIDs, record.ID)
	}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("filtered IDs = %v, want %v", gotIDs, wantIDs)
	}
}
