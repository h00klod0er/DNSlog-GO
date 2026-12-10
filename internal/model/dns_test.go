package model

import "testing"

func TestRecentDNSWrapAndSnapshot(t *testing.T) {
	var cache userDnsDataMap
	for i := 0; i < recentDNSLimit; i++ {
		cache.Set("admin", DnsInfo{Time: int64(i)})
	}
	before := cache.Get("admin")
	for i := recentDNSLimit; i < 3*recentDNSLimit+7; i++ {
		cache.Set("admin", DnsInfo{Time: int64(i)})
	}
	recent := cache.Get("admin")
	if len(recent) != recentDNSLimit {
		t.Fatalf("recent length = %d", len(recent))
	}
	for i, r := range recent {
		if r.Time != int64(2*recentDNSLimit+7+i) || before[i].Time != int64(i) {
			t.Fatalf("wrong order or mutated snapshot at %d", i)
		}
	}
	cache.Clear("admin")
	if len(cache.Get("admin")) != 0 {
		t.Fatal("cleared history still has records")
	}
}
