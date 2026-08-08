package database

import "testing"

func TestNewPaginationMeta(t *testing.T) {
	tests := []struct {
		name      string
		page      int
		pageSize  int
		total     int64
		wantPage  int
		wantPages int
		wantFrom  int64
		wantTo    int64
		wantPrev  bool
		wantNext  bool
	}{
		{name: "empty", page: 1, pageSize: 20, total: 0, wantPage: 1},
		{name: "first page", page: 1, pageSize: 20, total: 45, wantPage: 1, wantPages: 3, wantFrom: 1, wantTo: 20, wantNext: true},
		{name: "last partial page", page: 3, pageSize: 20, total: 45, wantPage: 3, wantPages: 3, wantFrom: 41, wantTo: 45, wantPrev: true},
		{name: "page is clamped", page: 99, pageSize: 20, total: 45, wantPage: 3, wantPages: 3, wantFrom: 41, wantTo: 45, wantPrev: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := newPaginationMeta(tt.page, tt.pageSize, tt.total)
			if got.Page != tt.wantPage || got.TotalPages != tt.wantPages || got.From != tt.wantFrom || got.To != tt.wantTo || got.HasPrevious != tt.wantPrev || got.HasNext != tt.wantNext {
				t.Fatalf("newPaginationMeta() = %+v", got)
			}
		})
	}
}
