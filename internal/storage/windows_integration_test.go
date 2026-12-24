//go:build integration

package storage_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestEvents_TouchedWindows: ba câu mà một lần chạy luật hỏi kho trước khi tính (LLD 04 mục 3.9),
// trên ClickHouse thật. Sự kiện số n có giờ base + n giây, còn ingest_time là lúc bài này ghi.
func TestEvents_TouchedWindows(t *testing.T) {
	t.Parallel()
	_, events := kho(t, []event{
		{n: 5, class: 3002, status: 2, src: "1.1.1.1"},  // khớp, nhưng trước oldest
		{n: 10, class: 3002, status: 2, src: "1.1.1.1"}, // khớp, nhưng trước oldest
		{n: 70, class: 3002, status: 2, src: "1.1.1.1"}, // cửa sổ phút thứ 1
		{n: 75, class: 3002, status: 2},                 // cùng cửa sổ, thiếu địa chỉ
		{n: 130, class: 3002, status: 1},                // không khớp status
		{n: 200, class: 3002, status: 2},                // cửa sổ phút thứ 3
	})
	plan, err := query.Compile("class_uid=3002 status_id=2 | stats count() by src_endpoint.ip")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	arrived := query.TimeRange{From: now.Add(-time.Minute), To: now.Add(time.Minute)}
	later := query.TimeRange{From: now.Add(time.Hour), To: now.Add(2 * time.Hour)}
	minute := func(n int) time.Time { return base.Add(time.Duration(n) * time.Minute) }

	tests := []struct {
		name    string
		filter  query.Expr
		ingest  query.TimeRange
		oldest  time.Time
		windows []time.Time
		tooOld  query.Evidence
	}{
		{
			name: "cửa sổ canh theo epoch, chỉ của dòng khớp và không quá cũ", filter: plan.Filter,
			ingest: arrived, oldest: minute(1),
			windows: []time.Time{minute(1), minute(3)},
			tooOld:  query.Evidence{Events: 2, First: base.Add(5 * time.Second), Last: base.Add(10 * time.Second)},
		},
		{
			name: "không điều kiện thì mọi dòng", ingest: arrived, oldest: base,
			windows: []time.Time{minute(0), minute(1), minute(2), minute(3)},
		},
		{name: "không dòng nào tới trong khoảng ingest", filter: plan.Filter, ingest: later, oldest: base},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			windows, err := events.TouchedWindows(t.Context(), tt.filter, tt.ingest, tt.oldest, time.Minute)
			if err != nil {
				t.Fatalf("TouchedWindows: %v", err)
			}
			if diff := cmp.Diff(tt.windows, windows); diff != "" {
				t.Errorf("cửa sổ (-muốn +nhận):\n%s", diff)
			}
			old, err := events.TooOld(t.Context(), tt.filter, tt.ingest, tt.oldest)
			if err != nil {
				t.Fatalf("TooOld: %v", err)
			}
			if diff := cmp.Diff(tt.tooOld, old); diff != "" {
				t.Errorf("dòng quá cũ (-muốn +nhận):\n%s", diff)
			}
		})
	}

	// Giờ kho dùng để so đồng hồ: cùng máy nên chỉ lệch vài giây.
	clock, err := events.Now(t.Context())
	if err != nil {
		t.Fatalf("Now: %v", err)
	}
	if skew := time.Until(clock).Abs(); skew > 5*time.Second || clock.Location() != time.UTC {
		t.Errorf("Now = %v, lệch %v; muốn giờ UTC gần giờ máy", clock, skew)
	}
}
