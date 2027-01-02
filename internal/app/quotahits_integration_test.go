//go:build integration

package app

import (
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/source"
)

// fakeHits là hitSource giả.
type fakeHits struct{ hits []ingest.QuotaHit }

// GatewayID cài hitSource.
func (f *fakeHits) GatewayID() string { return "gw-a" }

// TakeQuotaHits cài hitSource.
func (f *fakeHits) TakeQuotaHits() []ingest.QuotaHit {
	out := f.hits
	f.hits = nil
	return out
}

// ReturnQuotaHits cài hitSource.
func (f *fakeHits) ReturnQuotaHits(hits []ingest.QuotaHit) { f.hits = hits }

// TestQuotaHits_FlushAndRead_INV15: số lần chạm đi từ bộ nhớ của ingest tới hai người đọc: việc quota-check và trang nguồn.
// Ghi hỏng (ở đây vì role không có quyền, như PostgreSQL chết) thì số ở lại với ingest và vào kho ở nhịp sau.
func TestQuotaHits_FlushAndRead_INV15(t *testing.T) {
	t.Parallel()
	admin, store, _ := sourceWorld(t)
	ctx, log := t.Context(), slog.New(slog.DiscardHandler)
	if err := store.Create(ctx, api.Caller{Actor: "qt-1"}, api.SourceSettings{
		ID: "web-1", Parser: normalize.ParserNames()[0], Timezone: "UTC", MaxBytesPerSecond: 3_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	from := &fakeHits{hits: []ingest.QuotaHit{{Source: "web-1", Door: "http", Hits: 17}, {Source: "web-1", Door: "udp", Hits: 2, Dropped: 240}}}
	flushQuotaHits(ctx, from, source.NewStore(store.db, nil), log) // siem_api không ghi được
	if len(from.hits) != 2 {
		t.Fatalf("ghi hỏng mà số mất: %v", from.hits)
	}
	app := source.NewStore(sourcePool(t, admin, "siem_app"), nil)
	flushQuotaHits(ctx, from, app, log)
	if from.hits != nil {
		t.Errorf("ghi được mà số vẫn bị trả lại: %v", from.hits)
	}

	seen, err := quotaRecent(app)(ctx, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]monitor.QuotaSeen{{Source: "web-1", Limit: 3_000_000, HTTP: 17, Dropped: 240}}, seen); diff != "" {
		t.Errorf("việc quota-check đọc (-muốn +nhận):\n%s", diff)
	}
	records, err := store.Sources(ctx)
	if err != nil || len(records) != 1 || records[0].QuotaHits != 19 || records[0].QuotaDropped != 240 || records[0].MaxBytesPerSecond != 3_000_000 {
		t.Errorf("trang nguồn đọc = %+v %v, muốn hạn mức 3000000, 19 lần chạm, 240 gói mất", records, err)
	}
}
