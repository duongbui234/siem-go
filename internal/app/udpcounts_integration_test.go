//go:build integration

package app

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/source"
)

// fakeUDP là udpSource giả.
type fakeUDP struct{ minutes []ingest.UDPMinute }

// GatewayID cài udpSource.
func (f *fakeUDP) GatewayID() string { return "gw-a" }

// TakeUDPCounts cài udpSource.
func (f *fakeUDP) TakeUDPCounts() []ingest.UDPMinute {
	out := f.minutes
	f.minutes = nil
	return out
}

// ReturnUDPCounts cài udpSource.
func (f *fakeUDP) ReturnUDPCounts(minutes []ingest.UDPMinute) { f.minutes = minutes }

// TestUDPCounts_FlushAndRead_INV06: ingest ghi số gói UDP theo phút bằng siem_app, ghi hỏng thì giữ lại cho nhịp sau; việc
// nền đọc đúng các số đó (udpTotals) để xét tỉ lệ mất.
func TestUDPCounts_FlushAndRead_INV06(t *testing.T) {
	t.Parallel()
	admin, store, _ := sourceWorld(t)
	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	minute := time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	from := &fakeUDP{minutes: []ingest.UDPMinute{{Minute: minute, Received: 10, QueueDropped: 2, KernelDropped: 3}}}

	flushUDP(ctx, from, source.NewStore(store.db, nil), log) // siem_api không ghi được
	if len(from.minutes) != 1 {
		t.Fatalf("ghi hỏng mà số mất: %v", from.minutes)
	}
	app := source.NewStore(sourcePool(t, admin, "siem_app"), nil)
	flushUDP(ctx, from, app, log)
	if from.minutes != nil {
		t.Errorf("ghi được mà số vẫn bị trả lại: %v", from.minutes)
	}

	got, err := udpTotals(app)(context.WithoutCancel(ctx), minute, minute.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := []monitor.UDPSeen{{Instance: "gw-a", Received: 10, QueueDropped: 2, KernelDropped: 3}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("tổng đọc lại (-muốn +nhận):\n%s", diff)
	}
}
