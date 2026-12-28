//go:build integration

package source_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// TestStore_UDPCounts_INV10: ingest ghi số gói UDP theo phút bằng siem_app, nhiều lần ghi cùng phút thì cộng, mỗi bản
// ingest một dãy riêng; đọc lại là tổng theo bản trong đúng cửa sổ [since, until); phút cũ hơn UDPCountsKeep bị xoá lúc
// ghi. Role của trang web đọc được mà không ghi được.
func TestStore_UDPCounts_INV10(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	adminConn := connect(t, admin)
	app := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)), nil)
	api := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)), nil)
	now := time.Now().UTC().Truncate(time.Minute)
	at := func(ago int, received, queue, kernel int64) source.UDPCount {
		return source.UDPCount{
			Minute: now.Add(-time.Duration(ago) * time.Minute), Received: received, QueueDropped: queue, KernelDropped: kernel,
		}
	}

	if err := app.AddUDPCounts(t.Context(), "gw-a", nil); err != nil {
		t.Fatalf("không có gì để ghi: %v", err)
	}
	old := at(int(source.UDPCountsKeep/time.Minute)+60, 9, 9, 9)
	if err := app.AddUDPCounts(t.Context(), "gw-a", []source.UDPCount{old, at(3, 100, 1, 2), at(1, 50, 0, 0)}); err != nil {
		t.Fatal(err)
	}
	// Lần ghi sau cho cùng phút thì cộng vào, không đè.
	if err := app.AddUDPCounts(t.Context(), "gw-a", []source.UDPCount{at(3, 10, 4, 8)}); err != nil {
		t.Fatal(err)
	}
	if err := app.AddUDPCounts(t.Context(), "gw-b", []source.UDPCount{at(3, 7, 0, 0), at(9, 1000, 0, 0)}); err != nil {
		t.Fatal(err)
	}

	got, err := app.UDPTotals(t.Context(), now.Add(-5*time.Minute), now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := []source.UDPTotal{
		{Instance: "gw-a", Received: 110, QueueDropped: 5, KernelDropped: 10},
		{Instance: "gw-b", Received: 7},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("tổng trong cửa sổ (-muốn +nhận):\n%s", diff)
	}
	if n := count(t, adminConn, "SELECT count(*) FROM siem.udp_counts WHERE received = 9"); n != 0 {
		t.Error("phút cũ hơn UDPCountsKeep vẫn còn")
	}
	if got, err := api.UDPTotals(t.Context(), now.Add(-time.Hour), now); err != nil || len(got) != 2 {
		t.Errorf("siem_api đọc: %v, %v", got, err)
	}
	if err := api.AddUDPCounts(t.Context(), "gw-a", []source.UDPCount{at(1, 1, 0, 0)}); err == nil {
		t.Error("siem_api ghi được số gói UDP")
	}
}
