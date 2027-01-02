//go:build integration

package source_test

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// TestStore_QuotaHits_INV10: ingest (siem_app) cộng số lần chạm hạn mức theo phút, hai bản cùng cửa cùng phút không đè nhau;
// việc nền đọc đúng quãng nó hỏi, trang nguồn đọc tổng 24 giờ, dòng cũ hơn bị xoá ở lần ghi kế. Nguồn đã xoá không còn ai để
// báo. Role của trang web đọc được mà không ghi được.
func TestStore_QuotaHits_INV10(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	conn := connect(t, admin)
	app := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)), nil)
	api := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)), nil)
	ctx := t.Context()
	for _, id := range []string{"web-01", "fw-1", "cu"} {
		if err := source.NewStore(conn, parsers).CreateSource(ctx, source.Source{ID: id, Parser: "sshd", Timezone: "UTC"}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(instance string, hits ...source.QuotaHit) {
		t.Helper()
		if err := app.AddQuotaHits(ctx, instance, hits); err != nil {
			t.Fatal(err)
		}
	}
	// back lùi mọi dòng d, thay cho chờ.
	back := func(d time.Duration) {
		t.Helper()
		if _, err := conn.Exec(ctx, "UPDATE siem.quota_hits SET minute = minute - $1::interval", d); err != nil {
			t.Fatal(err)
		}
	}

	add("gw-a")
	add("gw-a", source.QuotaHit{Source: "cu", Door: "http", Hits: 99})
	back(20 * time.Hour)
	add("gw-a", source.QuotaHit{Source: "web-01", Door: "http", Hits: 50})
	back(5 * time.Hour) // dòng đầu đã quá 24 giờ, và bị xoá ở lần ghi dưới đây
	add("gw-a", source.QuotaHit{Source: "web-01", Door: "http", Hits: 3}, source.QuotaHit{Source: "fw-1", Door: "udp", Hits: 1, Dropped: 200})
	add("gw-a", source.QuotaHit{Source: "web-01", Door: "http", Hits: 4})
	add("gw-b", source.QuotaHit{Source: "web-01", Door: "http", Hits: 10}, source.QuotaHit{Source: "web-01", Door: "syslog", Hits: 2},
		source.QuotaHit{Source: "fw-1", Door: "udp", Hits: 1, Dropped: 40}, source.QuotaHit{Source: "da-xoa", Door: "http", Hits: 1})

	recent, err := app.RecentQuotaHits(ctx, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]source.QuotaRecent{
		{Source: "fw-1", Limit: source.DefaultMaxBytesPerSecond, Dropped: 240},
		{Source: "web-01", Limit: source.DefaultMaxBytesPerSecond, HTTP: 17, Syslog: 2},
	}, recent); diff != "" {
		t.Errorf("mười phút qua (-muốn +nhận):\n%s", diff)
	}
	day, err := api.QuotaHitsDay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]source.QuotaCount{
		"fw-1": {Hits: 2, Dropped: 240}, "web-01": {Hits: 69}, "da-xoa": {Hits: 1},
	}, day); diff != "" {
		t.Errorf("cả ngày (-muốn +nhận):\n%s", diff)
	}
	if n := count(t, conn, "SELECT count(*) FROM siem.quota_hits WHERE source_id = 'cu'"); n != 0 {
		t.Error("dòng quá 24 giờ vẫn còn")
	}
	if err := api.AddQuotaHits(ctx, "gw-a", []source.QuotaHit{{Source: "web-01", Door: "http", Hits: 1}}); err == nil {
		t.Error("siem_api ghi được số lần chạm")
	}
}

// TestStore_ByteLimit_T03: nguồn có từ trước khi có hạn mức nhận 2 MB mỗi giây, như nguồn tạo mà không nói gì; role siem_api
// (web và REST) đổi được; số ngoài khoảng bị từ chối ở Go và cả ở bảng; bản chụp mang cùng số với bảng.
func TestStore_ByteLimit_T03(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	conn := connect(t, admin)
	api := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)), parsers)
	ctx := t.Context()
	// limits đọc hạn mức của mọi nguồn qua bản chụp, và đòi danh sách của trang nói cùng số.
	limits := func() map[string]int64 {
		t.Helper()
		loaded, _, err := source.NewLoader(conn, slog.New(slog.DiscardHandler)).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		list, err := api.Sources(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int64{}
		for _, s := range list {
			out[s.ID] = s.ByteLimit()
			if got := loaded.Sources[s.ID].ByteLimit(); got != out[s.ID] {
				t.Errorf("%s: bản chụp nói %d, bảng nói %d", s.ID, got, out[s.ID])
			}
		}
		return out
	}

	// Câu chèn của bản siem-go trước, không biết cột hạn mức.
	if _, err := conn.Exec(ctx, "INSERT INTO siem.sources (source_id, parser) VALUES ('co-tu-truoc', 'sshd')"); err != nil {
		t.Fatal(err)
	}
	loud := bastion
	loud.ID, loud.MaxBytesPerSecond = "on", 3_000_000
	for _, src := range []source.Source{bastion, loud} {
		if err := api.CreateSource(ctx, src); err != nil {
			t.Fatal(err)
		}
	}
	if diff := cmp.Diff(map[string]int64{"co-tu-truoc": 2_000_000, "bastion": 2_000_000, "on": 3_000_000}, limits()); diff != "" {
		t.Errorf("hạn mức (-muốn +nhận):\n%s", diff)
	}

	change := func(limit int64) error {
		return api.UpdateSource(ctx, "bastion", source.Change{MaxBytesPerSecond: &limit})
	}
	for _, limit := range []int64{source.MinBytesPerSecond, source.MaxBytesPerSecond, 5_000_000} {
		if err := change(limit); err != nil || limits()["bastion"] != limit {
			t.Errorf("đổi thành %d: %v, bảng có %d", limit, err, limits()["bastion"])
		}
	}
	if err := change(5_000_000); !errors.Is(err, source.ErrUnchanged) {
		t.Errorf("đổi về số đang có = %v", err)
	}
	for _, limit := range []int64{-1, 0, 1, source.MinBytesPerSecond - 1, source.MaxBytesPerSecond + 1} {
		if err := change(limit); !errors.Is(err, source.ErrBadLimit) {
			t.Errorf("đổi thành %d = %v, muốn ErrBadLimit", limit, err)
		}
		bad := bastion
		bad.ID, bad.MaxBytesPerSecond = "sai", limit
		if err := api.CreateSource(ctx, bad); limit != 0 && !errors.Is(err, source.ErrBadLimit) { // 0 lúc tạo là "không khai"
			t.Errorf("tạo với %d = %v, muốn ErrBadLimit", limit, err)
		}
		if limit == 0 {
			if _, err := conn.Exec(ctx, "DELETE FROM siem.sources WHERE source_id = 'sai'"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := conn.Exec(ctx, "UPDATE siem.sources SET max_bytes_per_second = $1 WHERE source_id = 'bastion'", limit); err == nil {
			t.Errorf("bảng nhận hạn mức %d", limit)
		}
	}
	if got := limits()["bastion"]; got != 5_000_000 {
		t.Errorf("sau các lần bị từ chối, hạn mức = %d, muốn giữ 5000000", got)
	}
}
