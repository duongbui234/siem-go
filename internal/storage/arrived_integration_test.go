//go:build integration

package storage_test

import (
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestArrived: chỉ trả sự kiện có trong kho và vào kho trong năm phút qua, kèm giờ kho nhận, bằng tài khoản siem_reader. Mã có byte 0 ở cuối vẫn tìm ra, và một sự kiện có hai dòng thì lấy giờ đầu tiên.
func TestArrived(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	fresh, twice, old, absent := ids.EventID{1, 15: 0xff}, ids.EventID{0xab, 0xcd}, ids.EventID{3, 15: 3}, ids.EventID{4, 15: 4}
	put := func(id ids.EventID, ago string) {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, ingest_time) SELECT unhex('"+id.String()+"'), now64(3), now64(3), now() + 864000, now64(3) - INTERVAL "+ago)
	}
	put(fresh, "2 SECOND")
	put(twice, "90 SECOND")
	put(twice, "1 SECOND")
	put(old, "6 MINUTE")

	got, err := e.Arrived(t.Context(), []ids.EventID{fresh, twice, old, absent})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("Arrived = %v, muốn đúng hai sự kiện", got)
	}
	// Khoảng rộng: bài này có thể chạy lúc máy bận.
	if ago := time.Since(got[fresh]); ago < time.Second || ago > time.Minute {
		t.Errorf("sự kiện mới vào kho %s trước, muốn khoảng 2 giây", ago)
	}
	if ago := time.Since(got[twice]); ago < 89*time.Second || ago > 150*time.Second {
		t.Errorf("sự kiện hai dòng vào kho %s trước, muốn giờ của dòng đầu, khoảng 90 giây", ago)
	}
	if got, err := e.Arrived(t.Context(), nil); err != nil || len(got) != 0 {
		t.Errorf("không hỏi gì: %v, %v", got, err)
	}
}
