//go:build integration

package storage_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestAuditCopies: mọi dòng vật lý của nguồn audit đều ra, kể cả hai bản cùng mã mà khác nội dung, và không dòng nào của
// nguồn khác. Kho có 400.000 dòng đăng nhập của nguồn khác thì chỉ đọc vài granule: phép so phải chạy được ở kho giữ 90
// ngày log mà không chạm trần của tài khoản đọc.
func TestAuditCopies(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	put := func(what string) { testkit.ClickHouseExec(t, "INSERT INTO "+db+".events "+what) }
	const columns = "(event_id, source_id, class_uid, time, received_at, expires_at, raw_data) "
	put(columns + "SELECT unhex(hex(number)), 'bastion', 3002, now64(3), now64(3), now() + 864000, 'x' FROM numbers(400000)")
	put(columns + `VALUES ('a', 'audit', 3002, now64(3), now64(3), now() + 864000, 'dòng 1'),
		('a', 'audit', 3002, now64(3), now64(3), now() + 864000, 'dòng 1 bị sửa'),
		('b', 'audit', 6003, now64(3), now64(3), now() + 864000, 'dòng 2')`)

	ctx, read := countRows(t)
	var got []string
	if err := reader(t, chtest.Config(db, "siem_reader")).AuditCopies(ctx, func(raw []byte) { got = append(got, string(raw)) }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if diff := cmp.Diff([]string{"dòng 1", "dòng 1 bị sửa", "dòng 2"}, got); diff != "" {
		t.Errorf("AuditCopies (-muốn +nhận):\n%s", diff)
	}
	if n := read.Load(); n == 0 || n > 5*8192 {
		t.Errorf("kho đọc %d trong 400.003 dòng", n)
	}
}
