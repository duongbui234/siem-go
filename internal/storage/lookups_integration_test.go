//go:build integration

package storage

import (
	"slices"
	"strconv"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestLookups_CopyRows_INV06: lần ghi dở được chạy tiếp chỉ ghi khối còn thiếu, không nhân đôi khối đã ghi; bản đã xoá
// dòng thì ghi lại được đủ (token cũ còn trong ClickHouse không được dùng lại); tên lạ không vào câu xoá.
func TestLookups_CopyRows_INV06(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	l, err := OpenLookups(chtest.Config(db, "siem_lookup_writer"), LookupSource{User: "siem_lookup_source", Password: chtest.Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	l.chunk = 2
	const name = "lk_x_v1_aaaaaaaaaaaa"
	row := func(i int) []string { return []string{"k" + strconv.Itoa(i), "v"} }
	// count đếm thẳng số dòng (không phải số khoá khác nhau), để một khối bị ghi hai lần hiện ra.
	count := func() string {
		return testkit.ClickHouseExec(t, "SELECT count() FROM "+db+".lookup_rows WHERE dictionary = '"+name+"'")
	}

	// Ghi dở: chỉ khối đầu (hai dòng) tới được kho.
	if err := l.copyRows(t.Context(), name, 2, row); err != nil {
		t.Fatal(err)
	}
	if err := l.copyRows(t.Context(), name, 5, row); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "5\n" {
		t.Fatalf("sau lần chạy lại: %q dòng, muốn 5", got)
	}
	got, err := l.Copies(t.Context())
	if err != nil || !slices.Equal(got, []string{name}) {
		t.Fatalf("Copies = %v, %v", got, err)
	}

	if err := l.DeleteRows(t.Context(), []string{name}); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "0\n" {
		t.Fatalf("sau khi xoá: %q dòng, muốn 0", got)
	}
	if err := l.copyRows(t.Context(), name, 5, row); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "5\n" {
		t.Errorf("ghi lại sau khi xoá: %q dòng, muốn 5", got)
	}

	for _, bad := range []string{"lk_x' OR 1 --", "events", ""} {
		if err := l.DeleteRows(t.Context(), []string{bad}); err == nil {
			t.Errorf("DeleteRows(%q) không lỗi", bad)
		}
	}
	if got := count(); got != "5\n" {
		t.Errorf("sau các tên lạ: %q dòng, muốn còn 5", got)
	}
}
