//go:build integration

package alert_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: alert.Store.Record bằng siem_app trên PostgreSQL thật: thời gian nguội nằm trong câu tìm cảnh báo, hàm Decide và
// câu ghi (LLD 09 mục 3.6).

// burst là firing của window+after, luật nguội 60 phút, tín hiệu mới.
func burst(after time.Duration, n int64) alert.Firing {
	f := firing(n, "bastion")
	f.Cooldown, f.Fresh = time.Hour, true
	f.WindowStart, f.WindowEnd = window.Add(after), window.Add(after+5*time.Minute)
	f.FirstEventTime, f.LastEventTime = f.WindowStart.Add(time.Minute), f.WindowStart.Add(80*time.Second)
	return f
}

// of đổi giá trị thực thể của f.
func of(f alert.Firing, value string) alert.Firing {
	f.Entity = []ids.EntityField{{Name: "src_endpoint.ip", Value: value}}
	return f
}

// summary tóm mọi cảnh báo, cũ trước, thành "phút-đầu số-đếm cửa-sổ-đã-gộp".
func summary(t *testing.T, s *alert.Store) (out [][3]int64) {
	t.Helper()
	alerts := list(t, s)
	for _, a := range slices.Backward(alerts) {
		out = append(out, [3]int64{int64(a.WindowStart.Sub(window) / time.Minute), a.EventCount, int64(a.MergedWindows)})
	}
	return out
}

// TestCooldown_LateEarlierWindow: log tới muộn mở ra một cửa sổ sớm hơn cảnh báo đã có; một đợt tấn công vẫn là một cảnh
// báo, và cửa sổ đó được tính là một cửa sổ đã nhập.
func TestCooldown_LateEarlierWindow(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	first, _ := record(t, s, burst(time.Hour, 12))
	id, outcome := record(t, s, burst(0, 40))
	if id != first || outcome != alert.Updated {
		t.Errorf("cửa sổ sớm hơn: %s %v, muốn nhập vào %s", id, outcome, first)
	}
	if diff := cmp.Diff([][3]int64{{60, 40, 1}}, summary(t, s)); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
	got := only(t, s)
	if !got.FirstEventTime.Equal(window.Add(time.Minute)) || !got.LastEventTime.Equal(window.Add(time.Hour+80*time.Second)) {
		t.Errorf("khoảng sự kiện %s → %s", got.FirstEventTime, got.LastEventTime)
	}
	// Chạy lại cửa sổ đã nhập: tín hiệu cũ, không đổi gì (INV-05).
	again := burst(0, 40)
	again.Fresh = false
	if _, outcome := record(t, s, again); outcome != alert.Unchanged {
		t.Errorf("chạy lại = %v, muốn Unchanged", outcome)
	}
}

// TestCooldown_QuietDoesNotExtend: mốc hết nguội chốt lúc tạo. Đợt kéo dài được nhập trong 60 phút đầu rồi ra cảnh báo
// mới, chứ một kẻ kiên trì không đẩy được sự im lặng đi mãi. Nguội 0 thì hai cửa sổ liền nhau là hai cảnh báo.
func TestCooldown_QuietDoesNotExtend(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	for _, after := range []time.Duration{0, 30 * time.Minute, 60 * time.Minute, 65 * time.Minute, 70 * time.Minute} {
		record(t, s, burst(after, 10))
	}
	// Cảnh báo đầu nguội tới phút 65; cái thứ hai tạo ở phút 65.
	if diff := cmp.Diff([][3]int64{{0, 10, 2}, {65, 10, 1}}, summary(t, s)); diff != "" {
		t.Errorf("nguội 60 phút (-muốn +nhận):\n%s", diff)
	}
	off := burst(0, 10)
	off.Cooldown = 0
	next := burst(5*time.Minute, 10)
	next.Cooldown = 0
	one, _ := record(t, s, of(off, "10.0.0.1"))
	if two, outcome := record(t, s, of(next, "10.0.0.1")); two == one || outcome != alert.Created {
		t.Errorf("nguội 0: %s %v, muốn cảnh báo thứ hai", two, outcome)
	}
}

// TestCooldown_Entity32KB_Nano15: thực thể là một dòng lệnh 32 KB. Lần hai bị nguội chặn và không câu nào lỗi vì chỉ
// mục; hai giá trị chỉ khác ở phần bị cắt vẫn là hai thực thể.
func TestCooldown_Entity32KB_Nano15(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	long := strings.Repeat("A", 32<<10)
	record(t, s, of(burst(0, 10), long+"x"))
	if _, outcome := record(t, s, of(burst(10*time.Minute, 10), long+"x")); outcome != alert.Updated {
		t.Errorf("lần hai = %v, muốn nhập vào cảnh báo cũ", outcome)
	}
	if _, outcome := record(t, s, of(burst(10*time.Minute, 10), long+"y")); outcome != alert.Created {
		t.Errorf("thực thể khác ở đuôi = %v, muốn cảnh báo mới", outcome)
	}
}

// TestCooldown_EmptyEntity: thiếu trường làm thực thể thì không áp nguội: mười máy cùng thiếu trường, ở mười cửa sổ
// khác nhau, ra mười cảnh báo (ADR-0036 mục 2).
func TestCooldown_EmptyEntity(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	for i := range 10 {
		record(t, s, of(burst(time.Duration(i)*5*time.Minute, 10), ""))
	}
	if n := len(list(t, s)); n != 10 {
		t.Errorf("%d cảnh báo, muốn 10", n)
	}
}

// TestCooldown_LegacyAlerts: cảnh báo tạo trước đợt này không có hash hay mốc nguội. Nó vẫn nhận cửa sổ giao nhau, nên
// nâng cấp không sinh cảnh báo thứ hai, và không làm im cửa sổ sau đó.
func TestCooldown_LegacyAlerts(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	old, _ := record(t, s, burst(0, 10))
	super, err := pgdb.Open(t.Context(), admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(super.Close)
	if _, err := super.Exec(t.Context(), `UPDATE siem.alerts SET entity_hash = NULL, quiet_until = NULL`); err != nil {
		t.Fatal(err)
	}
	if id, _ := record(t, s, burst(2*time.Minute, 11)); id != old {
		t.Errorf("cửa sổ giao nhau tạo %s, muốn nhập vào %s", id, old)
	}
	if id, _ := record(t, s, burst(10*time.Minute, 11)); id == old {
		t.Error("dòng cũ làm im cửa sổ sau nó")
	}
}

// TestCooldown_Recount: số đếm lại của đúng cảnh báo nhận lần khớp được dùng, cùng nguồn của nó; số đo cho cảnh báo khác
// bị bỏ. Số không bao giờ giảm.
func TestCooldown_Recount(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	first, _ := record(t, s, burst(0, 12))
	later := burst(10*time.Minute, 15)
	later.Recount = &alert.Recount{AlertID: first.String(), Events: 30, Sources: []string{"web01"}}
	record(t, s, later)
	other := burst(20*time.Minute, 15)
	other.Recount = &alert.Recount{AlertID: ids.NewAlertID(testkit.InstallID, "do-mat-khau", other.Entity, other.WindowStart).String(), Events: 900}
	record(t, s, other)
	got := only(t, s)
	if got.EventCount != 30 || got.MergedWindows != 2 {
		t.Errorf("số đếm %d, %d cửa sổ; muốn 30 và 2", got.EventCount, got.MergedWindows)
	}
	if diff := cmp.Diff([]string{"bastion", "web01"}, got.SourceIDs); diff != "" {
		t.Errorf("nguồn (-muốn +nhận):\n%s", diff)
	}
}
