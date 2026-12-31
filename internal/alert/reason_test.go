package alert_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
)

// Seam: Alert.Reason, câu người trực đọc để biết vì sao cảnh báo kêu (LLD 04 mục 3.4).

// TestReason_T42: đúng mẫu của LLD; mọi giá trị do người ghi log đặt được mà có ký tự điều khiển
// thì ra dạng đã thoát, không tới terminal ở dạng thô.
func TestReason_T42(t *testing.T) {
	t.Parallel()
	at := func(m, s int) time.Time { return time.Date(2026, 12, 24, 9, m, s, 0, time.UTC) }
	base := alert.Alert{
		RuleName: "Dò mật khẩu SSH", RuleVersion: 1,
		RuleQuery:   "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10",
		WindowStart: at(0, 0), WindowEnd: at(5, 0), EventCount: 31,
		// Giờ theo múi +07 và có phần lẻ: câu viết UTC, tới giây.
		FirstEventTime: at(1, 0).In(time.FixedZone("+07", 7*3600)), LastEventTime: at(1, 20).Add(999 * time.Millisecond),
		SourceIDs: []string{"bastion"},
	}
	head := `Luật "Dò mật khẩu SSH" (bản 1) thấy 31 sự kiện có `
	tail := `, từ 2026-12-24T09:01:00Z tới 2026-12-24T09:01:20Z, trong cửa sổ 2026-12-24T09:00:00Z–2026-12-24T09:05:00Z, ` +
		`từ nguồn bastion. Điều kiện của luật: class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10`
	tests := []struct {
		name   string
		entity []ids.EntityField
		want   string // phần giữa head và tail
	}{
		{"địa chỉ IPv4", []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}}, `src_endpoint.ip = 45.9.1.2`},
		{"địa chỉ IPv6", []ids.EntityField{{Name: "src_endpoint.ip", Value: "2001:db8::1"}}, `src_endpoint.ip = 2001:db8::1`},
		{"số", []ids.EntityField{{Name: "dst_endpoint.port", Value: "22"}}, `dst_endpoint.port = 22`},
		{"chữ", []ids.EntityField{{Name: "user.name", Value: "root"}}, `user.name = "root"`},
		{"rỗng", []ids.EntityField{{Name: "user.name", Value: ""}}, `user.name = ""`},
		{
			"mã điều khiển terminal",
			[]ids.EntityField{{Name: "user.name", Value: "a\x1b[2J\r\n\u202eb\""}},
			`user.name = "a\x1b[2J\r\n\u202eb\""`,
		},
		{
			// netip nhận phần sau % là gì cũng được: không kiểm zone thì mã điều khiển đi theo "địa chỉ".
			"IPv6 có zone mang mã điều khiển",
			[]ids.EntityField{{Name: "src_endpoint.ip", Value: "fe80::1%\x1b[2J"}},
			`src_endpoint.ip = "fe80::1%\x1b[2J"`,
		},
		{
			"hai thực thể",
			[]ids.EntityField{{Name: "user.name", Value: "root"}, {Name: "src_endpoint.ip", Value: "45.9.1.2"}},
			`user.name = "root" và src_endpoint.ip = 45.9.1.2`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := base
			a.Entity = tt.entity
			if got, want := a.Reason(), head+tt.want+tail; got != want {
				t.Errorf("Reason:\n %s\nmuốn:\n %s", got, want)
			}
		})
	}
}

// Cảnh báo đã nhập thêm cửa sổ thì câu nói bao nhiêu, ngay sau cửa sổ tạo ra nó.
func TestReason_MergedWindows(t *testing.T) {
	t.Parallel()
	a := alert.Alert{
		RuleName: "r", RuleVersion: 1, RuleQuery: "q", EventCount: 52, SourceIDs: []string{"a"}, MergedWindows: 3,
	}
	const want = "trong cửa sổ 0001-01-01T00:00:00Z–0001-01-01T00:00:00Z và 3 cửa sổ khác cũng khớp, từ nguồn a."
	if got := a.Reason(); !strings.Contains(got, want) {
		t.Errorf("Reason: %s", got)
	}
}

// Nhiều nguồn được kể hết; câu truy vấn viết nhiều dòng trong tệp luật vẫn cho một câu một dòng.
func TestReason_OneLine(t *testing.T) {
	t.Parallel()
	a := alert.Alert{
		RuleName: "r\nx", RuleVersion: 2, RuleQuery: "class_uid=3002\r\n| stats count() by user.name\n",
		Entity: []ids.EntityField{{Name: "user.name", Value: "u"}}, EventCount: 1, SourceIDs: []string{"a", "b"},
	}
	want := `Luật "r\nx" (bản 2) thấy 1 sự kiện có user.name = "u", từ 0001-01-01T00:00:00Z tới 0001-01-01T00:00:00Z, ` +
		`trong cửa sổ 0001-01-01T00:00:00Z–0001-01-01T00:00:00Z, từ nguồn a, b. ` +
		`Điều kiện của luật: class_uid=3002 | stats count() by user.name`
	if got := a.Reason(); got != want {
		t.Errorf("Reason:\n %s\nmuốn:\n %s", got, want)
	}
}

// TestReason_ShowsOffset: câu trên web in cả bốn mốc theo múi giờ của bản cài, mốc nào cũng kèm độ lệch; câu của REST
// (Reason) vẫn UTC.
func TestReason_ShowsOffset(t *testing.T) {
	t.Parallel()
	at := func(m int) time.Time { return time.Date(2026, 12, 28, 2, m, 0, 0, time.UTC) }
	a := alert.Alert{
		RuleName: "r", RuleVersion: 1, RuleQuery: "q", EventCount: 2, SourceIDs: []string{"a"},
		Entity:         []ids.EntityField{{Name: "user.name", Value: "u"}},
		FirstEventTime: at(6), LastEventTime: at(7), WindowStart: at(5), WindowEnd: at(10),
	}
	for name, tt := range map[string]struct {
		loc  *time.Location
		want string
	}{
		"+07": {time.FixedZone("x", 7*3600), "từ 28/12 09:06 +07:00 tới 28/12 09:07 +07:00, trong cửa sổ 28/12 09:05 +07:00–28/12 09:10 +07:00,"},
		"UTC": {time.UTC, "từ 28/12 02:06 +00:00 tới 28/12 02:07 +00:00, trong cửa sổ 28/12 02:05 +00:00–28/12 02:10 +00:00,"},
	} {
		if got := a.ReasonIn(tt.loc); !strings.Contains(got, tt.want) {
			t.Errorf("%s: ReasonIn = %s\nmuốn có %s", name, got, tt.want)
		}
	}
	if got := a.Reason(); !strings.Contains(got, "từ 2026-12-28T02:06:00Z tới 2026-12-28T02:07:00Z") {
		t.Errorf("Reason = %s", got)
	}
}

// Log tới muộn làm cửa sổ hết "ít": câu vẫn giữ số lúc kêu và nói thêm số tính lại.
func TestReason_Recount_TD16(t *testing.T) {
	t.Parallel()
	a := alert.Alert{RuleName: "Ít đăng nhập", SourceIDs: []string{"bastion"}, EventCount: 2}
	if got := a.Reason(); strings.Contains(got, "tính lại") {
		t.Errorf("chưa có số tính lại mà câu đã nói: %s", got)
	}
	a.Recount = 12
	got := a.Reason()
	if want := "từ nguồn bastion. Log tới muộn: cửa sổ đầu tính lại ra 12 sự kiện, không còn khớp. Điều kiện"; !strings.Contains(got, want) {
		t.Errorf("Reason = %s", got)
	}
	if !strings.Contains(got, "thấy 2 sự kiện") {
		t.Errorf("số lúc kêu bị đổi: %s", got)
	}
}

// TestReason_Backmatch: cảnh báo phát hiện muộn không nói "trong cửa sổ": cửa sổ của nó là quãng từ lúc danh sách đổi
// tới lúc dò, không chứa sự kiện nào của nó (ADR-0062). Câu nói đúng nó đến từ đâu.
func TestReason_Backmatch(t *testing.T) {
	t.Parallel()
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	a := alert.Alert{
		RuleName: "r", RuleVersion: 1, RuleQuery: "q", EventCount: 3, SourceIDs: []string{"a"}, RunKind: alert.RunBackmatch,
		WindowStart: at(31, 2), WindowEnd: at(31, 3), FirstEventTime: at(28, 9), LastEventTime: at(28, 9),
	}
	got := a.Reason()
	want := "phát hiện muộn khi dò lại log đã lưu theo danh sách cập nhật lúc 2026-12-31T02:00:00Z, từ nguồn a."
	if !strings.Contains(got, want) || strings.Contains(got, "trong cửa sổ") {
		t.Errorf("Reason: %s", got)
	}
}
