package siemctl

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/retention"
)

// TestRetention_BadArgs: dùng sai thì mã 2 và chưa nối đâu cả (không ca nào có DSN), kể cả số ngày dưới
// 7: người vận hành không phải gõ lại một con số rồi mới biết nó bị từ chối.
func TestRetention_BadArgs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, args, want string
	}{
		{"không có lệnh con", "retention", "usage:"},
		{"lệnh con lạ", "retention xoá", "usage:"},
		{"thiếu số ngày", "retention set 0", "needs a class and a number of days"},
		{"lớp không phải số", "retention set abc 30", `invalid class "abc"`},
		{"số ngày có đơn vị", "retention set 0 30d", `invalid number of days "30d"`},
		{"lớp quá 7", "retention set 8 30", "storage class not declared: 8, want 0 to 7"},
		{"dưới 7 ngày", "retention set 0 6", "bad retention: 6 days, want 7 to 10000"},
		{"dưới 7 ngày dù đã xác nhận", "retention set 0 1 -confirm 1", "bad retention: 1 days"},
		{"quá dài", "retention set 0 10001", "bad retention: 10001 days"},
		{"xác nhận khác số ngày", "retention set 0 30 -confirm 3", "-confirm 3 does not match 30 days"},
		{"đối số thừa", "retention set 0 30 40", `unexpected argument "40"`},
		{"show có đối số thừa", "retention show 0", `unexpected argument "0"`},
		{"show thiếu kho", "retention show", "SIEM_CLICKHOUSE_ADDR, SIEM_PASSWORD_SIEM_READER"},
		{"set thiếu DSN", "retention set 0 30", "SIEM_POSTGRES_ADMIN_DSN"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			err := Run(t.Context(), strings.Fields(tt.args), nil, Stdin{}, &out, &errOut)
			if ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("mã %d, lỗi = %v; muốn mã 2 chứa %q", ExitCode(err), err, tt.want)
			}
		})
	}
}

// TestPrintRetention: bảng có mọi lớp đã khai và mọi lớp có log, kể cả lớp có log mà chưa khai; mỗi chỗ
// lệch một dòng; TTL mất thì nói rõ, không in "có"; và trạng thái của việc kiểm hằng ngày.
func TestPrintRetention(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 10, 20, 0, 0, time.UTC)
	row := func(days int) retention.Row {
		return retention.Row{ReceivedAt: at, ExpiresAt: retention.Policy{RetentionDays: days}.ExpiresAt(at)}
	}
	for _, tt := range []struct {
		name     string
		declared map[int]retention.Declared
		kept     retention.Kept
		job      lease.Status
		want     string
	}{
		{
			name:     "khớp",
			declared: map[int]retention.Declared{0: {Days: 90}, 2: {Days: 7}},
			kept:     retention.Kept{TTL: retention.ExpiresTTL, Newest: map[int]retention.Row{0: row(90)}},
			job:      lease.Status{LastOK: at},
			want: `
LỚP   KHAI      LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG
0     90 ngày   90 ngày            có
2     7 ngày    chưa có log        có

Kiểm hằng ngày: lần cuối 2026-12-25T10:20:00Z, không thấy sự cố
`,
		},
		{
			name:     "lệch mọi đường",
			declared: map[int]retention.Declared{0: {Days: 30}},
			kept:     retention.Kept{Newest: map[int]retention.Row{0: row(90), 3: row(365)}},
			job:      lease.Status{LastOK: at, LastError: "network", Problems: make([]lease.Problem, 3)},
			want: `
LỚP   KHAI        LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG
0     30 ngày     90 ngày            KHÔNG CÓ
3     chưa khai   365 ngày           KHÔNG CÓ

LỆCH: bảng events không có TTL: log không bao giờ tự hết hạn
LỆCH: lớp 0 khai 30 ngày, log mới nhất giữ 90 ngày
LỆCH: lớp 3 có log mà chưa được khai
Kiểm hằng ngày: lần cuối 2026-12-25T10:20:00Z, thấy 3 sự cố; lần chạy sau đó lỗi: network
`,
		},
		{
			name: "TTL bị đổi, jobs chưa chạy bao giờ",
			kept: retention.Kept{TTL: "received_at", Newest: map[int]retention.Row{}},
			want: `
LỚP   KHAI   LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG

LỆCH: TTL của bảng events là "received_at", không phải "expires_at": log hết hạn sai ngày
Kiểm hằng ngày: chưa chạy lần nào
`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			if err := printRetention(&out, tt.declared, tt.kept, tt.job); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(strings.TrimPrefix(tt.want, "\n"), out.String()); diff != "" {
				t.Errorf("bảng (-muốn +được):\n%s", diff)
			}
		})
	}
}
