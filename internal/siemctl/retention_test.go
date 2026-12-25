package siemctl

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/retention"
	"github.com/duongbui234/siem-go/internal/storage"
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

// TestPrintRetention: bảng có mọi lớp đã khai và mọi lớp có log, kể cả lớp có log mà chưa khai; TTL mất
// hay bị đổi thì nói rõ, không in "có".
func TestPrintRetention(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 10, 20, 0, 0, time.UTC)
	kept := func(ttl string) storage.Kept {
		row := func(days int) storage.NewestRow {
			return storage.NewestRow{ReceivedAt: at, ExpiresAt: retention.Policy{RetentionDays: days}.ExpiresAt(at)}
		}
		return storage.Kept{TTL: ttl, Newest: map[int]storage.NewestRow{0: row(90), 3: row(365)}}
	}
	for ttl, want := range map[string]string{
		storage.ExpiresTTL:               "có",
		"":                               "KHÔNG CÓ",
		"received_at + toIntervalDay(3)": "KHÁC: received_at + toIntervalDay(3)",
	} {
		var out bytes.Buffer
		if err := printRetention(&out, map[int]int{0: 30, 2: 7}, kept(ttl)); err != nil {
			t.Fatal(err)
		}
		wantTable := "LỚP   KHAI        LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG\n" +
			"0     30 ngày     90 ngày            " + want + "\n" +
			"2     7 ngày      chưa có log        " + want + "\n" +
			"3     chưa khai   365 ngày           " + want + "\n"
		if diff := cmp.Diff(wantTable, out.String()); diff != "" {
			t.Errorf("TTL %q (-muốn +được):\n%s", ttl, diff)
		}
	}
}
