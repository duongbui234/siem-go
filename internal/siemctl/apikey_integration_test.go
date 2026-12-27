//go:build integration

package siemctl_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run với các lệnh `apikey` trên PostgreSQL thật của lab (LLD 08 mục 3.1).

// TestAPIKeyCommands đi một vòng tạo, liệt kê, thu hồi: khoá chỉ ra stdout đúng một lần và dùng được ngay; danh sách
// không in lại nó; thu hồi hai lần thì lần sau báo không đổi; mỗi thay đổi đúng một dòng kiểm toán mang tên khoá.
func TestAPIKeyCommands(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	b.ok(t, piped("mot mat khau du dai\n"), "user create truc-1 -role analyst -password-stdin")

	out := b.ok(t, siemctl.Stdin{}, "apikey create Script-1 -user Truc-1 -perm alerts.read -perm alerts.triage -expires-in 30d")
	token := strings.TrimSuffix(out, "\n")
	if !strings.HasPrefix(token, "sgk_") || len(token) != 47 || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout phải là đúng một dòng khoá, thấy %q", out)
	}

	listed := b.ok(t, siemctl.Stdin{}, "apikey list")
	fields := strings.Fields(listed)
	if strings.Contains(listed, token) || !slices.Contains(fields, "script-1") || !slices.Contains(fields, "truc-1") ||
		!slices.Contains(fields, "alerts.read,alerts.triage") || !slices.Contains(fields, "active") || !slices.Contains(fields, "never") {
		t.Errorf("apikey list:\n%s", listed)
	}

	b.ok(t, siemctl.Stdin{}, "apikey revoke script-1 -user truc-1")
	_, said, err := b.run(t, siemctl.Stdin{}, "apikey revoke script-1 -user truc-1")
	if err != nil || !strings.Contains(said, "nothing changed") {
		t.Errorf("thu hồi lần hai = %q, %v", said, err)
	}
	if listed := b.ok(t, siemctl.Stdin{}, "apikey list -user truc-1"); !slices.Contains(strings.Fields(listed), "revoked") {
		t.Errorf("apikey list sau khi thu hồi:\n%s", listed)
	}

	rows, err := audit.List(t.Context(), b.conn, 100)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, row := range rows {
		if strings.HasPrefix(row.Action, "apikey.") {
			keys = append(keys, row.Action+" "+row.Object)
			if strings.Contains(row.Detail, token) {
				t.Errorf("khoá nằm trong kiểm toán: %s", row.Detail)
			}
		}
	}
	slices.Sort(keys)
	if want := []string{"apikey.create truc-1/script-1", "apikey.revoke truc-1/script-1"}; !slices.Equal(keys, want) {
		t.Errorf("dòng kiểm toán = %v, muốn %v", keys, want)
	}
}

// TestAPIKeyCommands_Refused: dùng sai thì mã thoát 2 và không nối tới đâu; kho từ chối thì mã 1; cả hai không ra khoá.
func TestAPIKeyCommands_Refused(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	b.ok(t, piped("mot mat khau du dai\n"), "user create xem-1 -role viewer -password-stdin")
	for name, tt := range map[string]struct {
		command string
		code    int
		says    string
	}{
		"thiếu -user":           {"apikey create k1 -perm alerts.read -expires-in 1d", 2, "-user"},
		"thiếu -perm":           {"apikey create k1 -user xem-1 -expires-in 1d", 2, "-perm"},
		"thiếu -expires-in":     {"apikey create k1 -user xem-1 -perm alerts.read", 2, "-expires-in"},
		"đơn vị lạ":             {"apikey create k1 -user xem-1 -perm alerts.read -expires-in 2w", 2, "1h to 365d"},
		"số tràn":               {"apikey create k1 -user xem-1 -perm alerts.read -expires-in 99999999999999999d", 2, "1h to 365d"},
		"quá một năm":           {"apikey create k1 -user xem-1 -perm alerts.read -expires-in 366d", 2, "1h to 365d"},
		"revoke thiếu -user":    {"apikey revoke k1", 2, "-user"},
		"lệnh lạ":               {"apikey xoa", 2, "usage"},
		"quyền chủ không có":    {"apikey create k1 -user xem-1 -perm alerts.triage -expires-in 1d", 1, "alerts.triage"},
		"không có người đó":     {"apikey create k1 -user khong-ai -perm alerts.read -expires-in 1d", 1, "khong-ai"},
		"thu hồi khoá không có": {"apikey revoke k1 -user xem-1", 1, "k1"},
	} {
		t.Run(name, func(t *testing.T) {
			out, _, err := b.run(t, siemctl.Stdin{}, tt.command)
			if siemctl.ExitCode(err) != tt.code || out != "" || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("siemctl %s = mã %d, stdout %q, lỗi %v; muốn mã %d nói %q", tt.command, siemctl.ExitCode(err), out, err, tt.code, tt.says)
			}
		})
	}
	if list, err := auth.NewStore(b.conn).Keys(t.Context(), ""); err != nil || len(list) != 0 {
		t.Errorf("Keys = %v, %v; muốn không có khoá nào", list, err)
	}
}
