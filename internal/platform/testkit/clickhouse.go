package testkit

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

// ClickHouse ở testkit đi qua giao diện HTTP bằng net/http, không qua clickhouse-go: chỉ cây
// internal/storage/chquery được import driver (depguard F-02), kể cả testkit.

const (
	defaultClickHouseAddr = "localhost:19001"
	defaultClickHouseHTTP = "http://localhost:8124"
	// Tài khoản quản trị của lab, mật khẩu công khai (config/known-public-secrets.txt).
	defaultClickHouseUser     = "siem_lab"
	defaultClickHousePassword = "lab-only-clickhouse" //nolint:gosec // G101: mật khẩu lab công khai, không phải bí mật
)

// ClickHouseAddr trả địa chỉ native (host:port) của ClickHouse lab, cho clickhouse-go.
func ClickHouseAddr() []string {
	return strings.Split(envOr("SIEM_TEST_CLICKHOUSE_ADDR", defaultClickHouseAddr), ",")
}

// ClickHouseAdmin trả tài khoản quản trị của lab, dùng để chạy migration trong test.
func ClickHouseAdmin() (user string, password logging.Secret) {
	return envOr("SIEM_TEST_CLICKHOUSE_USER", defaultClickHouseUser),
		logging.Secret(envOr("SIEM_TEST_CLICKHOUSE_PASSWORD", defaultClickHousePassword))
}

// ClickHouseExec chạy một lệnh SQL bằng tài khoản quản trị qua HTTP và trả thân phản hồi
// (định dạng TabSeparated). Lỗi thì t.Fatalf.
func ClickHouseExec(t testing.TB, sql string) string {
	t.Helper()
	out, err := clickHouseHTTP(sql)
	if err != nil {
		t.Fatalf("testkit.ClickHouseExec: %v (%s)", err, labHint)
	}
	return out
}

// ClickHouseDatabase trả tên database ngẫu nhiên cho một test; database chưa được tạo, để test
// migration thấy đúng một database rỗng. Khi test xong, testkit gỡ row policy và quyền trên
// database đó rồi xoá nó: ClickHouse không tự gỡ hai thứ này khi DROP DATABASE (thử trên 26.8,
// 13/12/2026), nên bỏ qua thì tài khoản dùng chung của lab tích quyền rác sau mỗi lần chạy.
func ClickHouseDatabase(t testing.TB) string {
	t.Helper()
	name := Name(t, "test")
	t.Cleanup(func() { dropClickHouseDatabase(t, name) })
	return name
}

// ClickHouseUser tạo tài khoản ClickHouse tên ngẫu nhiên, không settings profile, không row
// policy, rồi xoá khi test xong. Test T-15 dùng nó: tài khoản mới chưa có policy phải thấy 0 dòng.
func ClickHouseUser(t testing.TB, password string) string {
	t.Helper()
	name := Name(t, "test")
	// Tên do Name sinh (chữ thường, số, gạch dưới); mật khẩu do test đặt, escape dấu nháy cho chắc.
	ClickHouseExec(t, "CREATE USER "+name+" IDENTIFIED WITH plaintext_password BY '"+escapeCH(password)+"'")
	t.Cleanup(func() {
		if _, err := clickHouseHTTP("DROP USER IF EXISTS " + name); err != nil {
			t.Logf("testkit.ClickHouseUser: xoá %s: %v", name, err)
		}
	})
	return name
}

func dropClickHouseDatabase(t testing.TB, name string) {
	t.Helper()
	q := "SELECT short_name, table FROM system.row_policies WHERE database = '" + name + "' FORMAT TabSeparatedRaw"
	policies, err := clickHouseHTTP(q)
	if err != nil {
		t.Logf("testkit.ClickHouseDatabase: liệt kê row policy của %s: %v", name, err)
	}
	for _, line := range nonEmptyLines(policies) {
		f := strings.Split(line, "\t")
		if _, err := clickHouseHTTP("DROP ROW POLICY IF EXISTS " + f[0] + " ON " + name + "." + f[1]); err != nil {
			t.Logf("testkit.ClickHouseDatabase: xoá row policy %s: %v", f[0], err)
		}
	}
	q = "SELECT user_name, access_type, table FROM system.grants WHERE database = '" + name +
		"' AND user_name IS NOT NULL FORMAT TabSeparatedRaw"
	grants, err := clickHouseHTTP(q)
	if err != nil {
		t.Logf("testkit.ClickHouseDatabase: liệt kê quyền trên %s: %v", name, err)
	}
	for _, line := range nonEmptyLines(grants) {
		f := strings.Split(line, "\t")
		on := name + ".*"
		if f[2] != `\N` && f[2] != "" {
			on = name + "." + f[2]
		}
		if _, err := clickHouseHTTP("REVOKE " + f[1] + " ON " + on + " FROM " + f[0]); err != nil {
			t.Logf("testkit.ClickHouseDatabase: gỡ quyền %s của %s: %v", f[1], f[0], err)
		}
	}
	if _, err := clickHouseHTTP("DROP DATABASE IF EXISTS " + name + " SYNC"); err != nil {
		t.Logf("testkit.ClickHouseDatabase: xoá %s: %v", name, err)
	}
}

func clickHouseHTTP(sql string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, envOr("SIEM_TEST_CLICKHOUSE_HTTP", defaultClickHouseHTTP), bytes.NewBufferString(sql))
	if err != nil {
		return "", err
	}
	user, pw := ClickHouseAdmin()
	req.Header.Set("X-ClickHouse-User", user)
	req.Header.Set("X-ClickHouse-Key", pw.Reveal())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", &httpError{status: resp.Status, body: strings.TrimSpace(string(body))}
	}
	return string(body), nil
}

type httpError struct{ status, body string }

func (e *httpError) Error() string { return "clickhouse http " + e.status + ": " + e.body }

func nonEmptyLines(s string) []string {
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func escapeCH(s string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s)
}
