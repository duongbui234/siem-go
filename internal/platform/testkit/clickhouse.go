package testkit

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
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

// ClickHouseTry như ClickHouseExec nhưng trả lỗi, cho bài mà một lời từ chối của máy chủ là chuyện phải xử lý chứ chưa phải là hỏng.
func ClickHouseTry(sql string) error {
	_, err := clickHouseHTTP(sql)
	return err
}

// ClickHouseDatabase trả tên database ngẫu nhiên cho một test; database chưa được tạo, để test
// migration thấy đúng một database rỗng. Khi test xong, testkit gỡ quyền trên database đó rồi xoá
// nó bằng DROP … SYNC, để nhánh trong Keeper cũng mất: ClickHouse không tự gỡ quyền khi DROP
// DATABASE (thử trên 26.8, 13/12/2026), nên bỏ qua thì tài khoản dùng chung của lab tích quyền rác. Xoá không được thì
// bài đỏ. Database của lượt bị giết được lượt sau dọn (sweepStale).
func ClickHouseDatabase(t testing.TB) string {
	t.Helper()
	name := Name(t, "test")
	t.Cleanup(func() {
		if err := dropClickHouseDatabase(t, name); err != nil {
			t.Errorf("testkit.ClickHouseDatabase: xoá %s: %v", name, err)
		}
	})
	return name
}

// dropClickHouseDatabase gỡ quyền đã cấp trên database name rồi xoá nó, cho cả lúc dọn sau bài lẫn lúc dọn rác. Gỡ
// quyền không được chỉ ghi log; không xoá được database thì trả lỗi, để người gọi quyết là hỏng hay bỏ qua.
func dropClickHouseDatabase(t testing.TB, name string) error {
	t.Helper()
	q := "SELECT user_name, access_type, table FROM system.grants WHERE database = '" + name +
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
	_, err = clickHouseQuery(dropTimeout, "DROP DATABASE IF EXISTS "+name+" SYNC")
	return err
}

// ClickHouseHTTP trả địa chỉ cổng HTTP của ClickHouse lab, http://host:port.
func ClickHouseHTTP() string { return envOr("SIEM_TEST_CLICKHOUSE_HTTP", defaultClickHouseHTTP) }

// clickHouseHTTP chạy một câu bằng tài khoản quản trị qua cổng HTTP và trả thân câu trả lời, trong setupTimeout.
func clickHouseHTTP(sql string) (string, error) { return clickHouseQuery(setupTimeout, sql) }

// clickHouseQuery là clickHouseHTTP với hạn timeout riêng, cho câu chậm hơn một bước dựng thường như DROP DATABASE.
func clickHouseQuery(timeout time.Duration, sql string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ClickHouseHTTP(), bytes.NewBufferString(sql))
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
