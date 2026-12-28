//go:build integration

package e2e_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestE2E_HealthWithStoreCut: cắt đường tới ClickHouse của cả bản cài thì trang /health vẫn lên, và khi việc đo đĩa hỏi
// kho hỏng thì trang nói kho không trả lời. Trang chẩn đoán phụ thuộc thứ nó chẩn đoán sẽ chết đúng ở bài này.
func TestE2E_HealthWithStoreCut(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	dialer := testkit.NewDialer(t)
	run := in.start(t, app.WithClickHouseDial(dialer.Dial))
	t.Cleanup(dialer.Restore) // chạy trước lúc tắt tiến trình: tắt khi đường còn cắt thì chờ hết hạn từng lệnh

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	// wait chờ việc disk-check thoả điều kiện where.
	wait := func(where string) {
		for {
			var n int
			err := db.QueryRow(ctx, "SELECT count(*) FROM siem.job_state WHERE job = 'disk-check' AND "+where).Scan(&n)
			if err != nil {
				t.Fatalf("chờ disk-check %s: %v", where, err)
			}
			if n == 1 {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	wait("last_ok_at IS NOT NULL AND last_error IS NULL")

	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := "http://" + run.api
	// do gửi một yêu cầu và trả mã, cookie và thân.
	do := func(method, path string, form url.Values, cookies []*http.Cookie) (int, []*http.Cookie, string) {
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Cookies(), string(body)
	}
	status, session, body := do(http.MethodPost, "/login", url.Values{"login": {"truc-1"}, "password": {"mat khau du dai cho bai"}}, nil)
	if status != http.StatusSeeOther || len(session) == 0 {
		t.Fatalf("đăng nhập = %d %s", status, body)
	}
	// health đọc trang /health và đòi nó có mảnh want.
	health := func(want string) {
		status, _, body := do(http.MethodGet, "/health", nil, session)
		if status != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("/health = %d, muốn có %q:\n%s", status, want, body)
		}
	}
	health("<dt>Kho sự kiện</dt><dd>Đang trả lời")

	dialer.Cut()
	if _, err := db.Exec(ctx, "UPDATE siem.job_state SET next_run_at = now() WHERE job = 'disk-check'"); err != nil {
		t.Fatal(err)
	}
	wait("last_error IS NOT NULL")
	health("<dt>Kho sự kiện</dt><dd><strong>KHÔNG TRẢ LỜI")
}
