package app_test

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/app"
)

// TestRun_SecretsFromFiles_T11: bí mật đặt bằng tệp tới được cấu hình của target như khi đặt bằng biến
// môi trường, và cũng không vào log.
func TestRun_SecretsFromFiles_T11(t *testing.T) {
	t.Parallel()
	token := strings.Repeat("ab", 20) // giá trị giả, lặp để không giống token thật
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SIEM_API_TOKEN"), []byte(token+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	svc := newFakeService()
	close(svc.ready)
	close(svc.release)
	var got string
	api := app.Target{Name: "api", New: func(_ context.Context, d app.Deps) (app.Service, error) {
		got = d.Config.API.Token.Reveal()
		cancel() // đã đọc được thứ cần: tắt ngay
		return svc, nil
	}}
	logs := &logBuffer{}
	err := app.Run(ctx, []string{"-target=api"}, append(withInstall(), "SIEM_SECRETS_DIR="+dir), logs,
		app.WithTargets(api), app.WithListen(func(string) (net.Listener, error) { return newPipeListener(), nil }))
	if err != nil {
		t.Fatalf("Run = %v, muốn nil", err)
	}
	if got != token {
		t.Errorf("api.token = %q, muốn giá trị trong tệp", got)
	}
	for _, line := range logs.lines() {
		if strings.Contains(line, token) {
			t.Errorf("token vào log: %s", line)
		}
	}
}

// TestRun_BadSecretsDirIsUsageError: thư mục bí mật không đọc được thì mã 2, trước khi tạo target nào.
func TestRun_BadSecretsDirIsUsageError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := app.Run(ctx, []string{"-target=api"}, append(withInstall(), "SIEM_SECRETS_DIR=/khong/co"), io.Discard,
		app.WithTargets(app.Target{Name: "api", New: func(context.Context, app.Deps) (app.Service, error) {
			t.Error("target được tạo dù không đọc được bí mật")
			cancel() // không tắt thì bài treo thay vì đỏ
			svc := newFakeService()
			close(svc.release)
			return svc, nil
		}}),
		app.WithListen(func(string) (net.Listener, error) { return newPipeListener(), nil }))
	if app.ExitCode(err) != 2 || !strings.Contains(err.Error(), "SIEM_SECRETS_DIR") {
		t.Errorf("Run = %v (mã %d), muốn mã 2 và nêu SIEM_SECRETS_DIR", err, app.ExitCode(err))
	}
}
