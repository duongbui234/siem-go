//go:build integration

package siemctl_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestSmoke_SetupAndStatus: setup tạo nguồn smoke cùng một token, chạy lại thì thêm một token mà không đổi nguồn. Tên đó vẫn không tạo được bằng `source create`, còn audit và findings thì PostgreSQL vẫn cấm. status đọc được trước và sau khi có số đo.
func TestSmoke_SetupAndStatus(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)

	if out, stderr, err := ctl(t, env, "smoke", "status"); err != nil || !strings.Contains(out, "siemctl smoke setup") {
		t.Errorf("chưa cài: %q, %v\n%s", out, err, stderr)
	}
	first, stderr, err := ctl(t, env, "smoke", "setup")
	if err != nil || !strings.HasPrefix(first, "sgo_") || strings.Count(first, "\n") != 1 {
		t.Fatalf("smoke setup in %d byte, %v; muốn đúng một dòng token\n%s", len(first), err, stderr)
	}
	if strings.Contains(stderr, strings.TrimSpace(first)) || !strings.Contains(stderr, "SIEM_PROBE_TOKEN") {
		t.Errorf("stderr phải nói việc phải làm tiếp và không in token:\n%s", stderr)
	}
	second, stderr, err := ctl(t, env, "smoke", "setup")
	if err != nil || second == first {
		t.Fatalf("smoke setup lần hai: %v\n%s", err, stderr)
	}
	sources, _, err := ctl(t, env, "source", "list")
	if err != nil || strings.Count(sources, "smoke") != 1 || !strings.Contains(sources, "syslog5424") {
		t.Errorf("source list: %v\n%s", err, sources)
	}
	tokens, _, err := ctl(t, env, "token", "list")
	if err != nil || strings.Count(tokens, "smoke") != 2 {
		t.Errorf("token list: %v\n%s", err, tokens)
	}
	for _, name := range []string{"smoke", "audit", "findings"} {
		if _, _, err := ctl(t, env, "source", "create", name, "-parser", "sshd"); siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("source create %s: %v, muốn mã 2", name, err)
		}
	}

	if _, err := connectPostgres(t, pg).Exec(t.Context(), "INSERT INTO siem.probe_buckets (bucket, sent, refused, late) VALUES (now(), 8, 2, 3)"); err != nil {
		t.Fatal(err)
	}
	out, _, err := ctl(t, env, "smoke", "status")
	if err != nil || !strings.Contains(out, "nhận: 75,00%") || !strings.Contains(out, "60 giây: 50,00%") {
		t.Errorf("smoke status: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"smoke"}, {"smoke", "run"}, {"smoke", "setup", "thua"}} {
		if _, _, err := ctl(t, env, args...); siemctl.ExitCode(err) != 2 {
			t.Errorf("siemctl %v: %v, muốn mã 2", args, err)
		}
	}
}
