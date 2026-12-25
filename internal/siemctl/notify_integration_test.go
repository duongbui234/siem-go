//go:build integration

package siemctl_test

import (
	"context"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestNotify_Commands: khai một kênh, xem, sửa, cho thử lại và bỏ tin chờ. Mật khẩu vào bằng ô không hiện chữ hay stdin, không bao giờ hiện ra, và nằm trong PostgreSQL ở dạng đã khoá. Khoá bản cài nhầm thì từ chối trước khi hỏi mật khẩu.
func TestNotify_Commands(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	conn := connectPostgres(t, pg)
	raw := secretbox.NewKey()
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := install.BindKey(t.Context(), conn, identity.ID, key); err != nil {
		t.Fatal(err)
	}
	env := append(sourceEnv(pg), "SIEM_INSTALL_KEY="+raw.Reveal())
	asked := 0
	hidden := siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) { asked++; return "mat-khau-thu", nil }}
	add := []string{"notify", "add", "mail", "-kind", "email", "-target", "nhan@vi-du.test", "-server", "smtp.vi-du.test:587"}
	run := func(in siemctl.Stdin, code int, args ...string) (stdout, stderr string) {
		t.Helper()
		out, errOut, err := ctlWith(t, in, env, args...)
		if siemctl.ExitCode(err) != code {
			t.Fatalf("siemctl %v: %v, muốn mã %d\n%s", args, err, code, errOut)
		}
		if all := out + errOut + errText(err); strings.Contains(all, "mat-khau") || strings.Contains(all, raw.Reveal()) {
			t.Errorf("siemctl %v để lộ bí mật:\n%s", args, all)
		}
		return out, errOut + errText(err)
	}

	if out, _ := run(siemctl.Stdin{}, 0, "notify", "list"); !strings.Contains(out, "không ai được báo") {
		t.Errorf("chưa có kênh nào:\n%s", out)
	}
	for _, args := range [][]string{
		{"notify"},
		{"notify", "add"},
		{"notify", "add", "mail"},
		{"notify", "add", "mail", "-kind", "telegram", "-target", "x", "-server", "y:1"},
		{"notify", "add", "mail", "-kind", "email", "-target", "a@b.test,c@d.test", "-server", "x:587"},
		{"notify", "add", "mail", "-kind", "email", "-target", "a@b.test", "-server", "x"},
		{"notify", "update", "mail"},
		{"notify", "list", "thua"},
		{"notify", "gui"},
	} {
		run(hidden, 2, args...)
	}
	if asked != 0 {
		t.Errorf("dòng lệnh sai mà đã hỏi mật khẩu %d lần", asked)
	}
	run(siemctl.Stdin{}, 2, add...) // không có ai để hỏi

	wrong := append(sourceEnv(pg), "SIEM_INSTALL_KEY="+secretbox.NewKey().Reveal())
	if _, _, err := ctlWith(t, hidden, wrong, add...); err == nil || !strings.Contains(err.Error(), "not the key of this install") || asked != 0 {
		t.Errorf("khoá nhầm: %v, đã hỏi mật khẩu %d lần", err, asked)
	}

	run(hidden, 0, add...)
	if _, said := run(hidden, 1, add...); !strings.Contains(said, "already exists") {
		t.Errorf("khai lần hai: %s", said)
	}
	run(hidden, 2, "notify", "add", "Mail", "-kind", "email", "-target", "a@b.test", "-server", "x:587")
	run(hidden, 2, "notify", "add", "khac", "-kind", "email", "-target", "a@b.test", "-server", "x:587", "-min-severity", "6")
	out, _ := run(siemctl.Stdin{}, 0, "notify", "list")
	if !strings.Contains(out, "smtp://nhan%40vi-du.test@smtp.vi-du.test:587/nhan@vi-du.test") || !strings.Contains(out, "chưa thử") || !strings.Contains(out, "mọi sự cố") {
		t.Errorf("notify list:\n%s", out)
	}

	// Chỉ đổi mức thì không hỏi gì; đổi đích thì hỏi lại, lần này qua stdin.
	before := asked
	run(hidden, 0, "notify", "update", "mail", "-min-severity", "4", "-urgent-only")
	if asked != before {
		t.Error("đổi mức mà hỏi mật khẩu")
	}
	run(siemctl.Stdin{}, 2, "notify", "update", "mail", "-target", "khac@vi-du.test")
	run(siemctl.Stdin{Reader: strings.NewReader("mat-khau-hai\n")}, 0, "notify", "update", "mail", "-target", "khac@vi-du.test")
	out, _ = run(siemctl.Stdin{}, 0, "notify", "list")
	if !strings.Contains(out, "/khac@vi-du.test") || !strings.Contains(out, "từ mức 4, sự cố gấp") {
		t.Errorf("sau khi sửa:\n%s", out)
	}
	var sealed []byte
	if err := conn.QueryRow(t.Context(), "SELECT secret_sealed FROM siem.notify_channels").Scan(&sealed); err != nil || len(sealed) == 0 || strings.Contains(string(sealed), "mat-khau") {
		t.Errorf("bí mật trong PostgreSQL: %d byte, %v", len(sealed), err)
	}

	if _, err := conn.Exec(t.Context(), "INSERT INTO siem.outbox (channel_id, kind, ref_id, payload, created_at) SELECT id, 'issue', g::text, '{}', now() - interval '3 hours' FROM siem.notify_channels, generate_series(1, 3) g"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(siemctl.Stdin{}, 0, "notify", "list"); !strings.Contains(out, "3, từ 3 giờ trước") {
		t.Errorf("còn nợ ba tin:\n%s", out)
	}
	if _, said := run(siemctl.Stdin{}, 0, "notify", "retry", "mail"); !strings.HasPrefix(said, "3 ") {
		t.Errorf("retry: %s", said)
	}
	if _, said := run(siemctl.Stdin{}, 0, "notify", "drop", "mail"); !strings.HasPrefix(said, "3 ") {
		t.Errorf("drop: %s", said)
	}
	run(siemctl.Stdin{}, 1, "notify", "drop", "khong-co")
	run(hidden, 0, "notify", "update", "mail", "-enabled=false")
	if out, _ := run(siemctl.Stdin{}, 0, "notify", "list"); !strings.Contains(out, "đã tắt") {
		t.Errorf("sau khi tắt:\n%s", out)
	}
	run(siemctl.Stdin{}, 1, "notify", "test", "mail")
}

// errText là câu của err, rỗng khi nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
