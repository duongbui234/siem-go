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
		{"notify", "add", "mail", "-kind", "telegram", "-target", "42", "-server", "y:1"},
		{"notify", "add", "mail", "-kind", "telegram"},
		{"notify", "add", "mail", "-kind", "webhook", "-target", "http://vi-du.test/"},
		{"notify", "add", "mail", "-kind", "fax", "-target", "x"},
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

	// Teams: cả địa chỉ là bí mật nên được hỏi, không gõ trên dòng lệnh; danh sách chỉ hiện tên máy.
	run(hidden, 2, "notify", "add", "phong-truc", "-kind", "teams", "-target", "vi-du.test")
	address := siemctl.Stdin{Reader: strings.NewReader("https://vi-du.test/workflows/mat-khau-cua-luong?sig=1\n")}
	run(address, 0, "notify", "add", "phong-truc", "-kind", "teams")
	if out, _ := run(siemctl.Stdin{}, 0, "notify", "list"); !strings.Contains(out, "vi-du.test") || strings.Contains(out, "workflows") {
		t.Errorf("notify list với kênh teams:\n%s", out)
	}
	if _, said := run(hidden, 2, "notify", "update", "phong-truc", "-target", "khac.test"); !strings.Contains(said, "use -secret") {
		t.Errorf("đổi địa chỉ teams bằng -target: %s", said)
	}
	run(siemctl.Stdin{}, 0, "notify", "update", "phong-truc", "-enabled=false")
	if _, err := conn.Exec(t.Context(), "DELETE FROM siem.notify_channels WHERE name = 'phong-truc'"); err != nil {
		t.Fatal(err)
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
	if _, said := run(hidden, 0, "notify", "update", "mail", "-min-severity", "2"); !strings.Contains(said, "updated and off") || strings.Contains(said, "tried again") {
		t.Errorf("sửa một kênh đang tắt mà nói sẽ thử lại: %s", said)
	}

	// Ba kênh HTTP: bí mật sai dạng bị từ chối, và Telegram mặc định chỉ kêu cho chuyện đáng kêu.
	typed := func(secret string) siemctl.Stdin { return siemctl.Stdin{Reader: strings.NewReader(secret + "\n")} }
	run(typed("mat-khau-khong-phai-token"), 2, "notify", "add", "phone", "-kind", "telegram", "-target", "42")
	run(typed("123456789:mat-khau_cho-bai-thu-0123456789abcdef"), 0, "notify", "add", "phone", "-kind", "telegram", "-target", "42")
	run(typed("https://hooks.slack.com/services/mat-khau"), 0, "notify", "add", "phong-truc", "-kind", "slack")
	// Webhook: cả địa chỉ là bí mật, nên nó không nằm trên dòng lệnh và chỉ tên máy hiện ra. Từ script là một dòng "địa chỉ khoá", ở terminal là hai câu hỏi.
	run(typed("https://vi-du.test/mat-khau mat-khau-ky-du-dai"), 2, "notify", "add", "may-khac", "-kind", "webhook", "-target", "https://vi-du.test/hook")
	run(typed("http://vi-du.test/mat-khau mat-khau-ky-du-dai"), 2, "notify", "add", "may-khac", "-kind", "webhook")
	run(typed("https://vi-du.test/mat-khau mat-khau-ky-du-dai"), 0, "notify", "add", "may-khac", "-kind", "webhook", "-min-severity", "2")
	answers := []logging.Secret{"https://noi-khac.test/mat-khau", "mat-khau-ky-du-dai"}
	run(siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) {
		next := answers[0]
		answers = answers[1:]
		return next, nil
	}}, 0, "notify", "update", "may-khac", "-secret")
	run(typed("x"), 2, "notify", "update", "may-khac", "-target", "https://vi-du.test")

	// Tắt phone lúc nó còn nợ một tin: tin sang hai kênh kia, và lệnh nói ra con số. Khai một kênh ở trạng thái tắt thì nó tắt thật.
	if _, err := conn.Exec(t.Context(), "INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'issue', 'no', '{}' FROM siem.notify_channels WHERE name = 'phone'"); err != nil {
		t.Fatal(err)
	}
	if _, said := run(siemctl.Stdin{}, 0, "notify", "update", "phone", "-enabled=false"); !strings.Contains(said, "1 waiting messages went to the other channels") {
		t.Errorf("tắt phone: %s", said)
	}
	run(siemctl.Stdin{}, 0, "notify", "update", "phone", "-enabled")
	if _, said := run(typed("https://hooks.slack.com/services/mat-khau"), 0, "notify", "add", "de-danh", "-kind", "slack", "-enabled=false"); !strings.Contains(said, "not used") {
		t.Errorf("khai một kênh tắt sẵn: %s", said)
	}
	run(typed("x"), 2, "notify", "update", "phone", "-server", "y:1")
	out, _ = run(siemctl.Stdin{}, 0, "notify", "list")
	rows := map[string]string{}
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = strings.Join(f[1:], " ")
		}
	}
	for name, want := range map[string]string{
		"phone": "telegram 42 cảnh báo từ mức 4, sự cố gấp", "phong-truc": "slack hooks.slack.com cảnh báo từ mức 1, mọi sự cố", "may-khac": "webhook https://noi-khac.test cảnh báo từ mức 2, mọi sự cố",
	} {
		if !strings.HasPrefix(rows[name], want) {
			t.Errorf("%s: %q, muốn mở đầu bằng %q", name, rows[name], want)
		}
	}
	if !strings.HasSuffix(rows["de-danh"], "đã tắt") {
		t.Errorf("kênh khai lúc tắt: %q", rows["de-danh"])
	}
	if _, err := conn.Exec(t.Context(), "UPDATE siem.notify_channels SET failures = 3, last_error = 'http-403' WHERE name = 'phone'"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(siemctl.Stdin{}, 0, "notify", "list"); !strings.Contains(out, "ĐỎ, hỏng 3 lần liền: http-403") {
		t.Errorf("kênh đỏ:\n%s", out)
	}
}

// errText là câu của err, rỗng khi nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
