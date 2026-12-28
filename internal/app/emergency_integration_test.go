//go:build integration

package app

import (
	"bytes"
	"context"
	"encoding/base32"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: hàm báo và việc nhắc như app nối chúng, trên PostgreSQL của lab bằng đúng role mà target chạy: siem_api cho lần
// đăng nhập, siem_app cho jobs. Luật của tài khoản khẩn cấp có bài ở gói auth.

// TestEmergencyAlarm_QueuesUrgentForEveryChannel_T62: đăng nhập bằng tài khoản khẩn cấp xếp một tin gấp cho mọi kênh
// đang bật, kể cả kênh chỉ nhận việc gấp, bằng quyền của siem_api; mỗi lần vào một tin mới; kênh đang tắt thì không.
func TestEmergencyAlarm_QueuesUrgentForEveryChannel_T62(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `INSERT INTO siem.notify_channels (id, name, kind, target, secret_sealed, urgent_only, enabled) VALUES
		(gen_random_uuid(), 'moi-tin', 'webhook', '{}', '\x00', false, true),
		(gen_random_uuid(), 'chi-gap', 'webhook', '{}', '\x00', true, true),
		(gen_random_uuid(), 'da-tat', 'webhook', '{}', '\x00', false, false)`); err != nil {
		t.Fatal(err)
	}
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewStore(conn).CreateEmergency(ctx, "khan-cap", kit, key); err != nil {
		t.Fatal(err)
	}
	pool := sourcePool(t, admin, "siem_api")
	log := slog.New(slog.DiscardHandler)
	authn := auth.NewAuthenticator(pool, audit.NewFolder(audit.Writer(pool), log), key, EmergencyAlarm(log))

	from := auth.Origin{ClientIP: netip.MustParseAddr("203.0.113.9"), RequestID: "req-1"}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(kit.TOTPKey.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		in, err := authn.Login(ctx, "khan-cap", kit.Password, "", from)
		if err != nil {
			t.Fatal(err)
		}
		code := kit.RecoveryCodes[i]
		if i == 0 {
			code = logging.Secret(auth.TOTPCode(secret, time.Now()))
		}
		if _, err := authn.CompleteLogin(ctx, in.Pending, code, from); err != nil {
			t.Fatalf("lần %d: %v", i, err)
		}
	}

	rows, err := conn.Query(ctx, `SELECT c.name, o.kind, o.payload->>'key', (o.payload->>'urgent')::boolean, o.payload->>'why', o.payload->>'text'
		FROM siem.outbox o JOIN siem.notify_channels c ON c.id = o.channel_id ORDER BY c.name, o.created_at`)
	if err != nil {
		t.Fatal(err)
	}
	var (
		channel, kind, issue, why, text string
		urgent                          bool
		got                             []string
	)
	if _, err := pgx.ForEachRow(rows, []any{&channel, &kind, &issue, &urgent, &why, &text}, func() error {
		got = append(got, channel)
		if kind != "issue" || issue != "emergency-login:khan-cap" || !urgent || why != "event" {
			t.Errorf("tin cho %s: %s %s urgent=%v why=%s", channel, kind, issue, urgent, why)
		}
		if !strings.Contains(text, "khan-cap") || !strings.Contains(text, "203.0.113.9") {
			t.Errorf("tin không nói ai và từ đâu: %q", text)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"chi-gap", "chi-gap", "moi-tin", "moi-tin"}; !slices.Equal(got, want) {
		t.Errorf("kênh nhận = %q, muốn %q", got, want)
	}
}

// TestEmergencyCheck_RemindsAfter90Days: việc nhắc của jobs, đọc bằng siem_app, im khi tài khoản khẩn cấp vừa tạo, mở
// một sự cố không gấp sau 90 ngày không ai vào, và im lại khi tài khoản bị khoá. Đồng hồ giả.
func TestEmergencyCheck_RemindsAfter90Days(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(conn)
	if _, err := store.CreateEmergency(ctx, "khan-cap", kit, key); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	now := start
	job := emergencyCheck(auth.NewStore(sourcePool(t, admin, "siem_app")), false, func() time.Time { return now })
	for _, tt := range []struct {
		name  string
		after time.Duration
		want  []string
	}{
		{"vừa tạo", 0, nil},
		{"89 ngày", 89 * 24 * time.Hour, nil},
		{"91 ngày", 91 * 24 * time.Hour, []string{"emergency-untried:khan-cap"}},
	} {
		now = start.Add(tt.after)
		out, err := job.Run(ctx, nil)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var keys []string
		for _, p := range out.Problems {
			keys = append(keys, p.Key)
			if p.Urgent || !strings.Contains(p.Text, "khan-cap") {
				t.Errorf("%s: sự cố %+v", tt.name, p)
			}
		}
		if !slices.Equal(keys, tt.want) {
			t.Errorf("%s: %q, muốn %q", tt.name, keys, tt.want)
		}
	}
	if _, err := store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Fatal(err)
	}
	if out, err := job.Run(ctx, nil); err != nil || len(out.Problems) != 0 {
		t.Errorf("tài khoản bị khoá: %+v, %v", out.Problems, err)
	}
}

// TestEmergencyCheck_MissingWithOIDC: bản cài đăng nhập qua nhà cung cấp mà không có tài khoản khẩn cấp đang bật là một
// sự cố gấp, đóng khi tạo tài khoản, mở lại khi nó bị khoá. Không bật OIDC thì không có chuyện đó. Kèm lời nhắc lúc api
// khởi động, hỏi cùng câu bằng siem_api.
func TestEmergencyCheck_MissingWithOIDC(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(conn)
	jobs := auth.NewStore(sourcePool(t, admin, "siem_app"))
	api := auth.NewStore(sourcePool(t, admin, "siem_api"))

	// check chạy việc nền với oidc và lời nhắc của api, rồi so với missing: có phải đang thiếu tài khoản khẩn cấp không.
	check := func(step string, missing bool) {
		t.Helper()
		out, err := emergencyCheck(jobs, true, time.Now).Run(ctx, nil)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		found := slices.ContainsFunc(out.Problems, func(p lease.Problem) bool { return p.Key == "emergency-missing" && p.Urgent })
		if found != missing || len(out.Problems) > 1 {
			t.Errorf("%s: %+v, muốn thiếu = %v", step, out.Problems, missing)
		}
		if off, err := emergencyCheck(jobs, false, time.Now).Run(ctx, nil); err != nil || len(off.Problems) != 0 {
			t.Errorf("%s, không bật OIDC: %+v, %v", step, off.Problems, err)
		}
		var logs bytes.Buffer
		warnNoEmergency(ctx, api, slog.New(slog.NewTextHandler(&logs, nil)))
		if got := strings.Contains(logs.String(), "no enabled emergency account"); got != missing || (!missing && logs.Len() != 0) {
			t.Errorf("%s: api ghi %q", step, logs.String())
		}
	}

	check("chưa tạo", true)
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateEmergency(ctx, "khan-cap", kit, key); err != nil {
		t.Fatal(err)
	}
	check("vừa tạo", false)
	if _, err := store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Fatal(err)
	}
	check("bị khoá", true)
}
