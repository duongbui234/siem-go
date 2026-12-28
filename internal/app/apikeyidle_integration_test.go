//go:build integration

package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: việc nhắc khoá API như jobs chạy nó, trên PostgreSQL của lab bằng role siem_app. Quy tắc từ chối khoá có bài ở
// gói auth.

// TestAPIKeyIdleCheck_RemindsSevenDaysBefore: người đã nối có khoá còn sống mà còn không quá bảy ngày là tới hạn vắng
// thì có một sự cố không gấp nói còn mấy ngày, đã quá hạn thì nói khoá đã ngừng, và không còn khoá thì không nhắc.
func TestAPIKeyIdleCheck_RemindsSevenDaysBefore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	store := auth.NewStore(conn)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Người đã nối, tạo từ lâu; lần vào cuối là thứ bài đổi.
	exec(`INSERT INTO siem.users (user_id, login, role_id, oidc_issuer, oidc_subject, created_at, last_login_at)
		VALUES (gen_random_uuid(), 'lan', 'analyst', 'https://id.lab.example', 'sub-lan', now() - interval '90 days', now())`)
	if _, _, err := store.CreateKey(ctx, "lan", "bot", []auth.Permission{auth.AlertsRead}, 300*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	job := apiKeyIdleCheck(auth.NewStore(sourcePool(t, admin, "siem_app")), time.Now)

	// check đặt lần vào cuối cách đây days ngày, chạy việc và so câu của sự cố; want rỗng là không có sự cố.
	check := func(step string, days int, want string) {
		t.Helper()
		exec("UPDATE siem.users SET last_login_at = now() - make_interval(days => $1) WHERE login = 'lan'", days)
		out, err := job.Run(ctx, nil)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if want == "" {
			if len(out.Problems) != 0 {
				t.Errorf("%s: %+v, muốn không nhắc", step, out.Problems)
			}
			return
		}
		if len(out.Problems) != 1 || !strings.Contains(out.Problems[0].Text, want) {
			t.Fatalf("%s: %+v, muốn câu có %q", step, out.Problems, want)
		}
		if diff := cmp.Diff(lease.Problem{Key: "apikey-idle:lan", Text: out.Problems[0].Text}, out.Problems[0]); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", step, diff)
		}
	}
	check("vắng 22 ngày", 22, "")
	check("vắng 24 ngày", 24, "sau 6 ngày")
	check("vắng 29 ngày", 29, "sau 1 ngày")
	check("vắng 31 ngày", 31, "đã ngừng")
	check("vừa vào lại", 0, "")

	if _, err := store.RevokeKey(ctx, "lan", "bot"); err != nil {
		t.Fatal(err)
	}
	check("khoá đã thu hồi", 31, "")
}
