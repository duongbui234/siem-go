//go:build integration

package notify

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Cleanup, Recent và các hàm quản kênh trên PostgreSQL thật, bằng đúng role mà bên gọi dùng (LLD 09 mục 3.10).

// old đưa một tin tạo cách đây days ngày vào hộp chờ của kênh channel. state là "sent", "dropped" hay "waiting".
func (p *post) old(t *testing.T, channel, kind, ref, state string, days int) {
	t.Helper()
	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload, created_at, sent_at, dropped_at)
		SELECT id, $2, $3, '{}', now() - make_interval(days => $5),
			CASE WHEN $4 = 'sent' THEN now() END, CASE WHEN $4 = 'dropped' THEN now() END
		FROM siem.notify_channels WHERE name = $1`, channel, kind, ref, state, days)
}

// TestOutbox_Cleanup_TD40: chỉ tin đã xong và quá 90 ngày mới bị xoá; tin còn phải chống gửi trùng thì giữ. Hộp thư lớn
// được xoá từng lô, không câu nào xoá quá 5.000 dòng.
func TestOutbox_Cleanup_TD40(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	if err := Add(t.Context(), p.admin, p.key, p.channel("phu"), "mat-khau-thu"); err != nil {
		t.Fatal(err)
	}
	const open, closed = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	p.exec(t, `INSERT INTO siem.health_issues (id, issue_key, origin, urgent, summary, closed_at) VALUES
		($1, 'disk-low', 'bai-thu', false, 'x', NULL), ($2, 'queue-full', 'bai-thu', false, 'x', now())`, open, closed)
	p.old(t, "mail", "issue", open+":open", "sent", 91)    // giữ: sự cố còn mở, xoá là jobs gửi lại
	p.old(t, "mail", "issue", closed+":open", "sent", 91)  // xoá
	p.old(t, "mail", "alert", "da-gui", "sent", 91)        // xoá
	p.old(t, "mail", "alert", "da-bo", "dropped", 91)      // xoá
	p.old(t, "mail", "test", "thu", "sent", 91)            // xoá
	p.old(t, "mail", "alert", "con-cho", "waiting", 91)    // giữ: chưa đi
	p.old(t, "mail", "alert", "kenh-kia-no", "sent", 91)   // giữ: kênh phu còn nợ cùng chuyện
	p.old(t, "phu", "alert", "kenh-kia-no", "waiting", 91) // giữ
	p.old(t, "mail", "alert", "con-moi", "sent", 89)       // giữ: chưa đủ tuổi
	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload, created_at, sent_at)
		SELECT id, 'alert', 'cu-' || n, '{}', now() - interval '100 days', now()
		FROM siem.notify_channels, generate_series(1, 12000) AS n WHERE name = 'mail'`)
	// Đếm số dòng mỗi câu DELETE xoá.
	p.exec(t, "CREATE TABLE public.deletes (n bigint)")
	p.exec(t, `CREATE FUNCTION public.count_delete() RETURNS trigger LANGUAGE plpgsql AS
		'BEGIN INSERT INTO public.deletes SELECT count(*) FROM gone; RETURN NULL; END'`)
	p.exec(t, `CREATE TRIGGER count_delete AFTER DELETE ON siem.outbox REFERENCING OLD TABLE AS gone
		FOR EACH STATEMENT EXECUTE FUNCTION public.count_delete()`)

	n, err := Cleanup(t.Context(), p.admin)
	if err != nil || n != 12004 {
		t.Fatalf("Cleanup = %d, %v; muốn 12004", n, err)
	}
	var statements, largest int
	if err := p.admin.QueryRow(t.Context(), "SELECT count(*), max(n) FROM public.deletes").Scan(&statements, &largest); err != nil {
		t.Fatal(err)
	}
	if statements < 3 || largest > 5000 {
		t.Errorf("%d câu DELETE, câu lớn nhất xoá %d dòng; muốn từng lô 5000", statements, largest)
	}
	var left string
	if err := p.admin.QueryRow(t.Context(),
		"SELECT string_agg(DISTINCT ref_id, ' ' ORDER BY ref_id) FROM siem.outbox").Scan(&left); err != nil {
		t.Fatal(err)
	}
	if want := open + ":open con-cho con-moi kenh-kia-no"; left != want {
		t.Errorf("còn lại %q, muốn %q", left, want)
	}
	if n, err := Cleanup(t.Context(), p.admin); err != nil || n != 0 {
		t.Errorf("chạy lại = %d, %v", n, err)
	}
}

// TestOutbox_MessageKeepsItsError: tin gửi hỏng mang loại lỗi của chính nó; gửi được rồi thì lỗi mất, và Recent trả
// tiêu đề đúng như người nhận thấy.
func TestOutbox_MessageKeepsItsError(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.set(func(s *mailServer) { s.refuse["AUTH"] = "535 sai mật khẩu" })
	p.put(t, "dia:open")
	pass(t, p.service(t))
	sent, err := Recent(t.Context(), p.admin, 10)
	if err != nil || len(sent) != 1 {
		t.Fatalf("Recent = %+v, %v", sent, err)
	}
	m := sent[0]
	if m.Channel != "mail" || m.Kind != "issue" || m.SentAt != nil || m.Attempts != 1 || !strings.HasPrefix(m.LastError, "smtp-") ||
		!strings.Contains(m.Subject, "dia:open") {
		t.Errorf("tin hỏng = %+v", m)
	}
	p.set(func(s *mailServer) { delete(s.refuse, "AUTH") })
	p.exec(t, "UPDATE siem.notify_channels SET retry_at = NULL")
	p.exec(t, "UPDATE siem.outbox SET next_attempt_at = now()")
	pass(t, p.service(t))
	sent, err = Recent(t.Context(), p.admin, 10)
	if err != nil || len(sent) != 1 || sent[0].SentAt == nil || sent[0].LastError != "" || sent[0].Attempts != 2 {
		t.Errorf("sau khi gửi được = %+v, %v", sent, err)
	}
}

// TestNotify_APIRole: siem_api khai, sửa, tắt, gửi thử và xem được, nhưng không đọc lại được bí mật, không xoá được
// kênh hay tin, và không sửa được nội dung tin.
func TestNotify_APIRole(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	cfg := p.admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "siem_api", testkit.PostgresServicePassword.Reveal()
	api, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	ctx := t.Context()

	if err := Add(ctx, api, p.key, p.channel("phu"), "mat-khau-thu"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if list, err := Channels(ctx, api); err != nil || len(list) != 2 || list[0].sealed != nil {
		t.Fatalf("Channels = %+v, %v", list, err)
	}
	p.put(t, "a:open")
	severity, off := 4, false
	password := logging.Secret("mat-khau-moi")
	if _, err := Update(ctx, api, p.key, "phu", Change{Secret: &password, MinSeverity: &severity}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := Update(ctx, api, p.key, "phu", Change{Enabled: &off}); err != nil {
		t.Fatalf("tắt: %v", err)
	}
	if _, err := QueueTest(ctx, api, "mail"); err != nil {
		t.Fatalf("QueueTest: %v", err)
	}
	if _, err := Recent(ctx, api, 10); err != nil {
		t.Fatalf("Recent: %v", err)
	}
	for _, sql := range []string{
		"SELECT secret_sealed FROM siem.notify_channels", "SELECT * FROM siem.notify_channels", "DELETE FROM siem.notify_channels",
		"DELETE FROM siem.outbox", "UPDATE siem.outbox SET payload = '{}'", "UPDATE siem.outbox SET sent_at = now()",
		"UPDATE siem.notify_channels SET kind = 'slack'", "UPDATE siem.notify_channels SET name = 'khac'",
	} {
		var refused *pgconn.PgError
		if _, err := api.Exec(ctx, sql); !errors.As(err, &refused) || refused.Code != "42501" {
			t.Errorf("%s: %v, muốn bị từ chối quyền", sql, err)
		}
	}
}
