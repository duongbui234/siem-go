//go:build integration

package notify

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Service.Run trên PostgreSQL thật, đăng nhập bằng siem_app, gửi tới máy chủ thư giả qua mạng thật.

// post là một bản cài có hộp thư chờ, một máy chủ thư, và kênh "mail" trỏ tới đó.
type post struct {
	*mailServer
	admin, app *pgxpool.Pool
	key        secretbox.Key
	log        strings.Builder // chỉ đọc khi không Service nào đang chạy
}

// newPost dựng bản cài và khai kênh mail.
func newPost(t *testing.T) *post {
	t.Helper()
	p := &post{mailServer: newMailServer(t)}
	dsn := testkit.MigratedPostgres(t)
	for pool, from := range map[**pgxpool.Pool]logging.Secret{&p.admin: dsn, &p.app: testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword)} {
		opened, err := pgxpool.New(t.Context(), from.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(opened.Close)
		*pool = opened
	}
	var err error
	if p.key, err = secretbox.ParseKey(secretbox.NewKey()); err != nil {
		t.Fatal(err)
	}
	if err := Add(t.Context(), p.admin, p.key, p.channel("mail"), "mat-khau-thu"); err != nil {
		t.Fatal(err)
	}
	return p
}

// channel là một kênh email trỏ tới máy chủ giả.
func (p *post) channel(name string) Channel {
	return Channel{Name: name, Kind: Email, Target: p.target().String(), MinSeverity: 1}
}

// exec chạy một câu bằng tài khoản quản trị.
func (p *post) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := p.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// put đưa n tin về một sự cố vào hộp chờ của mọi kênh.
func (p *post) put(t *testing.T, refs ...string) {
	t.Helper()
	for _, ref := range refs {
		p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'issue', $1, jsonb_build_object('key', 'k', 'text', $1::text, 'why', 'open') FROM siem.notify_channels`, ref)
	}
}

// start chạy một Service cho tới khi stop được gọi. change sửa cấu hình của nó.
func (p *post) start(t *testing.T, change ...func(*Config)) (stop func()) {
	t.Helper()
	cfg := Config{DB: p.app, Key: &p.key, Dial: loopback(), Roots: p.roots(), Log: slog.New(slog.NewTextHandler(&p.log, nil))}
	for _, c := range change {
		c(&cfg)
	}
	s, err := New(cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}
	t.Cleanup(stop)
	return stop
}

// until chờ tới 20 giây cho ok thành đúng.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("chờ quá 20 giây: %s", what)
		}
	}
}

// ids trả Message-ID của các thư đã nhận.
func (p *post) ids(t *testing.T) (out []string) {
	t.Helper()
	for _, l := range p.got() {
		header, _, _ := open(t, l)
		out = append(out, header.Get("Message-Id"))
	}
	return out
}

// brokenWrites là PostgreSQL mà không mở được giao dịch nào: nhận tin thì được, ghi kết quả thì không. Với bảng, nó giống hệt một tiến trình chết đúng giữa lúc máy chủ thư nói đã nhận và lúc ghi điều đó xuống.
type brokenWrites struct{ DB }

// Begin luôn hỏng.
func (brokenWrites) Begin(context.Context) (pgx.Tx, error) { return nil, errors.New("chết") }

// TestOutbox_KillBetweenSendAndMark: chết sau khi thư đã đi mà chưa kịp ghi. Tiến trình kế gửi lại, đúng mã cũ: hai thư một mã, không bao giờ không thư nào. Trước lúc hết quãng giữ thì không ai gửi lại, vì người đang gửi có thể còn sống.
func TestOutbox_KillBetweenSendAndMark(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.put(t, "a:open")
	stop := p.start(t, func(c *Config) { c.DB = brokenWrites{p.app} })
	until(t, "thư thứ nhất", func() bool { return len(p.got()) == 1 })
	stop()

	stop = p.start(t)
	time.Sleep(300 * time.Millisecond)
	if n := len(p.got()); n != 1 {
		t.Fatalf("trong quãng giữ mà đã có %d thư", n)
	}
	stop()
	p.exec(t, "UPDATE siem.outbox SET next_attempt_at = now()") // quãng giữ đã qua
	p.start(t)
	until(t, "thư thứ hai", func() bool { return len(p.got()) == 2 })
	if ids := p.ids(t); ids[0] != ids[1] {
		t.Errorf("hai thư mang hai mã %v, muốn cùng một mã", ids)
	}
	until(t, "ghi là đã gửi", func() bool { return p.count(t, "sent_at IS NOT NULL") == 1 })
}

// TestOutbox_KillBeforeSend: chết sau khi nhận tin mà chưa gửi được gì. Tin không mất.
func TestOutbox_KillBeforeSend(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.put(t, "a:open")
	p.set(func(s *mailServer) { s.silent = true })
	stop := p.start(t)
	until(t, "tin đã được nhận", func() bool { return p.count(t, "attempts = 1") == 1 })
	stop()
	if p.count(t, "sent_at IS NULL") != 1 {
		t.Fatal("tin bị ghi là đã gửi")
	}
	if c, err := Find(t.Context(), p.admin, "mail"); err != nil || c.Failures != 0 {
		t.Errorf("tắt giữa lúc gửi mà bị tính là kênh hỏng: %+v, %v", c, err)
	}
	p.set(func(s *mailServer) { s.silent = false })
	p.exec(t, "UPDATE siem.outbox SET next_attempt_at = now()")
	p.start(t)
	until(t, "thư tới nơi", func() bool { return len(p.got()) == 1 })
}

// count đếm các tin khớp where.
func (p *post) count(t *testing.T, where string) (n int) {
	t.Helper()
	if err := p.admin.QueryRow(t.Context(), "SELECT count(*) FROM siem.outbox WHERE "+where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestOutbox_TwoSenders: hai bản jobs cùng chạy, hai mươi tin, mỗi tin đúng một thư.
func TestOutbox_TwoSenders(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	var refs []string
	for range 20 {
		refs = append(refs, uuid.NewString()+":open")
	}
	p.put(t, refs...)
	other := *p
	other.log = strings.Builder{}
	p.start(t)
	other.start(t)
	until(t, "hai mươi thư", func() bool { return p.count(t, "sent_at IS NOT NULL") == 20 })
	seen := map[string]bool{}
	for _, id := range p.ids(t) {
		if seen[id] {
			t.Errorf("mã %s tới hai lần", id)
		}
		seen[id] = true
	}
	if len(seen) != 20 {
		t.Errorf("tới %d mã, muốn 20", len(seen))
	}
}

// TestChannel_BacksOffAsAWhole: mật khẩu sai và năm tin đang chờ thì chỉ một lần đăng nhập mỗi quãng lùi, không phải năm: gõ sai liên tục là bị nhà cung cấp thư khoá. Sửa mật khẩu thì cả năm đi ngay, không đợi hết quãng.
func TestChannel_BacksOffAsAWhole(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.set(func(s *mailServer) { s.refuse["AUTH"] = "535 bad" })
	p.put(t, "a:open", "b:open", "c:open", "d:open", "e:open")
	stop := p.start(t)
	until(t, "lần hỏng đầu", func() bool { return p.count(t, "attempts > 0") == 1 })
	time.Sleep(6 * time.Second) // qua ít nhất một nhịp nữa
	stop()
	if n := p.count(t, "attempts > 0"); n != 1 {
		t.Errorf("%d tin đã được thử trong mười giây đầu, muốn một", n)
	}
	c, err := Find(t.Context(), p.admin, "mail")
	if err != nil || c.Failures != 1 || c.LastError == nil || *c.LastError != "smtp-535" {
		t.Fatalf("kênh = %+v, %v; muốn một lần hỏng smtp-535", c, err)
	}
	if log := p.log.String(); !strings.Contains(log, "smtp-535") || strings.Contains(log, "vi-du.test") {
		t.Errorf("log:\n%s", log)
	}

	p.set(func(s *mailServer) { s.refuse = map[string]string{} })
	secret := logging.Secret("mat-khau-moi")
	if err := Update(t.Context(), p.admin, p.key, "mail", Change{Secret: &secret}); err != nil {
		t.Fatal(err)
	}
	p.start(t)
	until(t, "cả năm thư", func() bool { return len(p.got()) == 5 })
	if l := p.got()[0]; l.password != "mat-khau-moi" {
		t.Errorf("đăng nhập bằng %q", l.password)
	}
	until(t, "kênh tốt lại", func() bool {
		c, err := Find(t.Context(), p.admin, "mail")
		return err == nil && c.Failures == 0 && c.LastOK != nil
	})
}

// TestChannel_HangingOneDoesNotBlockTheOther: máy chủ của một kênh nhận kết nối rồi im; kênh kia vẫn gửi trong vài giây.
func TestChannel_HangingOneDoesNotBlockTheOther(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	stuck := newMailServer(t)
	stuck.set(func(s *mailServer) { s.silent = true })
	if err := Add(t.Context(), p.admin, p.key, Channel{Name: "a-treo", Kind: Email, Target: stuck.target().String(), MinSeverity: 1}, "x"); err != nil {
		t.Fatal(err)
	}
	p.put(t, "a:open")
	start := time.Now()
	p.start(t)
	until(t, "kênh còn lại gửi được", func() bool { return len(p.got()) == 1 })
	if took := time.Since(start); took > sendTimeout/2 {
		t.Errorf("mất %s, tức đã chờ kênh treo", took)
	}
}

// TestChannel_NewTargetNeedsSecret_Nano18: đổi đích mà không nhập lại bí mật thì bị từ chối. Ai sửa thẳng trong PostgreSQL thì cũng không được: bí mật bị buộc vào đích cũ, nên không mở ra, và máy chủ mới không nhận được gì.
func TestChannel_NewTargetNeedsSecret_Nano18(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	thief := newMailServer(t)
	line := thief.target().String()
	if err := Update(t.Context(), p.admin, p.key, "mail", Change{Target: &line}); !errors.Is(err, ErrSecretNeeded) {
		t.Fatalf("đổi đích không kèm bí mật: %v", err)
	}
	if c, err := Find(t.Context(), p.admin, "mail"); err != nil || c.Target != p.target().String() {
		t.Errorf("đích đã đổi thành %q, %v", c.Target, err)
	}
	p.exec(t, "UPDATE siem.notify_channels SET target = $1", line)
	p.put(t, "a:open")
	stop := p.start(t)
	until(t, "kênh hỏng", func() bool { c, err := Find(t.Context(), p.admin, "mail"); return err == nil && c.Failures > 0 })
	stop()
	if c, _ := Find(t.Context(), p.admin, "mail"); *c.LastError != "secret-unreadable" || thief.logins != 0 {
		t.Errorf("kênh = %+v, máy chủ lạ thấy %d lần đăng nhập", c, thief.logins)
	}
	// Đường đúng: đổi đích và nhập lại bí mật.
	secret := logging.Secret("mat-khau-cua-may-moi")
	if err := Update(t.Context(), p.admin, p.key, "mail", Change{Target: &line, Secret: &secret}); err != nil {
		t.Fatal(err)
	}
	p.start(t, func(c *Config) { c.Roots = thief.roots() })
	until(t, "thư tới máy mới", func() bool { return len(thief.got()) == 1 })
}

// TestNotify_AppCannotHide: siem_app, tức một jobs bị chiếm, không thêm được kênh, không đổi được đích, không tắt được kênh, và không xoá, không bỏ, không sửa được tin nào.
func TestNotify_AppCannotHide(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.put(t, "a:open")
	for _, sql := range []string{
		"INSERT INTO siem.notify_channels (name, kind, target) VALUES ('la', 'email', 'x')",
		"UPDATE siem.notify_channels SET target = 'x'", "UPDATE siem.notify_channels SET enabled = false", "UPDATE siem.notify_channels SET urgent_only = true",
		"UPDATE siem.notify_channels SET secret_sealed = NULL", "DELETE FROM siem.notify_channels",
		"DELETE FROM siem.outbox", "UPDATE siem.outbox SET dropped_at = now()", "UPDATE siem.outbox SET payload = '{}'",
	} {
		var refused *pgconn.PgError
		if _, err := p.app.Exec(t.Context(), sql); !errors.As(err, &refused) || refused.Code != "42501" {
			t.Errorf("%s: %v, muốn bị từ chối quyền", sql, err)
		}
	}
}

// TestNotify_Test: tin thử đi qua jobs. Được thì trả mã mà thư mang; hỏng thì nói loại lỗi và bỏ tin đó; không ai gửi thì nói jobs chưa nhặt.
func TestNotify_Test(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	if _, err := Test(t.Context(), p.admin, "mail", 700*time.Millisecond); !errors.Is(err, ErrNotSent) || !strings.Contains(err.Error(), "jobs") {
		t.Errorf("không có jobs: %v", err)
	}
	p.start(t)
	id, err := Test(t.Context(), p.admin, "mail", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ids := p.ids(t); len(ids) != 1 || !strings.Contains(ids[0], id.String()) {
		t.Errorf("thư mang mã %v, muốn %s", ids, id)
	}
	p.set(func(s *mailServer) { s.refuse["AUTH"] = "535 bad" })
	if _, err := Test(t.Context(), p.admin, "mail", 20*time.Second); !errors.Is(err, ErrNotSent) || !strings.Contains(err.Error(), "smtp-535") {
		t.Errorf("sai mật khẩu: %v", err)
	}
	if n := p.count(t, "sent_at IS NULL AND dropped_at IS NULL"); n != 0 {
		t.Errorf("còn %d tin thử đang chờ", n)
	}
	if _, err := Test(t.Context(), p.admin, "khong-co", time.Second); !errors.Is(err, ErrUnknown) {
		t.Errorf("kênh không có: %v", err)
	}
}
