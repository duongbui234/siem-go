//go:build integration

package notify

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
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
	return Channel{Name: name, Kind: Email, Target: p.target().String(), MinSeverity: 1, Enabled: true}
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

// service dựng một Service chưa chạy. change sửa cấu hình của nó.
func (p *post) service(t *testing.T, change ...func(*Config)) *Service {
	t.Helper()
	cfg := Config{DB: p.app, Key: &p.key, Out: loopback(), Roots: p.roots(), Log: slog.New(slog.NewTextHandler(&p.log, nil))}
	for _, c := range change {
		c(&cfg)
	}
	s, err := New(cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// pass cho s tìm tin đúng một lần, rồi chờ mọi lần gửi xong. Nhờ vậy "nó không gửi gì" là một điều đã kiểm, không phải một quãng ngủ đoán chừng.
func pass(t *testing.T, s *Service) {
	t.Helper()
	if err := s.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.wg.Wait()
}

// start chạy một Service cho tới khi stop được gọi. change sửa cấu hình của nó.
func (p *post) start(t *testing.T, change ...func(*Config)) (stop func()) {
	t.Helper()
	s := p.service(t, change...)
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

	pass(t, p.service(t))
	if n := len(p.got()); n != 1 {
		t.Fatalf("trong quãng giữ mà đã có %d thư", n)
	}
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
	s := p.service(t)
	for range 3 {
		pass(t, s)
	}
	if tried, once := p.count(t, "attempts > 0"), p.count(t, "attempts = 1"); tried != 1 || once != 1 {
		t.Errorf("ba nhịp liền: %d tin đã được thử, %d tin đúng một lần; muốn một và một", tried, once)
	}
	c, err := Find(t.Context(), p.admin, "mail")
	if err != nil || !c.Red() || c.LastError == nil || *c.LastError != "smtp-535" {
		t.Fatalf("kênh = %+v, %v; muốn đỏ ngay vì smtp-535: máy chủ đã nói rõ là không", c, err)
	}
	if log := p.log.String(); !strings.Contains(log, "smtp-535") || strings.Contains(log, "vi-du.test") || strings.Contains(log, "message store") {
		t.Errorf("log phải nói kênh hỏng, và không đổ cho PostgreSQL:\n%s", log)
	}

	p.set(func(s *mailServer) { s.refuse = map[string]string{} })
	secret := logging.Secret("mat-khau-moi")
	if _, err := Update(t.Context(), p.admin, p.key, "mail", Change{Secret: &secret}); err != nil {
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

// heldDialer là đường ra ngoài đứng lại giữa lần gửi: báo ở started khi có người nối, chờ release đóng rồi trả lỗi. Nhờ vậy bài chen được một lệnh của người vận hành vào đúng lúc tin đang bay.
type heldDialer struct {
	started chan struct{}
	release chan struct{}
}

// DialContext luôn hỏng, sau khi release đóng hay ctx hết.
func (h heldDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	h.started <- struct{}{}
	select {
	case <-h.release:
	case <-ctx.Done():
	}
	return nil, errors.New("mạng hỏng")
}

// failMidway cho p gửi một tin bằng đường ra bị giữ, chạy during lúc tin đang bay, rồi để lần gửi đó hỏng và chờ nó ghi xong.
func (p *post) failMidway(t *testing.T, during func()) {
	t.Helper()
	held := heldDialer{started: make(chan struct{}), release: make(chan struct{})}
	s := p.service(t, func(c *Config) { c.Out = both{held, nil} })
	if err := s.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-held.started
	during()
	close(held.release)
	s.wg.Wait()
}

// TestChannel_WokenWhileSending: người vận hành gõ `notify retry`, `notify test` hay sửa mật khẩu đúng lúc một lần gửi đang bay. Lần đó hỏng thì kết quả của nó nói về lúc trước lệnh, nên không được ghi quãng lùi mới đè lên lệnh (TD-45), và không được làm kênh vừa sửa thành đỏ. Không ai gõ gì thì lần hỏng vẫn được đếm và kênh vẫn lùi.
func TestChannel_WokenWhileSending(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		during   func(t *testing.T, p *post)
		failures int // sau lần hỏng
		letters  int // thư đi được ở nhịp ngay sau đó
	}{
		{"không ai gõ gì", func(*testing.T, *post) {}, 6, 0},
		{"notify retry", func(t *testing.T, p *post) {
			if n, err := Retry(t.Context(), p.admin, "mail"); err != nil || n != 1 {
				t.Errorf("Retry = %d, %v", n, err)
			}
		}, 5, 1},
		{"notify update", func(t *testing.T, p *post) {
			secret := logging.Secret("mat-khau-moi")
			if _, err := Update(t.Context(), p.admin, p.key, "mail", Change{Secret: &secret}); err != nil {
				t.Error(err)
			}
		}, 0, 1},
		// Chỉ tin thử đi: tin kia đã tự lùi, vì lệnh này không đòi gửi lại nó.
		{"notify test", func(t *testing.T, p *post) {
			mail, err := Find(t.Context(), p.admin, "mail")
			if err != nil {
				t.Error(err)
			}
			p.exec(t, wakeChannel, mail.ID)
			p.exec(t, insertTest, uuid.New(), mail.ID)
		}, 5, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPost(t)
			p.put(t, "a:open")
			p.exec(t, "UPDATE siem.notify_channels SET failures = 5") // quãng lùi kế là 5 phút: bị ghi đè thì nhịp sau không gửi gì
			p.failMidway(t, func() { tt.during(t, p) })
			if c, err := Find(t.Context(), p.admin, "mail"); err != nil || c.Failures != tt.failures {
				t.Errorf("kênh hỏng %d lần liền, %v; muốn %d", c.Failures, err, tt.failures)
			}
			pass(t, p.service(t))
			if n := len(p.got()); n != tt.letters {
				t.Errorf("nhịp kế gửi %d thư, muốn %d", n, tt.letters)
			}
		})
	}
}

// TestChannel_OneLockOrder: Update khoá dòng kênh rồi mới tới các tin của nó. Ai ghi cùng hai bảng đó mà khoá ngược thứ tự thì hai bên chờ nhau, và PostgreSQL giết một bên; bên bị giết là câu ghi "đã gửi" thì người nhận có hai thư. Bài đứng vào giữa hai câu của Update, chờ bên kia phải đợi khoá, rồi làm nốt câu sau.
func TestChannel_OneLockOrder(t *testing.T) {
	t.Parallel()
	// rival chạy ở goroutine khác, nên trả lỗi thay vì gọi t.Fatal.
	for _, tt := range []struct {
		name  string
		rival func(ctx context.Context, p *post, s *Service) error
	}{
		{"gửi được", func(ctx context.Context, _ *post, s *Service) error { return s.look(ctx) }},
		{"gửi hỏng", func(ctx context.Context, p *post, s *Service) error {
			p.set(func(s *mailServer) { s.refuse["MAIL"] = "451 try later" })
			return s.look(ctx)
		}},
		{"notify retry", func(ctx context.Context, p *post, _ *Service) error {
			_, err := Retry(ctx, p.admin, "mail")
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPost(t)
			p.put(t, "a:open")
			mail, err := Find(t.Context(), p.admin, "mail")
			if err != nil {
				t.Fatal(err)
			}
			s := p.service(t)
			var rival sync.WaitGroup
			if err := pgx.BeginFunc(t.Context(), p.admin, func(tx pgx.Tx) error {
				if _, err := tx.Exec(t.Context(), wakeChannel, mail.ID); err != nil {
					return err
				}
				rival.Go(func() {
					if err := tt.rival(t.Context(), p, s); err != nil {
						t.Error(err)
					}
				})
				until(t, "bên kia đứng chờ khoá", func() bool {
					var n int
					if err := p.admin.QueryRow(t.Context(), "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&n); err != nil {
						t.Fatal(err)
					}
					return n == 1
				})
				_, err := tx.Exec(t.Context(), retryWaiting, mail.ID)
				return err
			}); err != nil {
				t.Errorf("Update bị chặn: %v", err)
			}
			rival.Wait()
			s.wg.Wait()
			if log := p.log.String(); strings.Contains(log, "message store") {
				t.Errorf("lần ghi kết quả hỏng:\n%s", log)
			}
		})
	}
}

// TestChannel_HangingOneDoesNotBlockTheOther: máy chủ của một kênh nhận kết nối rồi im; kênh kia vẫn gửi trong vài giây.
func TestChannel_HangingOneDoesNotBlockTheOther(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	stuck := newMailServer(t)
	stuck.set(func(s *mailServer) { s.silent = true })
	if err := Add(t.Context(), p.admin, p.key, Channel{Name: "a-treo", Kind: Email, Target: stuck.target().String(), MinSeverity: 1, Enabled: true}, "x"); err != nil {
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
	if _, err := Update(t.Context(), p.admin, p.key, "mail", Change{Target: &line}); !errors.Is(err, ErrSecretNeeded) {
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
	if _, err := Update(t.Context(), p.admin, p.key, "mail", Change{Target: &line, Secret: &secret}); err != nil {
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
	// Người gõ bấm Ctrl-C giữa chừng: tin thử cũng phải bị bỏ.
	p.set(func(s *mailServer) { s.refuse, s.silent = map[string]string{}, true })
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(700*time.Millisecond, cancel)
	if _, err := Test(ctx, p.admin, "mail", 20*time.Second); !errors.Is(err, ErrNotSent) || !errors.Is(err, context.Canceled) {
		t.Errorf("Ctrl-C: %v", err)
	}
	if n := p.count(t, "sent_at IS NULL AND dropped_at IS NULL"); n != 0 {
		t.Errorf("Ctrl-C mà còn %d tin thử đang chờ", n)
	}
	if _, err := Test(t.Context(), p.admin, "khong-co", time.Second); !errors.Is(err, ErrUnknown) {
		t.Errorf("kênh không có: %v", err)
	}
}

// TestOutbox_Digest: quá hai mươi tin chờ thì cả đống thành một thư: nói tổng số, kể hai mươi tin, tin gấp đứng trước. Tin thử thì không bao giờ bị gom. Đúng hai mươi tin thì vẫn là hai mươi thư.
func TestOutbox_Digest(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload, created_at) SELECT id, 'issue', g::text, jsonb_build_object('key', 'k', 'text', 'chuyện số ' || g, 'urgent', g = 25), now() - g * interval '1 minute' FROM siem.notify_channels, generate_series(1, 25) g`)
	stop := p.start(t)
	id, err := Test(t.Context(), p.admin, "mail", 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	until(t, "mọi tin đã gửi", func() bool { return p.count(t, "sent_at IS NULL") == 0 })
	stop()
	got := p.got()
	if len(got) != 2 {
		t.Fatalf("nhận %d thư, muốn một thư gom và một thư thử", len(got))
	}
	var body string
	for _, l := range got {
		if _, subject, text := open(t, l); strings.Contains(subject, "25 tin đang chờ") {
			body = text
		} else if !strings.Contains(text, id.String()) {
			t.Errorf("thư thứ hai không phải thư thử: %q", subject)
		}
	}
	first := strings.Index(body, "GẤP: chuyện số 25")
	if first < 0 || first > strings.Index(body, "chuyện số 24") || strings.Count(body, "chuyện số") != digestLines || !strings.Contains(body, "và 5 tin nữa") {
		t.Errorf("thư gom:\n%s", body)
	}

	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'issue', 'b' || g, '{"key":"k","text":"x"}' FROM siem.notify_channels, generate_series(1, 20) g`)
	p.start(t)
	until(t, "hai mươi thư riêng", func() bool { return len(p.got()) == 22 })
}

// TestChannel_RedHandsOverBacklog: kênh mail nhận mọi thứ và đang hỏng; phone chỉ nhận chuyện gấp. Hỏng lần thứ ba thì mail đỏ, và phone nhận cả những tin mail đang nợ, kể cả tin nhẹ. Mail khỏi thì hết đỏ, và phone thôi nhận thay.
func TestChannel_RedHandsOverBacklog(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	web := newWebServer(t)
	if err := Add(t.Context(), p.admin, p.key, Channel{Name: "phone", Kind: Telegram, Target: "42", MinSeverity: 4, UrgentOnly: true, Enabled: true}, botToken); err != nil {
		t.Fatal(err)
	}
	p.set(func(s *mailServer) { s.refuse["MAIL"] = "451 try later" }) // lỗi tạm: phải đủ ba lần mới đỏ
	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'issue', 'nhe:open', '{"key":"wal-late","text":"WAL chưa ra khỏi máy"}' FROM siem.notify_channels WHERE name = 'mail'`)
	mail := func() Channel {
		t.Helper()
		c, err := Find(t.Context(), p.admin, "mail")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	stop := p.start(t, func(c *Config) { c.Out = both{loopback(), web} })
	for n := 1; n <= 3; n++ {
		until(t, "một lần hỏng nữa", func() bool { return mail().Failures == n })
		if _, sent := web.last(); n < 3 && sent != 0 {
			t.Fatalf("phone đã nhận %d tin khi mail mới hỏng %d lần", sent, n)
		}
		p.exec(t, "UPDATE siem.notify_channels SET retry_at = now() WHERE name = 'mail'")
		p.exec(t, "UPDATE siem.outbox SET next_attempt_at = now() WHERE sent_at IS NULL")
	}
	until(t, "phone nhận thay", func() bool { _, n := web.last(); return n == 1 })
	if got, _ := web.last(); !strings.Contains(got.body, "WAL chưa ra khỏi máy") {
		t.Errorf("phone nhận %s", got.body)
	}
	if got := channelProblems([]Channel{mail(), {Name: "phone", Enabled: true}}); len(got) != 1 || got[0].Key != "channel-down:mail" || !got[0].Urgent || !strings.Contains(got[0].Text, "smtp-451") || !strings.Contains(got[0].Text, "đang nhận thay") {
		t.Errorf("sự cố của kênh: %+v", got)
	}

	p.set(func(s *mailServer) { s.refuse = map[string]string{} })
	if _, err := Retry(t.Context(), p.admin, "mail"); err != nil {
		t.Fatal(err)
	}
	until(t, "mail gửi phần còn nợ", func() bool { return len(p.got()) == 1 })
	until(t, "mail hết đỏ", func() bool { return mail().Failures == 0 })
	stop()
	if _, n := web.last(); n != 1 {
		t.Errorf("phone nhận %d tin, muốn đúng một", n)
	}
	if got := channelProblems([]Channel{mail()}); len(got) != 0 {
		t.Errorf("mail đã tốt mà còn %+v", got)
	}
}

// TestChannel_DisabledHandsOverDebt: tắt một kênh thì tin nó còn nợ được giao cho kênh khác, kể cả tin nhẹ hơn mức kênh đó chọn; để lại thì không ai gửi chúng nữa. Tắt nốt kênh cuối cùng thì tin nằm lại, và lệnh nói ra con số. Kênh khai lúc đang tắt thì không nhận gì.
func TestChannel_DisabledHandsOverDebt(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	for _, c := range []Channel{{Name: "phone", Kind: Telegram, Target: "42", MinSeverity: 4, UrgentOnly: true, Enabled: true}, {Name: "tat", Kind: Telegram, Target: "43", MinSeverity: 1}} {
		if err := Add(t.Context(), p.admin, p.key, c, botToken); err != nil {
			t.Fatal(err)
		}
	}
	p.exec(t, `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'issue', g::text, '{"key":"k","text":"x"}' FROM siem.notify_channels, generate_series(1, 3) g WHERE name = 'mail'`)
	off := func(name string) Debt {
		t.Helper()
		debt, err := Update(t.Context(), p.admin, p.key, name, Change{Enabled: new(false)})
		if err != nil {
			t.Fatal(err)
		}
		return debt
	}
	owed := func(name string) int {
		return p.count(t, "sent_at IS NULL AND dropped_at IS NULL AND channel_id = (SELECT id FROM siem.notify_channels WHERE name = '"+name+"')")
	}
	if debt := off("mail"); debt != (Debt{Moved: 3}) || owed("mail") != 0 || owed("phone") != 3 || owed("tat") != 0 {
		t.Errorf("tắt mail: %+v, mail nợ %d, phone nợ %d, kênh đang tắt nợ %d; muốn ba tin sang phone", debt, owed("mail"), owed("phone"), owed("tat"))
	}
	if debt := off("phone"); debt != (Debt{Kept: 3}) || owed("phone") != 3 {
		t.Errorf("tắt nốt phone: %+v, còn nợ %d; muốn ba tin nằm lại", debt, owed("phone"))
	}
}

// both là cửa ra ngoài có thư đi tới máy chủ thư giả, còn HTTP đi tới bên nhận giả.
type both struct {
	dialer
	doer
}

// TestNotify_InstallTimeZone: thư in giờ theo múi giờ của bản cài, đọc ở mỗi lượt gửi: đổi múi giờ thì thư kế đã đúng,
// không phải khởi động lại jobs.
func TestNotify_InstallTimeZone(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.exec(t, "INSERT INTO siem.install (install_id, profile) VALUES (gen_random_uuid(), 'lab')")
	s := p.service(t)
	for i, tt := range []struct{ zone, want string }{
		{"", "im từ 28/12 02:06 +00:00"},
		{"Asia/Ho_Chi_Minh", "im từ 28/12 09:06 +07:00"},
		{"Asia/Kolkata", "im từ 28/12 07:36 +05:30"},
	} {
		p.exec(t, "UPDATE siem.install SET time_zone = nullif($1, '')", tt.zone)
		p.put(t, "im từ 2026-12-28T02:06:00Z, lần "+strconv.Itoa(i))
		pass(t, s)
		got := p.got()
		if len(got) != i+1 {
			t.Fatalf("múi %q: %d thư, muốn %d", tt.zone, len(got), i+1)
		}
		if _, body, _ := open(t, got[i]); !strings.Contains(body, tt.want) {
			t.Errorf("múi %q: thư thiếu %q:\n%s", tt.zone, tt.want, body)
		}
	}
}
