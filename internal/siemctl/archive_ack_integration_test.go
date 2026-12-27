//go:build integration

package siemctl_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(archive ack) trên PostgreSQL của lab, với một vòng việc nền thật đứng ở chỗ jobs (ADR-0045).

// ackBench là một PostgreSQL có bảng chỗ lệch, và chỗ để đứng thay jobs.
type ackBench struct {
	db  *pgxpool.Pool
	env []string
}

// newAckBench dựng PostgreSQL trống đã migrate.
func newAckBench(t *testing.T) *ackBench {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	db, err := pgxpool.New(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return &ackBench{db: db, env: sourceEnv(dsn)}
}

// damage ghi n chỗ lệch mới, như một lượt soát vừa thấy chúng.
func (b *ackBench) damage(ctx context.Context, prefix string, n int) error {
	_, err := b.db.Exec(ctx, `INSERT INTO siem.archive_findings (file_key, kind, version_id, why)
SELECT $1 || lpad(i::text, 3, '0'), 'tampered', 'v', 'bị đè' FROM generate_series(1, $2::integer) AS i`, prefix, n)
	return err
}

// unacked đếm chỗ chưa xác nhận.
func (b *ackBench) unacked(t *testing.T) (n int) {
	t.Helper()
	if err := b.db.QueryRow(t.Context(), "SELECT count(*) FROM siem.archive_findings WHERE acked_at IS NULL").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// jobs chạy một vòng việc nền có đúng việc soát, thân của nó là run, tới hết bài thử. Việc được hẹn 24 giờ sau, nên chỉ chạy khi có
// người nhờ.
func (b *ackBench) jobs(t *testing.T, run func(ctx context.Context) error) {
	t.Helper()
	if _, err := b.db.Exec(t.Context(), "INSERT INTO siem.job_state (job, period, next_run_at) VALUES ($1, '1 day', now() + interval '1 day')", archive.AuditJobName); err != nil {
		t.Fatal(err)
	}
	r, err := lease.NewRunner(lease.RunnerConfig{
		DB: b.db, Owner: "test", Log: slog.New(slog.DiscardHandler),
		Jobs: []lease.Job{{Name: archive.AuditJobName, Period: 24 * time.Hour, Retry: time.Hour, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			return lease.Outcome{}, run(ctx)
		}}},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Errorf("vòng việc nền: %v", err)
		}
	})
}

// has đòi text có mọi chuỗi trong list.
func has(t *testing.T, text string, list ...string) {
	t.Helper()
	for _, s := range list {
		if !strings.Contains(text, s) {
			t.Errorf("thiếu %q trong:\n%s", s, text)
		}
	}
}

// TestArchiveAck_NeedsConfirm: trả lời sai, không trả lời, hay không có ai ngồi gõ thì không chỗ nào được xác nhận. Ống dẫn có sẵn
// đúng con số cũng bị từ chối, vì không ai đọc danh sách.
func TestArchiveAck_NeedsConfirm(t *testing.T) {
	t.Parallel()
	b := newAckBench(t)
	if err := b.damage(t.Context(), "events/f", 23); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		in   siemctl.Stdin
		code int
		want string
	}{
		{"gõ sai số", typed("2\n"), 1, `answer "2" is not 23`},
		{"gõ yes", typed("yes\n"), 1, `answer "yes" is not 23`},
		{"Ctrl-D", typed(""), 1, "not confirmed, nothing was changed"},
		{"không terminal", siemctl.Stdin{Reader: strings.NewReader("23\n")}, 2, "typed at a terminal"},
	} {
		stdout, _, err := ctlWith(t, tt.in, b.env, "archive", "ack")
		if siemctl.ExitCode(err) != tt.code || !strings.Contains(fmt.Sprint(err), tt.want) {
			t.Errorf("%s: mã %d, %v; muốn mã %d chứa %q", tt.name, siemctl.ExitCode(err), err, tt.code, tt.want)
		}
		has(t, stdout, "23 chỗ lệch chưa ai xác nhận:", "  events/f020: bị đè\n", "  và 3 chỗ nữa\n")
		if strings.Contains(stdout, "events/f021") {
			t.Errorf("in quá 20 chỗ:\n%s", stdout)
		}
		if n := b.unacked(t); n != 23 {
			t.Fatalf("%s: còn %d chỗ chưa xác nhận, muốn 23", tt.name, n)
		}
	}
}

// TestArchiveAck_AuditsAgain: xác nhận xong thì nhờ jobs soát lại ngay. Không có gì mới thì nói vậy; có chỗ mới thì nêu nó cho đúng
// người đang ngồi xem, vì sự cố cũ còn mở nên chỗ đó không có tin.
func TestArchiveAck_AuditsAgain(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		fresh int // số chỗ mà lượt soát lại thấy thêm
		want  string
	}{
		{"không gì mới", 0, "Soát xong: không có chỗ lệch nào mới."},
		{"có chỗ mới", 1, "Soát xong: 1 chỗ lệch MỚI, chưa ai xác nhận:\n  events/moi001: bị đè\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newAckBench(t)
			if err := b.damage(t.Context(), "events/f", 2); err != nil {
				t.Fatal(err)
			}
			b.jobs(t, func(ctx context.Context) error { return b.damage(ctx, "events/moi", tt.fresh) })
			stdout, stderr, err := ctlWith(t, typed("2\n"), b.env, "archive", "ack")
			if err != nil {
				t.Fatalf("ack: %v\n%s", err, stderr)
			}
			has(t, stdout, "Đã xác nhận 2 chỗ.", tt.want)
			has(t, stderr, "Gõ lại số chỗ lệch để xác nhận: ")
			if n := b.unacked(t); n != tt.fresh {
				t.Errorf("còn %d chỗ chưa xác nhận, muốn %d", n, tt.fresh)
			}
		})
	}
}

// TestArchiveAck_NoJobs: jobs không chạy hay soát hỏng thì lời xác nhận vẫn được ghi, và lệnh nói rõ là chưa soát lại được.
func TestArchiveAck_NoJobs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		run  func(context.Context) error // nil là không có jobs
		want string
	}{
		{"chưa có jobs", nil, "is the jobs target running?"},
		{"soát hỏng", func(context.Context) error { return io.ErrUnexpectedEOF }, "background job run failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newAckBench(t)
			if err := b.damage(t.Context(), "events/f", 1); err != nil {
				t.Fatal(err)
			}
			if tt.run != nil {
				b.jobs(t, tt.run)
			}
			stdout, _, err := ctlWith(t, typed("1\n"), b.env, "archive", "ack")
			if siemctl.ExitCode(err) != 1 {
				t.Errorf("mã %d (%v), muốn 1", siemctl.ExitCode(err), err)
			}
			has(t, fmt.Sprint(err), "acknowledged, but the archive was not audited again", tt.want)
			has(t, stdout, "Đã xác nhận 1 chỗ.")
			if strings.Contains(stdout, "Soát xong") || b.unacked(t) != 0 {
				t.Errorf("còn %d chỗ chưa xác nhận, in:\n%s", b.unacked(t), stdout)
			}
		})
	}
}

// TestArchiveAck_NothingToDo: không có chỗ nào thì không hỏi, kể cả khi không có terminal.
func TestArchiveAck_NothingToDo(t *testing.T) {
	t.Parallel()
	stdout, _, err := ctl(t, newAckBench(t).env, "archive", "ack")
	if err != nil || stdout != "Không có chỗ lệch nào chưa xác nhận.\n" {
		t.Errorf("in %q, lỗi %v", stdout, err)
	}
}

// TestArchiveStatus_Findings: status nêu cả chỗ đã xác nhận và ghi "đã xem". Tên tệp và lý do do jobs ghi, nên ký tự điều khiển terminal
// trong đó phải hiện ra thành chữ.
func TestArchiveStatus_Findings(t *testing.T) {
	t.Parallel()
	b := newAckBench(t)
	if _, err := b.db.Exec(t.Context(), `INSERT INTO siem.archive_findings (file_key, kind, version_id, why, acked_at) VALUES
('events/a', 'tampered', 'v1', 'bị đè', now()), ('events/b', 'missing', '', E'mất\x1b[2J', NULL)`); err != nil {
		t.Fatal(err)
	}
	stdout, code, err := archiveStatus(t, s3test.Bucket(t, s3test.Protected), b.env...)
	if err != nil || code != 0 {
		t.Fatalf("mã %d, %v", code, err)
	}
	has(t, stdout, "2 chỗ lệch, 1 chưa ai xác nhận; xem rồi thì gõ: siemctl archive ack\n  events/b: mất\\x1b[2J\n  events/a: bị đè (đã xem)\n")
}
