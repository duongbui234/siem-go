//go:build integration

package siemctl_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: siemctl.Run(retention ...) trên PostgreSQL và ClickHouse thật của lab (LLD 05 mục 3.13).

// stored trả hạn của lớp 0 và số phiên bản nguồn đang nằm trong PostgreSQL: hai số phải cùng đổi hoặc
// cùng đứng yên.
func stored(t *testing.T, pg logging.Secret) (days, version int) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if err := conn.QueryRow(t.Context(), `SELECT retention_days, (SELECT version FROM siem.config_versions WHERE kind = 'sources')
		FROM siem.storage_classes WHERE class = 0`).Scan(&days, &version); err != nil {
		t.Fatalf("đọc hạn: %v", err)
	}
	return days, version
}

// typed là một terminal có người gõ sẵn text.
func typed(text string) siemctl.Stdin {
	return siemctl.Stdin{Reader: strings.NewReader(text), Terminal: true}
}

// TestRetention_ShortenNeedsConfirm_Nano6: rút hạn từ 90 xuống 30 ngày mà không có lời xác nhận đúng thì
// không đổi gì: hạn và số phiên bản đứng yên. Ống dẫn có sẵn dòng "30" cũng bị từ chối, vì không ai đọc
// câu cảnh báo. Xác nhận đúng, bằng câu trả lời hay bằng cờ, thì ghi.
func TestRetention_ShortenNeedsConfirm_Nano6(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	for _, tt := range []struct {
		name string
		in   siemctl.Stdin
		args []string
		code int
		want string
	}{
		{name: "gõ sai số", in: typed("3\n"), code: 1, want: `answer "3" is not 30`},
		{name: "gõ yes", in: typed("yes\n"), code: 1, want: `answer "yes" is not 30`},
		{name: "chỉ gõ Enter", in: typed("\n"), code: 1, want: `answer "" is not 30`},
		{name: "Ctrl-D", in: typed(""), code: 1, want: "not confirmed, nothing was changed"},
		{name: "không terminal", in: siemctl.Stdin{Reader: strings.NewReader("30\n")}, code: 2, want: "needs -confirm 30"},
		{name: "-confirm sai", in: typed("30\n"), args: []string{"-confirm", "90"}, code: 2, want: "-confirm 90 does not match 30 days"},
	} {
		_, stderr, err := ctlWith(t, tt.in, env, append([]string{"retention", "set", "0", "30"}, tt.args...)...)
		if siemctl.ExitCode(err) != tt.code || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: mã %d, lỗi = %v; muốn mã %d chứa %q\n%s", tt.name, siemctl.ExitCode(err), err, tt.code, tt.want, stderr)
		}
		if days, version := stored(t, pg); days != 90 || version != 0 {
			t.Fatalf("%s: hạn = %d, phiên bản = %d; muốn 90 và 0, không đổi gì", tt.name, days, version)
		}
	}

	_, stderr, err := ctlWith(t, typed("30\n"), env, "retention", "set", "0", "30")
	if err != nil {
		t.Fatalf("gõ đúng: %v\n%s", err, stderr)
	}
	want := "Rút lớp 0 từ 90 xuống 30 ngày. Chỉ áp cho log nhận từ bây giờ; log cũ giữ hạn cũ.\n" +
		"Gõ lại số ngày để xác nhận: Đã ghi. Các tiến trình nhận hạn mới trong 10 giây.\n"
	if stderr != want {
		t.Errorf("stderr = %q, muốn %q", stderr, want)
	}
	if days, version := stored(t, pg); days != 30 || version != 1 {
		t.Errorf("gõ đúng: hạn = %d, phiên bản = %d; muốn 30 và 1", days, version)
	}
	if _, stderr, err := ctl(t, env, "retention", "set", "0", "7", "-confirm", "7"); err != nil {
		t.Errorf("script có -confirm đúng: %v\n%s", err, stderr)
	}
	if days, version := stored(t, pg); days != 7 || version != 2 {
		t.Errorf("-confirm đúng: hạn = %d, phiên bản = %d; muốn 7 và 2", days, version)
	}
}

// TestRetention_LengthenDoesNotAsk: kéo dài, khai lớp mới và gõ lại đúng số đang có đều không hỏi, kể cả
// khi không có terminal. Số đang có thì không ghi, nên không bắt mọi tiến trình đọc lại bảng.
func TestRetention_LengthenDoesNotAsk(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	for _, tt := range []struct {
		class, days, want string
		version           int
	}{
		{"0", "365", "Kéo lớp 0 từ 90 lên 365 ngày.", 1},
		{"0", "365", "Lớp 0 đang giữ 365 ngày rồi, không đổi gì.", 1},
		{"2", "30", "Khai lớp 2, giữ 30 ngày.", 2},
	} {
		_, stderr, err := ctl(t, env, "retention", "set", tt.class, tt.days)
		if err != nil || !strings.HasPrefix(stderr, tt.want) {
			t.Errorf("set %s %s: lỗi %v, stderr = %q; muốn mở đầu bằng %q", tt.class, tt.days, err, stderr, tt.want)
		}
		if _, version := stored(t, pg); version != tt.version {
			t.Errorf("set %s %s: phiên bản = %d, muốn %d", tt.class, tt.days, version, tt.version)
		}
	}
	// Lớp vừa khai dùng được ngay cho nguồn.
	if _, stderr, err := ctl(t, env, "source", "create", "web-09", "-parser", "sshd", "-class", "2"); err != nil {
		t.Errorf("tạo nguồn ở lớp vừa khai: %v\n%s", err, stderr)
	}
}

// TestRetention_Show: đọc số đã khai từ PostgreSQL và hạn thật từ ClickHouse bằng tài khoản chỉ đọc. Dòng
// có sẵn trong kho hết hạn sau 72 giờ, tức chỉ chắc đủ 2 ngày, trong khi bảng khai 90: đúng thứ lệnh
// này phải cho thấy.
func TestRetention_Show(t *testing.T) {
	t.Parallel()
	_, env := queryEnv(t, []loginEvent{{user: "root", raw: "Failed password for root"}}) // expires_at = received_at + 72 giờ
	stdout, stderr, err := ctl(t, append(env, sourceEnv(testkit.MigratedPostgres(t))...), "retention", "show")
	if err != nil {
		t.Fatalf("retention show: %v\n%s", err, stderr)
	}
	// Bảng vừa được khai trong bài nên chưa quá một giờ: hai số khác nhau mà chưa bị coi là lệch.
	want := "LỚP   KHAI      LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG\n0     90 ngày   2 ngày             có\n\nKiểm hằng ngày: chưa chạy lần nào\nĐĩa của kho: chưa đo\n"
	if stdout != want || stderr != "" {
		t.Errorf("stdout =\n%s\nmuốn\n%s\nstderr = %q", stdout, want, stderr)
	}

	// Kho chưa migrate: nói thiếu bảng, không in một bảng rỗng trông như "mọi thứ ổn".
	bare := readerEnv(testkit.ClickHouseDatabase(t), testkit.ClickHouseAddr()[0])
	if stdout, _, err := ctl(t, append(bare, sourceEnv(testkit.MigratedPostgres(t))...), "retention", "show"); err == nil || stdout != "" {
		t.Errorf("kho không có bảng events: lỗi = %v, stdout = %q; muốn lỗi và stdout trống", err, stdout)
	}
}

// loginEvent là một dòng bảng events mà bài của lệnh đọc kho cần.
type loginEvent struct {
	user, src, raw string
}

// queryEnv dựng database riêng chứa events (xảy ra một phút trước) và trả database cùng môi trường
// của một người chỉ có mật khẩu của tài khoản đọc.
func queryEnv(t *testing.T, events []loginEvent) (string, []string) {
	t.Helper()
	db := chtest.Database(t)
	if len(events) > 0 {
		ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
		if err != nil {
			t.Fatalf("OpenInserter: %v", err)
		}
		defer func() { _ = ins.Close() }()
		at := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
		n := len(events)
		ids, users, raws, sources := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		srcs := make([]string, n)
		times, expires := make([]time.Time, n), make([]time.Time, n)
		classes := make([]uint32, n)
		for i, e := range events {
			b := make([]byte, 16)
			b[14], b[15] = byte((i+1)>>8), byte(i+1) //nolint:gosec // G115: ít hơn 65.536 dòng
			ids[i], users[i], raws[i], sources[i], classes[i] = string(b), e.user, e.raw, "bastion", 3002
			times[i], expires[i] = at.Add(time.Duration(i)*time.Millisecond), at.Add(72*time.Hour)
			if srcs[i] = e.src; srcs[i] == "" {
				srcs[i] = "::"
			}
		}
		err = ins.Insert(t.Context(), "events", "reader-test", []chquery.Column{
			{Name: "event_id", Values: ids},
			{Name: "time", Values: times},
			{Name: "received_at", Values: times},
			{Name: "expires_at", Values: expires},
			{Name: "source_id", Values: sources},
			{Name: "user_name", Values: users},
			{Name: "raw_data", Values: raws},
			{Name: "src_ip", Values: srcs},
			{Name: "class_uid", Values: classes},
		})
		if err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	return db, readerEnv(db, testkit.ClickHouseAddr()[0])
}

// readerEnv là môi trường của một lệnh chỉ đọc kho, trỏ vào database db qua địa chỉ addr.
func readerEnv(db, addr string) []string {
	return []string{
		"SIEM_CLICKHOUSE_ADDR=" + addr,
		"SIEM_CLICKHOUSE_DATABASE=" + db,
		"SIEM_PASSWORD_SIEM_READER=" + chtest.Password.Reveal(),
	}
}
