//go:build integration

package lease_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// spans là một PostgreSQL với bảng run_spans, và cách cho thời gian trôi: thay vì chờ, đẩy mọi thứ đã ghi lùi về quá khứ.
type spans struct{ admin, app *pgx.Conn }

// newSpans mở hai kết nối, quản trị và siem_app.
func newSpans(t *testing.T) spans {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	var s spans
	for conn, from := range map[**pgx.Conn]string{&s.admin: dsn.Reveal(), &s.app: testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal()} {
		c, err := pgx.Connect(t.Context(), from)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(t.Context()) })
		*conn = c
	}
	return s
}

// pass cho d trôi qua mà không ai ghi nhịp nào: siem-go đang tắt.
func (s spans) pass(t *testing.T, d time.Duration) {
	t.Helper()
	if _, err := s.admin.Exec(t.Context(), "UPDATE siem.run_spans SET started_at = started_at - $1::interval, last_tick_at = last_tick_at - $1::interval", d); err != nil {
		t.Fatal(err)
	}
}

// run cho siem-go chạy trong d, mỗi phút một nhịp.
func (s spans) run(t *testing.T, d time.Duration) {
	t.Helper()
	s.tick(t)
	for range int(d / time.Minute) {
		s.pass(t, time.Minute)
		s.tick(t)
	}
}

// tick ghi một nhịp bằng siem_app.
func (s spans) tick(t *testing.T) {
	t.Helper()
	if err := lease.Tick(t.Context(), s.app); err != nil {
		t.Fatal(err)
	}
}

// up đòi siem-go đã chạy want trong within vừa qua, sai số một giây.
func (s spans) up(t *testing.T, step string, within, want time.Duration) {
	t.Helper()
	got, err := lease.Uptime(t.Context(), s.app, within)
	if err != nil || (got-want).Abs() > time.Second {
		t.Errorf("%s: chạy %s trong %s vừa qua (%v), muốn %s", step, got, within, err, want)
	}
}

// rows đếm số khoảng.
func (s spans) rows(t *testing.T) (n int) {
	t.Helper()
	if err := s.admin.QueryRow(t.Context(), "SELECT count(*) FROM siem.run_spans").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestRunSpans_GapInTheMiddle: khoảng nghỉ được trừ dù nó nằm ở đâu trong quãng đang xét, kể cả khi quãng bắt đầu giữa một khoảng chạy hay giữa một khoảng nghỉ.
func TestRunSpans_GapInTheMiddle(t *testing.T) {
	t.Parallel()
	s := newSpans(t)
	s.up(t, "chưa có nhịp nào", time.Hour, 0)
	s.run(t, 20*time.Minute)
	s.pass(t, 8*time.Hour)
	s.up(t, "vừa bật, chưa có nhịp mới", 9*time.Hour, 20*time.Minute)
	s.run(t, 10*time.Minute)

	s.up(t, "gồm cả hai khoảng", 24*time.Hour, 30*time.Minute)
	s.up(t, "từ giữa khoảng chạy trước", 8*time.Hour+15*time.Minute, 15*time.Minute)
	s.up(t, "từ giữa lúc nghỉ", 4*time.Hour, 10*time.Minute)
	s.up(t, "trong khoảng đang chạy", 3*time.Minute, 3*time.Minute)
	if n := s.rows(t); n != 2 {
		t.Errorf("%d khoảng, muốn 2", n)
	}
}

// TestRunSpans_ShortStopIsNotAGap: sập rồi bật lại trong vòng hai phút thì vẫn là đang chạy. Tính là nghỉ thì một jobs cứ năm phút sập một lần sẽ không bao giờ đủ tuổi để báo điều gì.
func TestRunSpans_ShortStopIsNotAGap(t *testing.T) {
	t.Parallel()
	s := newSpans(t)
	for range 6 {
		s.run(t, 5*time.Minute)
		s.pass(t, 90*time.Second)
	}
	s.tick(t)
	s.up(t, "sáu lần sập", time.Hour, 6*(5*time.Minute+90*time.Second))
	if n := s.rows(t); n != 1 {
		t.Errorf("%d khoảng, muốn 1", n)
	}
}

// TestRunSpans_ClockGoesBack: đồng hồ máy bị chỉnh lùi thì nhịp cuối nằm ở tương lai. Không nhịp nào được lùi, không khoảng nào được mở thêm, và quãng vừa qua vẫn tính là đang chạy.
func TestRunSpans_ClockGoesBack(t *testing.T) {
	t.Parallel()
	s := newSpans(t)
	s.run(t, 30*time.Minute)
	s.pass(t, -10*time.Minute)
	s.run(t, 2*time.Minute)
	s.up(t, "sau khi lùi 10 phút", 5*time.Minute, 5*time.Minute)
	if n := s.rows(t); n != 1 {
		t.Errorf("%d khoảng, muốn 1", n)
	}
}

// TestRunSpans_AppCannotRewrite: siem_app nối dài được khoảng đang chạy, không sửa được giờ bắt đầu và không xoá được khoảng nào.
func TestRunSpans_AppCannotRewrite(t *testing.T) {
	t.Parallel()
	s := newSpans(t)
	s.tick(t)
	for _, sql := range []string{"DELETE FROM siem.run_spans", "UPDATE siem.run_spans SET started_at = now()"} {
		if _, err := s.app.Exec(t.Context(), sql); err == nil {
			t.Errorf("%s: được, muốn bị từ chối", sql)
		}
	}
}

// TestRunSpans_ManyStarts: hỏi nhiều mốc một lần thì mỗi mốc ra đúng con số của riêng nó, theo đúng thứ tự đã hỏi: mốc trong lúc chạy, mốc trong lúc nghỉ, mốc trước mọi khoảng, và mốc sau lúc xét tới.
func TestRunSpans_ManyStarts(t *testing.T) {
	t.Parallel()
	s := newSpans(t)
	base := time.Now().Add(-10 * time.Hour).Truncate(time.Second)
	if _, err := s.admin.Exec(t.Context(), "INSERT INTO siem.run_spans VALUES ($1, $2), ($3, $4)", base, base.Add(time.Hour), base.Add(3*time.Hour), base.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	at := func(h float64) time.Time { return base.Add(time.Duration(h * float64(time.Hour))) }
	got, err := lease.UptimeSince(t.Context(), s.app, []time.Time{at(4.5), at(2), at(-1), at(6), at(0.5)}, at(4.75))
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{15 * time.Minute, 105 * time.Minute, 165 * time.Minute, 0, 135 * time.Minute}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("UptimeSince (-muốn +được):\n%s", diff)
	}
	if got, err := lease.UptimeSince(t.Context(), s.app, nil, at(4)); err != nil || len(got) != 0 {
		t.Errorf("không mốc nào: %v, %v", got, err)
	}
}
