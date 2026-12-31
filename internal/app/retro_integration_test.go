//go:build integration

package app

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/content"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Dò lùi (ADR-0062, LLD 14 mục 3.6) trên PostgreSQL và ClickHouse thật, đúng dây nối của jobs: bảng tra đọc qua
// newRetroLists, sự kiện qua kho một luồng của việc nền, mọi câu PostgreSQL bằng role siem_app để thiếu quyền nào là
// bài đỏ ngay. Thứ duy nhất được thay là Kafka: tín hiệu vào một sổ trong bộ nhớ.

// retroRuleID là luật đi kèm mà các bài chạy lại: địa chỉ nguồn nằm trong ip_xau.
const retroRuleID = "ket-noi-ip-xau"

// errKilled là "tiến trình chết" mà bài dựng ra ngay trước khi một giao dịch được ghi nhận.
var errKilled = errors.New("the process died before the commit")

// retroSink là events.norm của bài: nhớ mọi lần ghi, kể cả ghi lại cùng một mã.
type retroSink struct {
	mu      sync.Mutex
	written []detect.Signal
}

// WriteSignals thực hiện detect.SignalSink. Luôn thành công, và giữ bản sao của cả đợt.
func (s *retroSink) WriteSignals(_ context.Context, signals []detect.Signal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.written = append(s.written, signals...)
	return nil
}

// distinct trả số mã tín hiệu khác nhau đã ghi, tức số sự kiện tín hiệu mà kho giữ sau khi gộp bản trùng.
func (s *retroSink) distinct() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[ids.SignalID]bool{}
	for _, sig := range s.written {
		seen[sig.ID] = true
	}
	return len(seen)
}

// count trả tổng số lần ghi, kể cả bản trùng.
func (s *retroSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.written)
}

// all trả bản sao mọi tín hiệu đã ghi.
func (s *retroSink) all() []detect.Signal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.written)
}

// retroWorld là một lookupWorld cộng một jobs thu nhỏ chỉ có việc dò lùi.
type retroWorld struct {
	*lookupWorld
	app     *pgxpool.Pool // đăng nhập bằng siem_app, như jobs
	sink    *retroSink
	service *detect.Service
	store   *storage.Events
	lists   detect.RetroLists
	retro   *detect.Retro
	// die nil là không chết. Khác nil thì được gọi trong mỗi giao dịch sau khi việc của nó chạy xong, và lỗi nó trả huỷ
	// giao dịch: như tiến trình chết ngay trước COMMIT.
	die   func(context.Context, pgx.Tx) error
	next  int       // số thứ tự sự kiện, để mã sự kiện không trùng
	clock time.Time // "bây giờ" của bài, để giờ sự kiện cách nhau đúng số ngày
}

// newRetroWorld dựng hai database trống, dịch vụ detect và việc dò lùi của nó. Mọi thứ đóng khi bài xong.
func newRetroWorld(t *testing.T) *retroWorld {
	t.Helper()
	w := &retroWorld{lookupWorld: newLookupWorld(t), sink: &retroSink{}, clock: time.Now().UTC().Truncate(time.Second)}
	dsn := testkit.PostgresDSNAs(t, w.pg, "siem_app", testkit.PostgresServicePassword)
	pool, err := pgxpool.New(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	client, err := chquery.Open(t.Context(), chtest.Config(w.database, "siem_reader"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	w.app, w.store = pool, storage.NewEvents(client)
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	w.service, err = detect.New(t.Context(), detect.Config{
		Install: w.identity, PostgresDSN: dsn, Events: w.store, Tell: TellAlerts, Signals: w.sink,
	}, log, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.service.Close(context.Background()) })
	if w.lists, err = newRetroLists(pool); err != nil {
		t.Fatal(err)
	}
	w.restart()
	return w
}

// restart bỏ việc dò lùi đang có và dựng cái mới, như khởi động lại jobs: mọi thứ nhớ trong bộ nhớ mất hết, chỉ còn
// những gì đã ghi.
func (w *retroWorld) restart() {
	w.retro = w.service.Retro(w.store.Background(), w.lists)
}

// commit là giao dịch của một lượt, thay cho lease.Held.Tx. Có die thì die được quyền huỷ ở giây cuối.
func (w *retroWorld) commit(ctx context.Context, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, w.app, func(tx pgx.Tx) error {
		if err := f(tx); err != nil {
			return err
		}
		if w.die != nil {
			return w.die(ctx, tx)
		}
		return nil
	})
}

// run chạy một lượt và đòi nó không lỗi; trả báo cáo tiến độ.
func (w *retroWorld) run(t *testing.T) (detect.RetroReport, bool) {
	t.Helper()
	out, err := w.retro.Run(t.Context(), w.commit)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	report, ok := out.Report.(detect.RetroReport)
	if !ok {
		t.Fatalf("Run trả báo cáo %T", out.Report)
	}
	return report, out.Again
}

// age lùi mốc "thấy bản mới" 11 phút, để khỏi chờ thật 10 phút. Lùi cả giờ tạo của bản đích, như thể mọi thứ xảy ra
// sớm hơn 11 phút: cửa sổ của cảnh báo muộn không được kết thúc trước lúc bắt đầu.
func (w *retroWorld) age(t *testing.T) {
	t.Helper()
	w.exec1(t, `UPDATE siem.retro_state SET target_ready_at = target_ready_at - interval '11 minutes',
		target_from = target_from - interval '11 minutes' WHERE target_version IS NOT NULL`)
}

// exec1 chạy một câu PostgreSQL bằng tài khoản quản trị.
func (w *retroWorld) exec1(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := w.conn.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// number trả số nguyên mà câu sql (một dòng, một cột) cho ra.
func (w *retroWorld) number(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.conn.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// scan đi trọn một lượt dò: lượt đầu đánh dấu bản mới, lùi mốc chờ, rồi chạy tới khi không còn bước.
func (w *retroWorld) scan(t *testing.T) {
	t.Helper()
	w.run(t)
	w.age(t)
	w.finish(t)
}

// finish chạy các lượt tới khi việc dò không còn báo gì dở.
func (w *retroWorld) finish(t *testing.T) {
	t.Helper()
	for range 20 {
		if report, again := w.run(t); len(report.Lists) == 0 && !again {
			return
		}
	}
	t.Fatal("việc dò không xong sau 20 lượt")
}

// feed nạp một bản ip_xau gồm đúng các địa chỉ addresses và đưa nó xuống kho như jobs làm.
func (w *retroWorld) feed(t *testing.T, addresses ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("dia_chi,nguon,ngay_them\n")
	for _, a := range addresses {
		fmt.Fprintf(&b, "%s,spamhaus_drop,2026-12-30\n", a)
	}
	w.load(t, "ip_xau", lookup.KindIP, b.String())
	w.publish(t)
}

// login ghi n sự kiện đăng nhập từ địa chỉ ip xảy ra cách đây ago, sự kiện sau cũ hơn sự kiện trước một mili giây.
func (w *retroWorld) login(t *testing.T, ip string, ago time.Duration, n int) []*eventv1.NormalizedEvent {
	t.Helper()
	out := make([]*eventv1.NormalizedEvent, n)
	for i := range out {
		ev := w.event(w.next, ip, "an", "web-01", "sshd")
		at := timestamppb.New(w.clock.Add(-ago - time.Duration(i)*time.Millisecond))
		ev.Time, ev.ReceivedAt = at, at
		out[i] = ev
		w.next++
	}
	w.insert(t, out)
	return out
}

// rule thêm luật đi kèm ket-noi-ip-xau như api làm, rồi đổi nó sang mode.
func (w *retroWorld) rule(t *testing.T, mode detect.Mode) {
	t.Helper()
	file, err := content.Rules.ReadFile("rules/" + retroRuleID + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	w.create(t, file)
	if mode == detect.ModeRecord {
		return
	}
	if err := pgx.BeginFunc(t.Context(), w.conn, func(tx pgx.Tx) error {
		_, err := detect.SetMode(t.Context(), tx, retroRuleID, mode, 0, "test")
		return err
	}); err != nil {
		t.Fatalf("đổi chế độ: %v", err)
	}
}

// create thêm một luật từ tệp.
func (w *retroWorld) create(t *testing.T, file []byte) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), w.conn, func(tx pgx.Tx) error {
		_, _, err := detect.Create(t.Context(), tx, file, "test")
		return err
	}); err != nil {
		t.Fatalf("tạo luật: %v", err)
	}
}

// lateAlert là những gì các bài cần biết về một cảnh báo.
type lateAlert struct {
	IP     string
	Kind   string
	Events int64
	First  time.Time
	Last   time.Time
}

// alerts đọc mọi cảnh báo, xếp theo địa chỉ rồi loại.
func (w *retroWorld) alerts(t *testing.T) []lateAlert {
	t.Helper()
	rows, err := w.conn.Query(t.Context(), `SELECT entity_values[1], run_kind, event_count, first_event_time, last_event_time
		FROM siem.alerts ORDER BY entity_values[1], run_kind`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lateAlert])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// brief viết các cảnh báo gọn thành "địa chỉ loại số", để so một lần.
func brief(alerts []lateAlert) string {
	out := make([]string, len(alerts))
	for i, a := range alerts {
		out[i] = fmt.Sprintf("%s %s %d", a.IP, a.Kind, a.Events)
	}
	return strings.Join(out, "; ")
}

// live ghi một lần khớp của đường chạy thường cho địa chỉ ip, cửa sổ năm phút kết thúc ở end.
func (w *retroWorld) live(t *testing.T, ip string, end time.Time) alert.Outcome {
	t.Helper()
	var outcome alert.Outcome
	err := pgx.BeginFunc(t.Context(), w.app, func(tx pgx.Tx) (err error) {
		_, outcome, err = alert.NewStore(tx).Record(t.Context(), w.identity.ID, alert.Firing{
			RuleID: retroRuleID, RuleVersion: 2, RuleName: "r", Severity: alert.SeverityHigh, RuleQuery: "q",
			Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}}, WindowStart: end.Add(-5 * time.Minute), WindowEnd: end,
			EventCount: 1, FirstEventTime: end.Add(-time.Minute), LastEventTime: end.Add(-time.Minute), SourceIDs: []string{"bastion"},
			Cooldown: time.Hour, Additive: true,
		})
		return err
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return outcome
}

// TestRetro_ThreeDaysAgo: thêm vào danh sách một địa chỉ đã có trong log ba ngày trước thì đúng một cảnh báo "phát hiện
// muộn", với tổng số sự kiện và tối đa 100 tín hiệu (mới nhất), tín hiệu mang dòng của danh sách. Chờ đủ mười phút mới
// dò; bản đã dò không được dò lại.
func TestRetro_ThreeDaysAgo(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	w.login(t, "198.51.100.7", 72*time.Hour, 2)
	recent := w.login(t, "45.9.1.2", 72*time.Hour, 150)
	w.login(t, "10.0.1.5", 72*time.Hour, 5)

	// Lần đầu: mọi mục đang có cũng được tìm một lần.
	w.feed(t, "198.51.100.7")
	report, _ := w.run(t)
	if len(report.Lists) != 1 || report.Lists[0].Waiting != detect.RetroWaitVersion || report.Lists[0].Version != 1 {
		t.Fatalf("chưa đủ mười phút mà báo cáo là %+v", report.Lists)
	}
	if got := w.alerts(t); len(got) != 0 {
		t.Fatalf("chưa đủ mười phút đã có cảnh báo: %s", brief(got))
	}
	w.age(t)
	w.finish(t)
	if got, want := brief(w.alerts(t)), "198.51.100.7 backmatch 2"; got != want {
		t.Fatalf("sau bản 1: %q, muốn %q", got, want)
	}

	// Bản 2 thêm một địa chỉ: chỉ địa chỉ mới ra cảnh báo.
	w.feed(t, "198.51.100.7", "45.9.1.2")
	w.scan(t)
	got := w.alerts(t)
	if want := "198.51.100.7 backmatch 2; 45.9.1.2 backmatch 150"; brief(got) != want {
		t.Fatalf("sau bản 2: %q, muốn %q", brief(got), want)
	}
	newest, oldest := recent[0].Time.AsTime(), recent[len(recent)-1].Time.AsTime()
	if a := got[1]; !a.First.Equal(oldest) || !a.Last.Equal(newest) {
		t.Errorf("cảnh báo từ %s tới %s, muốn %s tới %s", a.First, a.Last, oldest, newest)
	}
	// 2 của bản 1, và 100 mới nhất trong 150 của bản 2.
	if n := w.number(t, "SELECT count(*) FROM siem.rule_signals WHERE rule_id = $1", retroRuleID); n != 102 {
		t.Errorf("%d dấu tín hiệu, muốn 102", n)
	}
	if n := w.sink.distinct(); n != 102 || w.sink.count() != 102 {
		t.Errorf("%d tín hiệu khác nhau trên %d lần ghi, muốn 102 và 102", n, w.sink.count())
	}
	for _, sig := range w.sink.all()[2:] {
		if sig.At.Before(newest.Add(-99*time.Millisecond)) || len(sig.FeedHits) != 1 || sig.FeedHits[0].Key != "45.9.1.2" ||
			sig.FeedHits[0].Sources != "spamhaus_drop" || len(sig.Lookups) != 1 || sig.Lookups[0].Version != 2 {
			t.Fatalf("tín hiệu muộn lạc: giờ %s, dòng %+v, bảng %+v", sig.At, sig.FeedHits, sig.Lookups)
		}
	}
	// Đã dò xong bản 2: chạy thêm không làm gì, và một bản không thêm gì cũng không ra gì.
	w.run(t)
	w.feed(t, "45.9.1.2")
	w.scan(t)
	if after := w.alerts(t); brief(after) != brief(got) {
		t.Errorf("bản không thêm mục nào mà cảnh báo đổi: %q", brief(after))
	}
	if n := w.number(t, "SELECT scanned_version FROM siem.retro_state WHERE table_name = 'ip_xau'"); n != 3 {
		t.Errorf("bản đã dò là %d, muốn 3", n)
	}
}

// TestRetro_Once_INV05: tiến trình chết ngay trước khi một bước được ghi nhận, sau khi tín hiệu đã vào events.norm; làm
// lại thì không có cảnh báo thứ hai, không đếm hai lần, và tín hiệu mang đúng mã cũ. Cảnh báo ở đây được dựng qua hai
// bước (hai ngày), và chết ở cả bước tạo nó lẫn bước cộng vào nó.
func TestRetro_Once_INV05(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	w.login(t, "45.9.1.2", 72*time.Hour, 3)
	w.login(t, "45.9.1.2", 240*time.Hour, 1)
	w.feed(t, "45.9.1.2")
	w.run(t)
	w.age(t)

	killed := map[int]bool{} // tổng số sự kiện muộn mà tiến trình đã một lần chết ngay trước khi ghi nhận
	w.die = func(ctx context.Context, tx pgx.Tx) error {
		var total int
		if err := tx.QueryRow(ctx, "SELECT coalesce(sum(event_count), 0) FROM siem.alerts").Scan(&total); err != nil {
			return err
		}
		if total > 0 && !killed[total] {
			killed[total] = true
			return errKilled
		}
		return nil
	}
	deaths := 0
	for {
		out, err := w.retro.Run(t.Context(), w.commit)
		if errors.Is(err, errKilled) {
			deaths++
			w.restart()
			continue
		}
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if report, _ := out.Report.(detect.RetroReport); len(report.Lists) == 0 {
			break
		}
	}
	if deaths != 2 {
		t.Fatalf("chết %d lần, muốn 2 (bước tạo cảnh báo và bước cộng thêm)", deaths)
	}
	if got, want := brief(w.alerts(t)), "45.9.1.2 backmatch 4"; got != want {
		t.Errorf("cảnh báo %q, muốn %q", got, want)
	}
	if n := w.number(t, "SELECT count(*) FROM siem.rule_signals"); n != 4 {
		t.Errorf("%d dấu tín hiệu, muốn 4", n)
	}
	// Ghi lại là có, cùng mã: kho gộp chúng.
	if w.sink.distinct() != 4 || w.sink.count() != 8 {
		t.Errorf("%d mã tín hiệu trên %d lần ghi, muốn 4 mã và 8 lần", w.sink.distinct(), w.sink.count())
	}
	if n := w.number(t, "SELECT matches::int FROM siem.rule_state WHERE rule_id = $1", retroRuleID); n != 4 {
		t.Errorf("số khớp của luật là %d, muốn 4", n)
	}
}

// TestRetro_Lane: còn luật theo lịch quá hạn hơn 30 giây thì dò lùi không làm bước nào; hết quá hạn thì đi tiếp. Luật
// đang bị ngắt không tính: nó không chạy dù dò lùi có nhường hay không.
func TestRetro_Lane(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	w.create(t, []byte(`id: lich-thu
version: 1
name: Luật theo lịch của bài
severity: low
mode: record
every: 1m
window: 5m
entity: [user.name]
query: class_uid=3002
`))
	w.exec1(t, `INSERT INTO siem.rule_state (rule_id, rule_version, covered_until, next_run_at)
		VALUES ('lich-thu', 1, now(), now() - interval '5 minutes')`)
	w.login(t, "45.9.1.2", 72*time.Hour, 3)
	w.feed(t, "45.9.1.2")
	w.run(t)
	w.age(t)

	report, again := w.run(t)
	if again || len(report.Lists) != 1 || report.Lists[0].Waiting != detect.RetroWaitLane || report.Lists[0].Steps != 0 {
		t.Fatalf("luật theo lịch đang trễ mà báo cáo là %+v, chạy tiếp %v", report.Lists, again)
	}
	if got := w.alerts(t); len(got) != 0 {
		t.Fatalf("đã dò khi đang phải nhường: %s", brief(got))
	}

	// Vẫn trễ giờ hẹn nhưng đã bị ngắt: không còn gì để nhường.
	w.exec1(t, "UPDATE siem.rule_state SET disabled_at = now() WHERE rule_id = 'lich-thu'")
	w.finish(t)
	if got, want := brief(w.alerts(t)), "45.9.1.2 backmatch 3"; got != want {
		t.Errorf("cảnh báo %q, muốn %q", got, want)
	}
}

// TestRetro_NotMergedWithLive: cảnh báo muộn và cảnh báo thường của cùng luật, cùng thực thể không bao giờ nhập vào
// nhau, dù cái nào có trước. Cửa sổ của cảnh báo muộn phủ tới gần hiện tại, nên đây đúng là chỗ phép gộp sẽ nuốt.
func TestRetro_NotMergedWithLive(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	w.login(t, "45.9.1.2", 72*time.Hour, 3)
	w.login(t, "45.9.1.3", 72*time.Hour, 2)
	// Địa chỉ .2 đang có cảnh báo thường còn trong thời gian nguội lúc dò lùi chạy.
	if got := w.live(t, "45.9.1.2", w.clock); got != alert.Created {
		t.Fatalf("cảnh báo thường đầu tiên: %v", got)
	}
	w.feed(t, "45.9.1.2", "45.9.1.3")
	w.scan(t)
	if got, want := brief(w.alerts(t)), "45.9.1.2 backmatch 3; 45.9.1.2 live 1; 45.9.1.3 backmatch 2"; got != want {
		t.Fatalf("sau dò lùi: %q, muốn %q", got, want)
	}
	// Địa chỉ .3 chỉ có cảnh báo muộn: lần khớp thường mở cảnh báo mới, không chui vào đó. Lần sau nhập vào cảnh báo mới.
	if got := w.live(t, "45.9.1.3", w.clock); got != alert.Created {
		t.Errorf("lần khớp thường sau cảnh báo muộn: %v, muốn Created", got)
	}
	if got := w.live(t, "45.9.1.3", w.clock.Add(5*time.Minute)); got != alert.Updated {
		t.Errorf("lần khớp thường tiếp theo: %v, muốn Updated", got)
	}
	want := "45.9.1.2 backmatch 3; 45.9.1.2 live 1; 45.9.1.3 backmatch 2; 45.9.1.3 live 2"
	if got := brief(w.alerts(t)); got != want {
		t.Errorf("cuối cùng: %q, muốn %q", got, want)
	}
}

// TestRetro_SkipsSignalled: sự kiện đã có tín hiệu của luật (đường thường đã báo nó lúc nó tới) không được đếm hay ghi
// lại; thực thể mà mọi sự kiện đều đã báo thì không có cảnh báo muộn.
func TestRetro_SkipsSignalled(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	partly := w.login(t, "45.9.1.2", 72*time.Hour, 3)
	all := w.login(t, "45.9.1.3", 72*time.Hour, 2)
	for _, ev := range append([]*eventv1.NormalizedEvent{partly[0]}, all...) {
		id := ids.InstantSignalID(w.identity.ID, retroRuleID, ids.EventID(ev.EventId))
		w.exec1(t, "INSERT INTO siem.rule_signals (signal_id, rule_id, window_end, written) VALUES ($1, $2, now(), 1)",
			id[:], retroRuleID)
	}
	w.feed(t, "45.9.1.2", "45.9.1.3")
	w.scan(t)
	if got, want := brief(w.alerts(t)), "45.9.1.2 backmatch 2"; got != want {
		t.Errorf("cảnh báo %q, muốn %q", got, want)
	}
	if n := w.sink.count(); n != 2 {
		t.Errorf("%d tín hiệu được ghi, muốn 2", n)
	}
}

// TestRetro_ModeAndException: dò lùi theo đúng chế độ và ngoại lệ của luật như khi luật chạy thường. Chế độ ghi nhận chỉ
// ghi tín hiệu; ngoại lệ còn hạn chặn cảnh báo của thực thể nó nêu, tín hiệu vẫn được ghi kèm mã ngoại lệ.
func TestRetro_ModeAndException(t *testing.T) {
	t.Parallel()
	const exception = "11111111-2222-3333-4444-555555555555"
	for name, tt := range map[string]struct {
		mode    detect.Mode
		blocked string // địa chỉ có ngoại lệ; rỗng là không có
		want    string
	}{
		"ghi nhận": {mode: detect.ModeRecord, want: ""},
		"ngoại lệ": {mode: detect.ModeAlert, blocked: "45.9.1.3", want: "45.9.1.2 backmatch 2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRetroWorld(t)
			w.rule(t, tt.mode)
			if tt.blocked != "" {
				w.exec1(t, `INSERT INTO siem.exceptions (exception_id, rule_id, condition, reason, author, expires_at)
					VALUES ($1, $2, $3, 'máy quét của mình', 'test', now() + interval '1 day')`,
					exception, retroRuleID, "src_endpoint.ip="+tt.blocked)
			}
			w.login(t, "45.9.1.2", 72*time.Hour, 2)
			w.login(t, "45.9.1.3", 72*time.Hour, 2)
			w.feed(t, "45.9.1.2", "45.9.1.3")
			w.scan(t)
			if got := brief(w.alerts(t)); got != tt.want {
				t.Errorf("cảnh báo %q, muốn %q", got, tt.want)
			}
			if n := w.number(t, "SELECT count(*) FROM siem.rule_signals"); n != 4 {
				t.Errorf("%d dấu tín hiệu, muốn 4", n)
			}
			blocked := 0
			for _, sig := range w.sink.all() {
				if sig.Exception.String() == exception {
					blocked++
				}
			}
			if want := map[bool]int{true: 2, false: 0}[tt.blocked != ""]; blocked != want {
				t.Errorf("%d tín hiệu mang mã ngoại lệ, muốn %d", blocked, want)
			}
		})
	}
}

// slowDay là kho sự kiện luôn chạm trần thời gian ở những câu có khoảng giờ chứa at, và chạy thật ở mọi câu khác.
type slowDay struct {
	query.Scanner
	at time.Time
}

// Scan thực hiện query.Scanner.
func (s slowDay) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	if p.Range.From.After(s.at) || !p.Range.To.After(s.at) {
		return s.Scanner.Scan(ctx, p)
	}
	return func(yield func(query.Row, error) bool) {
		yield(query.Row{}, &query.LimitError{Limit: query.LimitTime})
	}
}

// TestRetro_StoreLimit_INV10: một ngày mà câu luôn chạm trần của kho được thử ba lần rồi bỏ, thành một khoảng hở "limit"
// của luật; những ngày khác vẫn được dò, và lượt dò vẫn xong. Không thì một ngày quá lớn chặn mọi bản danh sách sau.
func TestRetro_StoreLimit_INV10(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	w.rule(t, detect.ModeAlert)
	w.login(t, "45.9.1.2", 72*time.Hour, 3)
	w.login(t, "45.9.1.2", 240*time.Hour, 1)
	w.retro = w.service.Retro(slowDay{Scanner: w.store.Background(), at: w.clock.Add(-72 * time.Hour)}, w.lists)
	w.feed(t, "45.9.1.2")
	w.run(t)
	w.age(t)

	failures := 0
	for range 10 {
		out, err := w.retro.Run(t.Context(), w.commit)
		if err != nil {
			if _, limited := errors.AsType[*query.LimitError](err); !limited {
				t.Fatalf("Run: %v", err)
			}
			failures++
			continue
		}
		if report, _ := out.Report.(detect.RetroReport); len(report.Lists) == 0 {
			break
		}
	}
	if failures != 2 {
		t.Errorf("%d lượt lỗi trước khi bỏ ngày, muốn 2", failures)
	}
	if got, want := brief(w.alerts(t)), "45.9.1.2 backmatch 1"; got != want {
		t.Errorf("cảnh báo %q, muốn %q: ngày khác vẫn phải được dò", got, want)
	}
	if n := w.number(t, "SELECT count(*) FROM siem.rule_gaps WHERE rule_id = $1 AND reason = 'limit'", retroRuleID); n != 1 {
		t.Errorf("%d khoảng hở, muốn 1", n)
	}
}

// TestLookup_KeepsRetroVersions: bản đã dò và bản đang dò không bị xoá khi quá hạn giữ, ở cả hai đường nạp (siemctl và
// việc tải danh sách), còn nguyên ở ClickHouse; bản không ai trỏ tới vẫn được dọn như trước. Dò xong thì bản mốc cũ được
// nhả.
func TestLookup_KeepsRetroVersions(t *testing.T) {
	t.Parallel()
	w := newRetroWorld(t)
	// versions trả các bản ip_xau còn trong PostgreSQL.
	versions := func() string {
		t.Helper()
		var out string
		if err := w.conn.QueryRow(t.Context(), "SELECT string_agg(version::text, ',' ORDER BY version) FROM siem.lookup_versions").Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// expire làm mọi bản đã bị thay quá hạn giữ một giờ.
	expire := func() {
		t.Helper()
		w.exec1(t, "UPDATE siem.lookup_versions SET superseded_at = superseded_at - interval '2 hours'")
	}
	// Chưa có luật nào tra bảng: lượt dò mở ra rồi đứng chờ, nên trạng thái trỏ vào bản nào thì ở yên bản đó.
	w.feed(t, "192.0.2.1")
	w.run(t)
	w.age(t)
	w.exec1(t, "UPDATE siem.retro_state SET scanned_version = 1, target_version = NULL, target_ready_at = NULL, target_from = NULL")
	w.feed(t, "192.0.2.2")
	w.run(t) // đích là bản 2, mốc là bản 1
	w.feed(t, "192.0.2.3")
	w.feed(t, "192.0.2.4")
	// Lượt chưa bắt đầu thì đích được đổi sang bản mới nhất khi việc chạy; bài giữ đích ở 2 bằng cách không chạy nữa.
	expire()
	w.feed(t, "192.0.2.5")
	if got := versions(); got != "1,2,4,5" {
		t.Fatalf("còn các bản %s, muốn 1,2 (dò lùi giữ), 4 (vừa bị thay) và 5", got)
	}
	// Đường nạp của việc tải danh sách: hàm SQL, chạy bằng role của nó.
	expire()
	w.exec1(t, `SELECT siem.lookup_load_feed('ip_xau', 0, '{dia_chi,nguon,ngay_them}', sha256('x'), ''::bytea)`)
	if got := versions(); got != "1,2,5,6" {
		t.Fatalf("sau lookup_load_feed còn %s, muốn 1,2,5,6", got)
	}
	// Bản giữ lại còn đọc được từ ClickHouse bằng đúng câu mà dò lùi đẩy xuống.
	w.exec1(t, "UPDATE siem.lookup_versions SET state = 'rejected' WHERE version = 6")
	w.publish(t)
	got := w.admin(t, `SELECT toString(countIf(startsWith(dictionary, 'lk_ip_xau_v1_'))) || ',' ||
		toString(countIf(startsWith(dictionary, 'lk_ip_xau_v3_'))) FROM lookup_rows`)
	if len(got) != 1 || got[0] != "1,0" {
		t.Errorf("số dòng của bản 1 và bản 3 ở ClickHouse: %v, muốn 1,0", got)
	}
	// Dò xong bản 2: bản 1 không còn là mốc của ai, lần nạp sau dọn nó.
	w.exec1(t, "UPDATE siem.retro_state SET scanned_version = 2, target_version = NULL, target_ready_at = NULL, target_from = NULL")
	expire()
	w.feed(t, "192.0.2.6")
	if got := versions(); strings.HasPrefix(got, "1,") || !strings.HasPrefix(got, "2,") {
		t.Errorf("sau khi dò xong bản 2 còn %s, muốn bản 1 đã đi và bản 2 ở lại", got)
	}
}
