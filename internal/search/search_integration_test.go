//go:build integration

package search_test

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: search.Service trên PostgreSQL thật (đăng nhập bằng siem_api) và ClickHouse thật (tài khoản siem_search), như
// trong target api. Chỉ kho sự kiện được giả khi bài cần một lỗi mà kho thật không tạo ra được theo ý.

// waitLimit là hạn của mọi phép chờ trong các bài này.
const waitLimit = 60 * time.Second

// world là một bản cài thu nhỏ của một bài: hai kho thật, và một Service đọc chúng.
type world struct {
	admin  *pgx.Conn      // tài khoản quản trị PostgreSQL, để dựng người và làm hỏng dữ liệu
	dsn    logging.Secret // DSN quản trị của database PostgreSQL của bài
	pool   *pgxpool.Pool  // role siem_api
	db     string         // database ClickHouse của bài
	owners *auth.Authenticator
	cfg    search.Config
	svc    *search.Service
}

// newWorld dựng world. edit đổi cấu hình của Service trước khi dựng; Service chưa chạy, gọi start để chạy.
func newWorld(t *testing.T, edit ...func(*search.Config)) *world {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, dsn)
	admin, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	pool, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(pool.Close)
	w := &world{admin: admin, dsn: dsn, pool: pool, db: chtest.Database(t)}
	// Câu tìm chỉ hỏi Current, không đụng khoá TOTP, nên khoá bản cài để trống.
	w.owners = auth.NewAuthenticator(pool, audit.NewFolder(audit.Writer(pool), slog.New(slog.DiscardHandler)), secretbox.Key{}, nil)
	kept := openEvents(t, chtest.Config(w.db, "siem_search"))
	w.cfg = search.Config{
		DB: pool, Store: query.Store{Scanner: kept, Aggregator: kept}, Lookup: kept, Owners: w.owners, Progress: chquery.WithProgress,
		Limits: search.DefaultLimits(install.Lab), Log: slog.New(slog.DiscardHandler),
	}
	for _, e := range edit {
		e(&w.cfg)
	}
	w.cfg.Metrics = prometheus.NewRegistry()
	if w.svc, err = search.New(w.cfg); err != nil {
		t.Fatalf("search.New: %v", err)
	}
	if err := w.svc.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	return w
}

// openEvents mở bộ đọc kho theo cfg mà chưa kết nối, như api làm, và đóng nó khi bài xong.
func openEvents(t *testing.T, cfg chquery.Config) *storage.Events {
	t.Helper()
	client, err := chquery.OpenLazy(cfg)
	if err != nil {
		t.Fatalf("chquery.OpenLazy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return storage.NewEvents(client)
}

// start chạy vòng nhận câu tới khi bài xong.
func (w *world) start(t *testing.T) {
	t.Helper()
	run(t, w.svc)
}

// run chạy vòng nhận của svc. Hàm trả về dừng nó và chờ nó về; bài không gọi thì t.Cleanup gọi.
func run(t *testing.T, svc *search.Service) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	t.Cleanup(stop)
	return stop
}

// instance dựng thêm một bản api trên cùng hai kho. Pool PostgreSQL của nó đi qua một proxy riêng, để bài cắt đường của
// đúng bản đó; chưa chạy, gọi run.
func (w *world) instance(t *testing.T, edit ...func(*search.Config)) (*search.Service, *testkit.Proxy) {
	t.Helper()
	u, err := url.Parse(testkit.PostgresDSNAs(t, w.dsn, "siem_api", testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	proxy := testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	pool, err := pgdb.Open(t.Context(), logging.Secret(u.String()))
	if err != nil {
		t.Fatalf("pool qua proxy: %v", err)
	}
	t.Cleanup(pool.Close)
	cfg := w.cfg
	cfg.DB = pool
	for _, e := range edit {
		e(&cfg)
	}
	cfg.Metrics = prometheus.NewRegistry()
	svc, err := search.New(cfg)
	if err != nil {
		t.Fatalf("search.New: %v", err)
	}
	return svc, proxy
}

// exec chạy một câu SQL bằng tài khoản quản trị PostgreSQL.
func (w *world) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := w.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// count trả một con số của PostgreSQL.
func (w *world) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.admin.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// user thêm một người mang vai trò role và trả danh tính của họ như một yêu cầu thật sẽ thấy. sources khác nil thì tạo
// vai trò riêng "r-<login>" chỉ xem những nguồn đó.
func (w *world) user(t *testing.T, login, role string, sources []string) auth.Principal {
	t.Helper()
	if sources != nil {
		role = "r-" + login
		w.exec(t, "INSERT INTO siem.roles (role_id, permissions, source_ids) VALUES ($1, '{events.search}', $2)", role, sources)
	}
	id := uuid.New()
	// Ai cũng được cho sẵn ô mã hai lớp: quản trị chưa có nó thì không còn quyền nào (LLD 10 mục 3.1), và câu tìm chỉ
	// xét ô đó khác NULL.
	w.exec(t, "INSERT INTO siem.users (user_id, login, role_id, totp_secret) VALUES ($1, $2, $3, '\\x00')", id, login, role)
	return w.who(t, id)
}

// who đọc lại quyền hiện tại của một người, như yêu cầu kế tiếp của họ.
func (w *world) who(t *testing.T, id uuid.UUID) auth.Principal {
	t.Helper()
	p, err := w.owners.Current(t.Context(), id, uuid.Nil)
	if err != nil || !p.Known() {
		t.Fatalf("Current(%s) = %+v, %v", id, p, err)
	}
	return p
}

// seed ghi n sự kiện trong một giờ qua, chia đều cho ba nguồn web-01, db-01 và audit, mười người dùng u0 đến u9.
func (w *world) seed(t *testing.T, n int) {
	t.Helper()
	testkit.ClickHouseExec(t, fmt.Sprintf(`INSERT INTO %s.events (event_id, source_id, time, received_at, expires_at, user_name, raw_data)
SELECT toFixedString(leftPad(toString(number), 16, '0'), 16), arrayElement(['web-01', 'db-01', 'audit'], number %% 3 + 1),
    now64(3) - toIntervalMillisecond(number %% 3000000 + 1000), now64(3), now() + INTERVAL 1 DAY,
    concat('u', toString(number %% 10)), concat('line ', toString(number))
FROM numbers(%d)`, w.db, n))
}

// create đặt câu q trên một giờ qua.
func (w *world) create(t *testing.T, by auth.Principal, q string) search.Search {
	t.Helper()
	s, err := w.svc.Create(t.Context(), by, search.Request{Query: q, Earliest: "-1h"}, search.Origin{ClientIP: netip.MustParseAddr("192.0.2.7"), RequestID: "r-1"})
	if err != nil {
		t.Fatalf("Create(%q): %v", q, err)
	}
	return s
}

// wait chờ câu id rời queued và running rồi trả nó.
func (w *world) wait(t *testing.T, by auth.Principal, id uuid.UUID) search.Search {
	t.Helper()
	// Không chờ ngắn hơn hạn chạy của chính câu: bài nới hạn đó vì -race trên máy CI chậm thì hàm đợi phải nới theo.
	limit := max(waitLimit, w.cfg.Limits.Timeout+10*time.Second)
	for deadline := time.Now().Add(limit); ; time.Sleep(20 * time.Millisecond) {
		s, err := w.svc.Get(t.Context(), by, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if s.State != search.Queued && s.State != search.Running {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("câu vẫn %s sau %s", s.State, limit)
		}
	}
}

// done đặt câu q, chờ xong và đòi nó thành công.
func (w *world) done(t *testing.T, by auth.Principal, q string) search.Search {
	t.Helper()
	s := w.wait(t, by, w.create(t, by, q).ID)
	if s.State != search.Done {
		t.Fatalf("%q = %s %s %q, muốn done", q, s.State, s.ErrorCode, s.ErrorText)
	}
	return s
}

// column trả cột thứ col của mọi trang của câu id, đã xếp.
func (w *world) column(t *testing.T, by auth.Principal, id uuid.UUID, col int) []string {
	t.Helper()
	var out []string
	for page := 0; ; {
		p, err := w.svc.Page(t.Context(), by, id, page)
		if err != nil {
			t.Fatalf("Page(%d): %v", page, err)
		}
		for _, row := range p.Rows {
			out = append(out, row[col])
		}
		if p.Next == 0 {
			slices.Sort(out)
			return out
		}
		page = p.Next
	}
}

// lastSearchSQL trả câu SQL gần nhất mà tài khoản siem_search đã chạy trên database của bài.
func (w *world) lastSearchSQL(t *testing.T) string {
	t.Helper()
	testkit.ClickHouseExec(t, "SYSTEM FLUSH LOGS")
	return testkit.ClickHouseExec(t, fmt.Sprintf(`SELECT query FROM system.query_log
WHERE type = 'QueryFinish' AND user = 'siem_search' AND current_database = '%s' ORDER BY query_start_time_microseconds DESC LIMIT 1`, w.db))
}

// TestSearch_ScopeInPlan_Nano16: phạm vi nguồn nằm trong câu SQL gửi đi chứ không chỉ lọc sau; nguồn audit chỉ đọc được
// khi có audit.read; người bị thu bớt quyền sau đó không mở lại được kết quả cũ, và người khác không mở được gì.
func TestSearch_ScopeInPlan_Nano16(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.seed(t, 30)
	w.start(t)
	const q = "* | stats count() by source_id"
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)
	viewer := w.user(t, "xem-1", auth.RoleViewer, nil)
	narrow := w.user(t, "hep-1", "", []string{"web-01"})

	cases := []struct {
		name    string
		by      auth.Principal
		sources []string
		sql     string // điều kiện nguồn phải có trong câu SQL; rỗng là không được có
	}{
		{"admin thấy cả nguồn kiểm toán", boss, []string{"audit", "db-01", "web-01"}, ""},
		{"xem mọi nguồn mà thiếu audit.read", viewer, []string{"db-01", "web-01"}, "source_id NOT IN"},
		{"vai trò một nguồn", narrow, []string{"web-01"}, "source_id IN"},
	}
	results := map[string]search.Search{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := w.done(t, c.by, q)
			results[c.by.Actor] = s
			if diff := cmp.Diff(c.sources, w.column(t, c.by, s.ID, 0)); diff != "" {
				t.Errorf("nguồn trong kết quả (-muốn +nhận):\n%s", diff)
			}
			sql := w.lastSearchSQL(t)
			switch {
			case c.sql == "" && (strings.Contains(sql, "source_id IN") || strings.Contains(sql, "source_id NOT IN")):
				t.Errorf("câu SQL của người xem mọi nguồn có điều kiện nguồn:\n%s", sql)
			case c.sql != "" && !strings.Contains(sql, c.sql):
				t.Errorf("câu SQL thiếu %q:\n%s", c.sql, sql)
			}
		})
	}

	hidden := func(name string, by auth.Principal, id uuid.UUID) {
		t.Helper()
		if _, err := w.svc.Get(t.Context(), by, id); !errors.Is(err, search.ErrNotFound) {
			t.Errorf("%s: Get = %v, muốn ErrNotFound", name, err)
		}
		if _, err := w.svc.Page(t.Context(), by, id, 0); !errors.Is(err, search.ErrNotFound) {
			t.Errorf("%s: Page = %v, muốn ErrNotFound", name, err)
		}
	}
	hidden("câu của người khác", narrow, results[boss.Actor].ID)
	hidden("người xem hỏi câu của admin", viewer, results[boss.Actor].ID)

	w.exec(t, "UPDATE siem.users SET role_id = 'r-hep-1' WHERE user_id = $1", viewer.UserID)
	hidden("người xem bị thu còn một nguồn", w.who(t, viewer.UserID), results[viewer.Actor].ID)
	w.exec(t, "UPDATE siem.users SET role_id = 'viewer' WHERE user_id = $1", boss.UserID)
	hidden("admin bị hạ, câu đã đọc nguồn kiểm toán", w.who(t, boss.UserID), results[boss.Actor].ID)
	if _, err := w.svc.Get(t.Context(), narrow, results[narrow.Actor].ID); err != nil {
		t.Errorf("người không bị đổi quyền mất kết quả của mình: %v", err)
	}
}

// TestSearch_Event: một sự kiện đọc được đúng theo nguồn mà câu tìm của người đó đọc được, kể cả nguồn kiểm toán; nguồn
// khác trả như không có sự kiện đó.
func TestSearch_Event(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.seed(t, 3) // sự kiện số 1 thuộc db-01, số 2 thuộc audit, số 0 thuộc web-01
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)
	viewer := w.user(t, "xem-1", auth.RoleViewer, nil)
	narrow := w.user(t, "hep-1", "", []string{"web-01"})

	// Lấy mã và giờ thật bằng câu tìm của admin.
	w.start(t)
	s := w.done(t, boss, "*")
	page, err := w.svc.Page(t.Context(), boss, s.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	bySource := map[string][]string{} // nguồn → dòng (cột 0 giờ, 1 mã, 2 nguồn)
	for _, row := range page.Rows {
		bySource[row[2]] = row
	}

	for _, c := range []struct {
		name   string
		by     auth.Principal
		source string
		found  bool
	}{
		{"admin đọc nguồn kiểm toán", boss, "audit", true},
		{"thiếu audit.read", viewer, "audit", false},
		{"mọi nguồn khác", viewer, "db-01", true},
		{"trong phạm vi", narrow, "web-01", true},
		{"ngoài phạm vi", narrow, "db-01", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := bySource[c.source]
			at, err := time.Parse(time.RFC3339Nano, row[0])
			if err != nil {
				t.Fatal(err)
			}
			rec, err := w.svc.Event(t.Context(), c.by, at, row[1])
			switch {
			case c.found && (err != nil || rec.Row.Values[query.FieldSourceID] != c.source):
				t.Errorf("Event = %+v, %v", rec.Row.Values[query.FieldSourceID], err)
			case !c.found && !errors.Is(err, search.ErrNoEvent):
				t.Errorf("Event = %v, muốn ErrNoEvent", err)
			}
		})
	}
}

// TestSearch_AuditedOnce: một lần đặt câu để lại đúng một dòng events.search mang nguyên câu, không mang kết quả; câu
// sai bị từ chối kèm vị trí và không để lại gì.
func TestSearch_AuditedOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	s := w.create(t, by, `user.name=root | stats count() by source_id`)
	var actor, object, detail string
	err := w.admin.QueryRow(t.Context(), "SELECT actor, object, detail FROM siem.audit_log WHERE action = 'events.search'").Scan(&actor, &object, &detail)
	if err != nil || actor != "truc-1" || object != s.ID.String() || !strings.Contains(detail, `"query":"user.name=root | stats count() by source_id"`) {
		t.Errorf("dòng kiểm toán %q %q %s, %v", actor, object, detail, err)
	}
	var syntax *query.SyntaxError
	if _, err := w.svc.Create(t.Context(), by, search.Request{Query: "user.name=root | stats sum(x)"}, search.Origin{}); !errors.As(err, &syntax) || syntax.Pos == 0 {
		t.Errorf("câu sai = %v, muốn SyntaxError kèm vị trí", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'events.search'"); n != 1 {
		t.Errorf("%d dòng kiểm toán, muốn 1", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.searches"); n != 1 {
		t.Errorf("%d câu, muốn 1", n)
	}
}

// scanFunc là một query.Scanner làm đúng việc hàm bảo, để bài tạo được những lỗi kho thật không tạo theo ý.
type scanFunc func(ctx context.Context, yield func(query.Row, error) bool)

// Scan cài query.Scanner.
func (f scanFunc) Scan(ctx context.Context, _ query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) { f(ctx, yield) }
}

// oneRow là một dòng hợp lệ của nguồn web-01, một phút trước.
func oneRow() query.Row {
	r := query.Row{Time: time.Now().Add(-time.Minute)}
	r.Values[query.FieldSourceID], r.Values[query.FieldEventID] = "web-01", strings.Repeat("ab", 16)
	return r
}

// failAfterOne đưa một dòng rồi đứt với lỗi err.
func failAfterOne(err error) scanFunc {
	return func(_ context.Context, yield func(query.Row, error) bool) {
		if yield(oneRow(), nil) {
			yield(query.Row{}, err)
		}
	}
}

// TestSearch_StoreDown_INV06: đọc kho không xong thì câu là failed kèm lý do, không bao giờ là một bảng thiếu hay rỗng.
func TestSearch_StoreDown_INV06(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, code string
		store      func(t *testing.T) query.Store
	}{
		{"kho không nối được", search.CodeStoreUnavailable, func(t *testing.T) query.Store {
			cfg := chtest.Config("siem", "siem_search")
			cfg.Addr = []string{"127.0.0.1:1"}
			kept := openEvents(t, cfg)
			return query.Store{Scanner: kept, Aggregator: kept}
		}},
		{"kho đứt giữa chừng", search.CodeStoreUnavailable, func(*testing.T) query.Store {
			return query.Store{Scanner: failAfterOne(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET})}
		}},
		{"chạm trần bộ nhớ", search.CodeLimitMemory, func(*testing.T) query.Store {
			return query.Store{Scanner: failAfterOne(&query.LimitError{Limit: query.LimitMemory, Err: errors.New("code 241")})}
		}},
		{"chạm trần thời gian", search.CodeLimitTime, func(*testing.T) query.Store {
			return query.Store{Scanner: failAfterOne(&query.LimitError{Limit: query.LimitTime, Err: errors.New("code 159")})}
		}},
		{"lỗi lạ", search.CodeInternal, func(*testing.T) query.Store {
			return query.Store{Scanner: failAfterOne(errors.New("cột sai kiểu"))}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, func(cfg *search.Config) { cfg.Store = c.store(t) })
			w.start(t)
			by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
			s := w.wait(t, by, w.create(t, by, "*").ID)
			if s.State != search.Failed || s.ErrorCode != c.code || s.ErrorText == "" {
				t.Errorf("trạng thái %s %q %q, muốn failed %q kèm lý do", s.State, s.ErrorCode, s.ErrorText, c.code)
			}
			var notDone *search.NotDoneError
			if _, err := w.svc.Page(t.Context(), by, s.ID, 0); !errors.As(err, &notDone) || notDone.State != search.Failed {
				t.Errorf("Page = %v, muốn NotDoneError{failed}", err)
			}
		})
	}
}

// TestSearch_ResultLost_INV06: bảng kết quả UNLOGGED rỗng sau khi PostgreSQL sập thì câu đã xong nói "kết quả đã mất",
// còn một câu thật sự không có dòng nào vẫn trả được bảng rỗng.
func TestSearch_ResultLost_INV06(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.seed(t, 6)
	w.start(t)
	by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	full := w.done(t, by, "*")
	empty := w.done(t, by, "user.name=khong-co")
	if p, err := w.svc.Page(t.Context(), by, empty.ID, 0); err != nil || len(p.Rows) != 0 || len(p.Columns) == 0 {
		t.Errorf("câu không có dòng nào = %+v, %v; muốn bảng rỗng có tên cột", p, err)
	}
	w.exec(t, "TRUNCATE siem.search_results")
	for name, s := range map[string]search.Search{"có dòng": full, "không dòng": empty} {
		if _, err := w.svc.Page(t.Context(), by, s.ID, 0); !errors.Is(err, search.ErrResultLost) {
			t.Errorf("%s: Page sau khi mất bảng = %v, muốn ErrResultLost", name, err)
		}
	}
}

// TestSearch_PagesAndCaps: kết quả chia trang và đứng yên sau khi lưu; chạm trần dòng hay trần byte thì có cờ nói trần
// nào (INV-10).
func TestSearch_PagesAndCaps(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		rows      int
		bytes     int
		wantPages []int
		wantFlags []string
	}{
		{"vừa trần", 100, 1 << 20, []int{10, 10, 10}, nil},
		{"quá trần dòng", 25, 1 << 20, []int{10, 10, 5}, []string{query.FlagStoredRows}},
		{"quá trần byte", 100, 1 << 10, nil, []string{query.FlagStoredBytes}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, func(cfg *search.Config) {
				cfg.Limits.ResultRows, cfg.Limits.ResultBytes, cfg.Limits.PageRows = c.rows, c.bytes, 10
			})
			w.seed(t, 30)
			w.start(t)
			by := w.user(t, "sep-1", auth.RoleAdmin, nil)
			s := w.done(t, by, "*")
			if diff := cmp.Diff(c.wantFlags, s.Partial, cmpEmpty); diff != "" {
				t.Errorf("cờ (-muốn +nhận):\n%s", diff)
			}
			var pages []int
			total, stored := 0, 0
			for page := 0; ; {
				p, err := w.svc.Page(t.Context(), by, s.ID, page)
				if err != nil {
					t.Fatal(err)
				}
				pages, total = append(pages, len(p.Rows)), total+len(p.Rows)
				for _, row := range p.Rows {
					stored += len(strings.Join(row, ""))
				}
				if p.Next == 0 {
					break
				}
				page = p.Next
			}
			if c.wantPages != nil {
				if diff := cmp.Diff(c.wantPages, pages); diff != "" {
					t.Errorf("số dòng mỗi trang (-muốn +nhận):\n%s", diff)
				}
			} else if total == 0 || total >= 30 || stored > c.bytes {
				t.Errorf("giữ %d dòng, %d byte; muốn một phần của 30 dòng trong %d byte", total, stored, c.bytes)
			}
			// Sự kiện tới sau không đổi kết quả đã lưu: khoảng thời gian và kết quả được chốt một lần.
			w.seedOne(t, strconv.Itoa(31))
			if p, err := w.svc.Page(t.Context(), by, s.ID, 0); err != nil || len(p.Rows) != pages[0] {
				t.Errorf("trang đầu đổi sau khi có sự kiện mới: %d dòng, %v", len(p.Rows), err)
			}
		})
	}
}

// cmpEmpty coi slice nil và slice rỗng là một.
var cmpEmpty = cmp.Comparer(slices.Equal[[]string])

// seedOne ghi thêm một sự kiện mới nhất, event_id lấy từ id.
func (w *world) seedOne(t *testing.T, id string) {
	t.Helper()
	testkit.ClickHouseExec(t, fmt.Sprintf(`INSERT INTO %s.events (event_id, source_id, time, received_at, expires_at, raw_data)
SELECT toFixedString(leftPad('%s', 16, 'x'), 16), 'web-01', now64(3), now64(3), now() + INTERVAL 1 DAY, 'moi'`, w.db, id))
}

// TestSearch_QueueCaps: hàng chờ có trần cho cả bản cài và cho một người, và số câu chạy cùng lúc không vượt trần; câu
// thừa nằm chờ rồi vẫn chạy.
func TestSearch_QueueCaps(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	blocked := scanFunc(func(ctx context.Context, _ func(query.Row, error) bool) {
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Store = query.Store{Scanner: blocked}
		cfg.Limits.Waiting, cfg.Limits.UserWaiting, cfg.Limits.Running, cfg.Limits.PerUser = 3, 2, 1, 1
	})
	a, b := w.user(t, "an-1", auth.RoleAnalyst, nil), w.user(t, "binh-1", auth.RoleAnalyst, nil)
	full := func(name string, by auth.Principal) {
		t.Helper()
		if _, err := w.svc.Create(t.Context(), by, search.Request{Query: "*"}, search.Origin{}); !errors.Is(err, search.ErrQueueFull) {
			t.Errorf("%s: %v, muốn ErrQueueFull", name, err)
		}
	}
	queued := []search.Search{w.create(t, a, "*"), w.create(t, a, "*")}
	full("câu chờ thứ ba của một người", a)
	queued = append(queued, w.create(t, b, "*"))
	full("câu chờ thứ tư của bản cài", b)

	w.start(t)
	deadline := time.Now().Add(waitLimit)
	for w.count(t, "SELECT count(*) FROM siem.searches WHERE state = 'running'") != 1 {
		if time.Now().After(deadline) {
			t.Fatal("không câu nào được nhận")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(1500 * time.Millisecond) // hơn một nhịp nhận: câu thứ hai không được nhận thêm
	if n := w.count(t, "SELECT count(*) FROM siem.searches WHERE state = 'running'"); n != 1 {
		t.Errorf("%d câu đang chạy, trần là 1", n)
	}
	close(release)
	for i, s := range queued {
		by := a
		if i == 2 {
			by = b
		}
		if got := w.wait(t, by, s.ID); got.State != search.Done {
			t.Errorf("câu %d = %s %s", i, got.State, got.ErrorCode)
		}
	}
}

// TestSearch_OwnerLosesAccess_INV09: người đặt câu bị khoá trước khi câu chạy thì câu không chạm kho.
func TestSearch_OwnerLosesAccess_INV09(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Store = query.Store{Scanner: scanFunc(func(context.Context, func(query.Row, error) bool) {
			t.Error("câu của người đã bị khoá vẫn đọc kho")
		})}
	})
	by := w.user(t, "nghi-1", auth.RoleAnalyst, nil)
	s := w.create(t, by, "*")
	w.exec(t, "UPDATE siem.users SET disabled_at = now() WHERE user_id = $1", by.UserID)
	w.start(t)
	deadline := time.Now().Add(waitLimit)
	for w.count(t, "SELECT count(*) FROM siem.searches WHERE search_id = $1 AND state = 'failed' AND error_code = $2", s.ID, search.CodeAccessLost) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("câu không thành failed access-lost")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSearch_DoesNotStarveRules: bốn câu nặng cùng chạy bằng siem_search không làm một lượt đọc kiểu luật bằng
// siem_reader trễ hay hỏng (NFR-17). Trần 10 giây rộng hơn nhiều so với thời gian thật, để máy CI chậm không làm bài đỏ.
func TestSearch_DoesNotStarveRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(cfg *search.Config) { cfg.Limits.Running, cfg.Limits.PerUser = 4, 4 })
	w.seed(t, 1_500_000)
	w.start(t)
	by := w.user(t, "sep-1", auth.RoleAdmin, nil)
	var heavy []search.Search
	for range 4 {
		heavy = append(heavy, w.create(t, by, "* | stats count() by raw_data, user.name"))
	}
	deadline := time.Now().Add(waitLimit)
	for w.count(t, "SELECT count(*) FROM siem.searches WHERE state = 'queued'") != 0 {
		if time.Now().After(deadline) {
			t.Fatal("bốn câu không được nhận")
		}
		time.Sleep(10 * time.Millisecond)
	}
	rules := openEvents(t, chtest.Config(w.db, "siem_reader"))
	plan, err := query.Compile("user.name=u1 | stats count() by source_id")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	now := time.Now()
	table, err := query.Run(ctx, query.Store{Scanner: rules, Aggregator: rules}, plan,
		query.TimeRange{From: now.Add(-time.Hour), To: now}, query.AllSources(), query.DefaultLimits())
	if err != nil || len(table.Rows) != 3 {
		t.Errorf("lượt đọc kiểu luật = %d dòng, %v", len(table.Rows), err)
	}
	for i, s := range heavy {
		if got := w.wait(t, by, s.ID); got.State != search.Done {
			t.Errorf("câu nặng %d = %s %s %q", i, got.State, got.ErrorCode, got.ErrorText)
		}
	}
}

// slow làm mọi lần đọc kho của Service chỉ đi perSecond dòng mỗi giây mà vẫn đếm tiến độ, cho bài cần một câu chạy đủ
// lâu để huỷ.
func slow(perSecond int) func(*search.Config) {
	return func(cfg *search.Config) {
		cfg.Progress = func(ctx context.Context, fn func(rows, total uint64)) context.Context {
			return chtest.Throttle(chquery.WithProgress(ctx, fn), perSecond)
		}
	}
}

// blocked là một kho không bao giờ trả lời: câu đang chạy trên nó chỉ dừng khi context của nó bị huỷ.
func blocked() query.Store {
	return query.Store{Scanner: scanFunc(func(ctx context.Context, yield func(query.Row, error) bool) {
		<-ctx.Done()
		yield(query.Row{}, ctx.Err())
	})}
}

// atStore đếm câu của tài khoản tìm kiếm đang chạy trong ClickHouse trên database của bài.
func (w *world) atStore(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(testkit.ClickHouseExec(t, fmt.Sprintf(
		"SELECT count() FROM system.processes WHERE user = 'siem_search' AND current_database = '%s'", w.db)))
}

// eventually hỏi ok mỗi 20 ms tới khi đúng; quá within thì dừng bài và nói đang chờ điều gì.
func eventually(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("quá %s mà chưa: %s", within, what)
		}
	}
}

// state trả trạng thái của câu id như người đặt by thấy.
func (w *world) state(t *testing.T, by auth.Principal, id uuid.UUID) search.State {
	t.Helper()
	s, err := w.svc.Get(t.Context(), by, id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return s.State
}

// from là nơi yêu cầu huỷ đến, cho kiểm toán.
var from = search.Origin{ClientIP: netip.MustParseAddr("192.0.2.7"), RequestID: "r-2"}

// TestSearch_CancelReachesClickHouse_T08: huỷ một câu đang đọc kho thì trong 3 giây ClickHouse không còn câu đó, câu
// thành canceled, có dòng kiểm toán, và huỷ lần nữa không làm gì. Trước khi huỷ, số dòng đã đọc hiện ra trên câu.
func TestSearch_CancelReachesClickHouse_T08(t *testing.T) {
	t.Parallel()
	w := newWorld(t, slow(1000))
	w.seed(t, 100_000)
	w.start(t)
	by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	s := w.create(t, by, "*")
	eventually(t, waitLimit, "câu tới kho và báo tiến độ", func() bool {
		got, err := w.svc.Get(t.Context(), by, s.ID)
		return err == nil && got.State == search.Running && got.RowsRead > 0 && got.RowsTotal >= got.RowsRead && w.atStore(t) == "1"
	})

	if err := w.svc.Cancel(t.Context(), by, s.ID, from); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	// Ngay sau lời huỷ, câu có thể còn đang chạy: người đọc phải thấy là đã huỷ rồi, đang chờ dừng.
	if got, err := w.svc.Get(t.Context(), by, s.ID); err != nil || got.State == search.Running && !got.Canceling {
		t.Errorf("Get sau khi huỷ = %s canceling %v, %v", got.State, got.Canceling, err)
	}
	eventually(t, 3*time.Second, "ClickHouse bỏ câu đã huỷ (T-08)", func() bool { return w.atStore(t) == "0" })
	got := w.wait(t, by, s.ID)
	if got.State != search.Canceled || got.FinishedAt.IsZero() {
		t.Errorf("câu %s, xong lúc %v; muốn canceled có giờ xong", got.State, got.FinishedAt)
	}
	var notDone *search.NotDoneError
	if _, err := w.svc.Page(t.Context(), by, s.ID, 0); !errors.As(err, &notDone) || notDone.State != search.Canceled {
		t.Errorf("Page = %v, muốn NotDoneError{canceled}", err)
	}
	if err := w.svc.Cancel(t.Context(), by, s.ID, from); err != nil {
		t.Errorf("huỷ lần hai: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'search.cancel' AND actor = 'truc-1' AND object = $1", s.ID.String()); n != 1 {
		t.Errorf("%d dòng kiểm toán search.cancel, muốn 1", n)
	}
}

// TestSearch_CancelOwnerOnly_Nano17: người khác huỷ thì nhận "không có" và câu vẫn chạy; người có searches.cancel_any
// huỷ được nhưng vẫn không đọc được câu đó; câu đang chờ bị huỷ ngay mà không chạy.
func TestSearch_CancelOwnerOnly_Nano17(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Store = blocked()
		cfg.Limits.PerUser, cfg.Limits.Renew = 1, 100*time.Millisecond
	})
	w.start(t)
	owner := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	other := w.user(t, "truc-2", auth.RoleAnalyst, nil)
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)
	running := w.create(t, owner, "*")
	eventually(t, waitLimit, "câu đang chạy", func() bool { return w.state(t, owner, running.ID) == search.Running })
	queued := w.create(t, owner, "*")

	for name, by := range map[string]auth.Principal{"người khác": other, "người chỉ xem": w.user(t, "xem-1", auth.RoleViewer, nil)} {
		for _, id := range []uuid.UUID{running.ID, queued.ID} {
			if err := w.svc.Cancel(t.Context(), by, id, from); !errors.Is(err, search.ErrNotFound) {
				t.Errorf("%s huỷ: %v, muốn ErrNotFound", name, err)
			}
		}
	}
	if err := w.svc.Cancel(t.Context(), owner, uuid.New(), from); !errors.Is(err, search.ErrNotFound) {
		t.Errorf("huỷ câu không có: %v, muốn ErrNotFound", err)
	}
	time.Sleep(500 * time.Millisecond) // vài nhịp gia hạn: một lời huỷ lọt qua thì đã tới câu đang chạy
	if a, b := w.state(t, owner, running.ID), w.state(t, owner, queued.ID); a != search.Running || b != search.Queued {
		t.Fatalf("sau lời huỷ của người ngoài: %s và %s, muốn running và queued", a, b)
	}

	if err := w.svc.Cancel(t.Context(), owner, queued.ID, from); err != nil {
		t.Fatalf("chủ huỷ câu chờ: %v", err)
	}
	if got := w.state(t, owner, queued.ID); got != search.Canceled {
		t.Errorf("câu chờ sau khi huỷ: %s, muốn canceled ngay", got)
	}
	if err := w.svc.Cancel(t.Context(), boss, running.ID, from); err != nil {
		t.Fatalf("admin huỷ: %v", err)
	}
	if got := w.wait(t, owner, running.ID); got.State != search.Canceled {
		t.Errorf("câu đang chạy sau khi admin huỷ: %s %q", got.State, got.ErrorCode)
	}
	if _, err := w.svc.Get(t.Context(), boss, running.ID); !errors.Is(err, search.ErrNotFound) {
		t.Errorf("searches.cancel_any đọc được câu của người khác: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.searches WHERE state = 'canceled' AND started_at IS NULL"); n != 1 {
		t.Errorf("%d câu bị huỷ mà chưa từng chạy, muốn 1", n)
	}
}

// shortLease đặt quyền chạy 3 giây, gia hạn và dọn mỗi 200 ms, để bài về quyền chạy không phải chờ 30 giây thật.
func shortLease(cfg *search.Config) {
	cfg.Limits.Lease, cfg.Limits.Renew, cfg.Limits.SweepEvery = 3*time.Second, 200*time.Millisecond, 200*time.Millisecond
}

// stuck thay kho bằng kho không bao giờ trả lời.
func stuck(cfg *search.Config) { cfg.Store = blocked() }

// TestSearch_APIKilled: bản api đang chạy câu biến mất (không ghi được gì nữa, như bị giết) thì quyền chạy hết hạn và
// câu chạy xong ở bản khác; mất hai lần thì câu là failed "runner-lost", không xoay vòng mãi.
func TestSearch_APIKilled(t *testing.T) {
	t.Parallel()
	// kill chạy một bản api giữ câu id cho tới khi nó nhận được, rồi cắt đường của nó và dừng nó.
	kill := func(t *testing.T, w *world, id uuid.UUID, attempts int) {
		t.Helper()
		svc, proxy := w.instance(t, shortLease, stuck)
		stop := run(t, svc)
		eventually(t, waitLimit, "bản sắp chết nhận câu", func() bool {
			return w.count(t, "SELECT count(*) FROM siem.searches WHERE search_id = $1 AND state = 'running' AND attempts = $2", id, attempts) == 1
		})
		proxy.Cut()
		stop()
		if n := w.count(t, "SELECT count(*) FROM siem.searches WHERE search_id = $1 AND state = 'running'", id); n != 1 {
			t.Fatalf("bản đã chết vẫn ghi được trạng thái")
		}
	}
	for _, c := range []struct {
		name   string
		deaths int
		state  search.State
		code   string
	}{
		{"chết một lần thì chạy lại", 1, search.Done, ""},
		{"chết hai lần thì failed", 2, search.Failed, search.CodeRunnerLost},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, shortLease)
			w.seed(t, 6)
			by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
			s := w.create(t, by, "*")
			for n := 1; n <= c.deaths; n++ {
				kill(t, w, s.ID, n)
			}
			w.start(t) // bản còn sống
			got := w.wait(t, by, s.ID)
			if got.State != c.state || got.ErrorCode != c.code {
				t.Errorf("câu %s %q %q, muốn %s %q", got.State, got.ErrorCode, got.ErrorText, c.state, c.code)
			}
			if c.state == search.Done {
				if n := len(w.column(t, by, s.ID, 0)); n != 4 { // 6 sự kiện, 2 của nguồn audit mà analyst không thấy
					t.Errorf("%d dòng kết quả, muốn 4", n)
				}
			}
		})
	}
}

// TestSearch_PostgresLost_SelfCancel: không gia hạn được quyền chạy suốt một hạn thì lần chạy tự huỷ truy vấn, cả khi
// PostgreSQL từ chối kết nối lẫn khi nó treo không trả lời. Huỷ sớm hơn hạn cũng là sai: một chớp mạng không được giết câu.
func TestSearch_PostgresLost_SelfCancel(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(*testkit.Proxy){"từ chối": (*testkit.Proxy).Cut, "treo": (*testkit.Proxy).Stall} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reading, stopped := make(chan struct{}, 1), make(chan time.Time, 1)
			w := newWorld(t)
			svc, proxy := w.instance(t, shortLease, func(cfg *search.Config) {
				cfg.Store = query.Store{Scanner: scanFunc(func(ctx context.Context, yield func(query.Row, error) bool) {
					reading <- struct{}{}
					<-ctx.Done()
					stopped <- time.Now()
					yield(query.Row{}, ctx.Err())
				})}
			})
			run(t, svc)
			by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
			w.create(t, by, "*")
			select {
			case <-reading: // cắt trước lúc này thì câu chưa đọc kho, chỉ bị trả về hàng chờ
			case <-time.After(waitLimit):
				t.Fatal("câu không tới kho")
			}
			// Hạn đang ghi trong PostgreSQL, đọc ngay trước lúc mất. Quyền tính từ lần gia hạn cuối, mà lần đó có thể cách
			// lúc mất hơn một giây trên máy bận, nên so với hạn chứ không so với lúc mất.
			var until time.Time
			if err := w.admin.QueryRow(t.Context(), "SELECT lease_until FROM siem.searches WHERE state = 'running'").Scan(&until); err != nil {
				t.Fatalf("đọc hạn của quyền: %v", err)
			}
			lost := time.Now()
			lose(proxy)
			select {
			case at := <-stopped:
				// Bên chạy tính hạn từ lúc gửi lần gia hạn, sớm hơn hạn PostgreSQL ghi đúng bằng độ trễ của lần đó.
				if at.Before(until.Add(-1500*time.Millisecond)) || at.Sub(lost) > 6*time.Second {
					t.Errorf("tự huỷ sau %s, sớm hơn hạn %s; muốn đúng lúc quyền 3 giây hết", at.Sub(lost), until.Sub(at))
				}
			case <-time.After(15 * time.Second):
				t.Fatal("PostgreSQL mất 15 giây mà câu vẫn chạy")
			}
			proxy.Restore()
		})
	}
}

// TestSearch_ExpiryAndCap_INV10: tổng kết quả quá trần thì cái cũ nhất đi trước; quá hạn giữ thì đi nốt; câu đã hết hạn
// nói "hết hạn" chứ không trả bảng rỗng; dòng câu tìm đi sau bảy ngày, câu đang chờ thì không.
func TestSearch_ExpiryAndCap_INV10(t *testing.T) {
	t.Parallel()
	// Mỗi kết quả là ba dòng [nguồn, số], 47 byte: trần 100 byte giữ được hai.
	w := newWorld(t, func(cfg *search.Config) { cfg.Limits.TotalBytes = 100 })
	var ahead atomic.Int64
	search.SetClock(w.svc, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
	w.seed(t, 30)
	stop := run(t, w.svc)
	by := w.user(t, "sep-1", auth.RoleAdmin, nil)
	var done []search.Search
	for range 3 {
		done = append(done, w.done(t, by, "* | stats count() by source_id"))
	}
	// expect đòi câu thứ i còn đọc được hay đã hết hạn.
	expect := func(when string, kept ...bool) {
		t.Helper()
		for i, want := range kept {
			p, err := w.svc.Page(t.Context(), by, done[i].ID, 0)
			switch {
			case want && (err != nil || len(p.Rows) != 3):
				t.Errorf("%s: câu %d = %d dòng, %v; muốn còn đủ 3", when, i+1, len(p.Rows), err)
			case !want && !errors.Is(err, search.ErrExpired):
				t.Errorf("%s: câu %d = %d dòng, %v; muốn ErrExpired", when, i+1, len(p.Rows), err)
			}
		}
	}
	// sweep chạy một lượt dọn.
	sweep := func() {
		t.Helper()
		if err := search.Sweep(t.Context(), w.svc); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	expect("quá trần", false, true, true)
	ahead.Store(int64(23 * time.Hour))
	sweep()
	expect("sau 23 giờ", false, true, true)
	ahead.Store(int64(25 * time.Hour))
	sweep()
	expect("sau 25 giờ", false, false, false)
	if n := w.count(t, "SELECT count(*) FROM siem.search_results"); n != 0 {
		t.Errorf("còn %d trang của những câu đã hết hạn", n)
	}

	stop()
	waiting := w.create(t, by, "*")
	ahead.Store(int64(8 * 24 * time.Hour))
	sweep()
	if _, err := w.svc.Get(t.Context(), by, done[0].ID); !errors.Is(err, search.ErrNotFound) {
		t.Errorf("dòng câu tìm sau 8 ngày: %v, muốn ErrNotFound", err)
	}
	if got := w.state(t, by, waiting.ID); got != search.Queued {
		t.Errorf("câu đang chờ sau lượt dọn: %s", got)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'events.search'"); n != 4 {
		t.Errorf("%d dòng kiểm toán, muốn 4: dọn câu tìm không được dọn nhật ký", n)
	}
}

// TestSearch_Saved: câu đã lưu chỉ có tên và câu, của ai người nấy thấy và xoá được; tên trùng, tên xấu, câu sai và quá
// trần bị từ chối mà không để lại gì; lưu và xoá đều vào kiểm toán.
func TestSearch_Saved(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(cfg *search.Config) { cfg.Limits.Saved = 2 })
	mine := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)
	first, err := w.svc.Save(t.Context(), mine, "  đăng nhập hỏng  ", "user.name=root | stats count() by source_id", from)
	if err != nil || first.Name != "đăng nhập hỏng" || first.CreatedAt.IsZero() {
		t.Fatalf("Save = %+v, %v", first, err)
	}
	var syntax *query.SyntaxError
	for _, c := range []struct {
		name, saved, q string
		ok             func(error) bool
	}{
		{"tên trùng", "đăng nhập hỏng", "*", func(err error) bool { return errors.Is(err, search.ErrNameTaken) }},
		{"tên rỗng", "  ", "*", func(err error) bool { return errors.Is(err, search.ErrSavedName) }},
		{"tên có ký tự điều khiển", "a\x1b[2J", "*", func(err error) bool { return errors.Is(err, search.ErrSavedName) }},
		{"tên quá dài", strings.Repeat("x", 129), "*", func(err error) bool { return errors.Is(err, search.ErrSavedName) }},
		{"câu sai", "hỏng", "| stats sum(x)", func(err error) bool { return errors.As(err, &syntax) }},
	} {
		if _, err := w.svc.Save(t.Context(), mine, c.saved, c.q, from); !c.ok(err) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Người khác được dùng cùng tên, và không thấy hay xoá được câu của mình.
	if _, err := w.svc.Save(t.Context(), boss, "đăng nhập hỏng", "*", from); err != nil {
		t.Errorf("tên của người khác: %v", err)
	}
	second, err := w.svc.Save(t.Context(), mine, "a trước đ", "*", from)
	if err != nil {
		t.Fatalf("câu thứ hai: %v", err)
	}
	if _, err := w.svc.Save(t.Context(), mine, "thứ ba", "*", from); !errors.Is(err, search.ErrSavedFull) {
		t.Errorf("câu thứ ba: %v, muốn ErrSavedFull", err)
	}
	if err := w.svc.Unsave(t.Context(), boss, first.ID, from); !errors.Is(err, search.ErrNotFound) {
		t.Errorf("admin xoá câu của người khác: %v", err)
	}
	// list trả tên các câu người này đã lưu.
	list := func(by auth.Principal) []string {
		t.Helper()
		all, err := w.svc.SavedSearches(t.Context(), by)
		if err != nil {
			t.Fatalf("SavedSearches: %v", err)
		}
		var names []string
		for _, s := range all {
			names = append(names, s.Name)
		}
		return names
	}
	if diff := cmp.Diff([]string{second.Name, first.Name}, list(mine)); diff != "" {
		t.Errorf("câu của mình (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"đăng nhập hỏng"}, list(boss)); diff != "" {
		t.Errorf("câu của admin (-muốn +nhận):\n%s", diff)
	}
	if err := w.svc.Unsave(t.Context(), mine, first.ID, from); err != nil {
		t.Errorf("Unsave: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'search.save'"); n != 3 {
		t.Errorf("%d dòng search.save, muốn 3", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'search.unsave' AND actor = 'truc-1'"); n != 1 {
		t.Errorf("%d dòng search.unsave, muốn 1", n)
	}
}

// TestSearch_QueryNotText: câu mang byte NUL hay UTF-8 hỏng bị từ chối như một câu sai, chỉ đúng byte đó, khi đặt
// cũng như khi lưu. Không kiểm ở đây thì PostgreSQL là chỗ từ chối (cột text không cất được hai thứ đó), và người gọi
// nhận "lỗi trong máy chủ" cho một câu do chính họ viết.
func TestSearch_QueryNotText(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	me := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	for name, q := range map[string]string{
		"byte NUL":   "user.name=\"a\x00b\"",
		"UTF-8 hỏng": "user.name=\"a\xffb\"",
	} {
		t.Run(name, func(t *testing.T) {
			_, created := w.svc.Create(t.Context(), me, search.Request{Query: q}, from)
			_, saved := w.svc.Save(t.Context(), me, name, q, from)
			for step, err := range map[string]error{"đặt": created, "lưu": saved} {
				var syntax *query.SyntaxError
				if !errors.As(err, &syntax) || syntax.Pos != 12 {
					t.Errorf("%s = %v, muốn lỗi cú pháp ở byte 12", step, err)
				}
			}
		})
	}
}

// TestSearch_Recent: danh sách câu gần đây chỉ có câu của chính người hỏi, mới trước, không quá n; câu đã xong mà họ
// không còn thấy được nguồn nó đã đọc thì không còn ở đó, như khi mở thẳng nó.
func TestSearch_Recent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.seed(t, 30)
	me := w.user(t, "truc-2", auth.RoleAnalyst, []string{"web-01", "db-01"})
	other := w.user(t, "truc-3", auth.RoleAnalyst, nil)
	w.start(t)
	first := w.done(t, me, "user.name=u1")
	w.done(t, other, "user.name=u2")
	second := w.create(t, me, "user.name=u3")
	w.wait(t, me, second.ID)

	// recent trả câu của các dòng trong danh sách.
	recent := func(by auth.Principal, n int) []string {
		t.Helper()
		all, err := w.svc.Recent(t.Context(), by, n)
		if err != nil {
			t.Fatalf("Recent: %v", err)
		}
		var out []string
		for _, s := range all {
			if s.CreatedAt.IsZero() || !s.Earliest.Before(s.Latest) || s.State != search.Done {
				t.Errorf("dòng thiếu thông tin: %+v", s)
			}
			out = append(out, s.Query)
		}
		return out
	}
	if got := recent(me, 10); !slices.Equal(got, []string{"user.name=u3", "user.name=u1"}) {
		t.Errorf("Recent = %q", got)
	}
	if got := recent(me, 1); !slices.Equal(got, []string{"user.name=u3"}) {
		t.Errorf("Recent(1) = %q", got)
	}
	// Mất một nguồn: cả hai câu đã đọc nguồn đó đều biến khỏi danh sách.
	w.exec(t, "UPDATE siem.roles SET source_ids = '{db-01}' WHERE role_id = 'r-truc-2'")
	narrowed := w.who(t, me.UserID)
	if _, err := w.svc.Get(t.Context(), narrowed, first.ID); !errors.Is(err, search.ErrNotFound) {
		t.Fatalf("Get sau khi mất nguồn = %v", err)
	}
	if got := recent(narrowed, 10); len(got) != 0 {
		t.Errorf("Recent sau khi mất nguồn = %q", got)
	}
}

// TestSearch_TimeInQuery: earliest=, latest= trong câu đè lên mốc của yêu cầu và tính từ cùng một "now"; mốc của yêu
// cầu đọc theo cùng luật (có tuần, không tràn số); câu có "*" trong ngoặc kép mang một câu nhắc khi đọc lại.
func TestSearch_TimeInQuery(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	me := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	for name, tc := range map[string]struct {
		req  search.Request
		span time.Duration
	}{
		"câu đè cả hai":     {search.Request{Query: "earliest=-15m latest=-5m *", Earliest: "-24h", Latest: "now"}, 10 * time.Minute},
		"câu đè một":        {search.Request{Query: "earliest=-15m *", Earliest: "-24h"}, 15 * time.Minute},
		"yêu cầu theo tuần": {search.Request{Query: "*", Earliest: "-2w"}, 14 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := w.svc.Create(t.Context(), me, tc.req, from)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Latest.Sub(s.Earliest); got != tc.span {
				t.Errorf("khoảng = %s, muốn %s", got, tc.span)
			}
		})
	}
	var timeErr *search.TimeError
	if _, err := w.svc.Create(t.Context(), me, search.Request{Query: "*", Earliest: "-999999d"}, from); !errors.As(err, &timeErr) {
		t.Errorf("earliest=-999999d: %v, muốn *TimeError chứ không tràn thành một giờ trong tương lai", err)
	}
	if _, err := w.svc.Create(t.Context(), me, search.Request{Query: "latest=-2h *", Earliest: "-1h"}, from); !errors.Is(err, search.ErrBadRange) {
		t.Errorf("khoảng ngược sau khi đè: %v, muốn ErrBadRange", err)
	}
	s := w.create(t, me, `user.name="web*"`)
	got, err := w.svc.Get(t.Context(), me, s.ID)
	if err != nil || len(got.Warnings) != 1 {
		t.Errorf("Warnings = %q, %v; muốn một câu nhắc", got.Warnings, err)
	}
}

// TestSearch_SortHeadWholeRange_Nano10: sort xếp cả khoảng thời gian chứ không xếp từng phần đã đọc. Dòng lớn nhất là
// dòng cũ nhất nên tới ở khối đọc cuối (100.000 dòng là hơn một khối của ClickHouse) mà vẫn ra đầu; không nêu N thì giữ
// 10.000 dòng và gắn cờ, còn đếm trên phần bị cắt là lỗi.
func TestSearch_SortHeadWholeRange_Nano10(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.seed(t, 100_000)
	w.start(t)
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)

	s := w.done(t, boss, `* | rex "line (?P<so>\d+)" | sort -so | head 3 | table so`)
	page, err := w.svc.Page(t.Context(), boss, s.ID, 0)
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if diff := cmp.Diff([][]string{{"99999"}, {"99998"}, {"99997"}}, page.Rows); diff != "" || len(page.Partial) != 0 {
		t.Errorf("ba dòng đầu, cờ %v (-muốn +nhận):\n%s", page.Partial, diff)
	}

	s = w.done(t, boss, `* | rex "line (?P<so>\d+)" | sort so | table so`)
	if page, err = w.svc.Page(t.Context(), boss, s.ID, 0); err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(page.Rows) == 0 || page.Rows[0][0] != "0" || !slices.Equal(page.Partial, []string{query.FlagSort}) {
		t.Errorf("sort không nêu N: %d dòng ở trang đầu, cờ %v; muốn bắt đầu từ 0 và cờ sort", len(page.Rows), page.Partial)
	}

	failed := w.wait(t, boss, w.create(t, boss, "* | sort user.name | stats count()").ID)
	if failed.State != search.Failed || failed.ErrorCode != search.CodeLimitRows {
		t.Errorf("đếm sau sort bị cắt = %s %s, muốn failed %s", failed.State, failed.ErrorCode, search.CodeLimitRows)
	}
}

// TestSearch_StatsOverLimit_INV10: rex rồi stats trên 2 triệu sự kiện chạm trần 1.000.000 dòng Go đọc: câu hỏng với mã
// limit-rows, không ra một con số nào (ADR-0036 mục 3). Hạn chạy nới rộng để -race không biến lỗi này thành lỗi hết giờ.
func TestSearch_StatsOverLimit_INV10(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *search.Config) { c.Limits.Timeout = 2 * time.Minute })
	w.seed(t, 2_000_000)
	w.start(t)
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)

	failed := w.wait(t, boss, w.create(t, boss, `* | rex "line (?P<so>\d+)" | stats count, dc(so)`).ID)
	if failed.State != search.Failed || failed.ErrorCode != search.CodeLimitRows {
		t.Errorf("stats trên 2 triệu dòng = %s %s %q, muốn failed %s", failed.State, failed.ErrorCode, failed.ErrorText, search.CodeLimitRows)
	}
	var notDone *search.NotDoneError
	if _, err := w.svc.Page(t.Context(), boss, failed.ID, 0); !errors.As(err, &notDone) {
		t.Errorf("Page = %v, muốn NotDoneError: không có bảng nào", err)
	}
}

// TestSearch_GatherLimitCodes_INV10: xếp hạng trên kết quả cắt ở trần nhóm và biểu đồ quá nhiều ô ra mã lỗi riêng.
func TestSearch_GatherLimitCodes_INV10(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *search.Config) { c.Limits.Query.Groups = 2 })
	w.seed(t, 100)
	w.start(t)
	boss := w.user(t, "sep-1", auth.RoleAdmin, nil)
	for _, c := range []struct{ query, earliest, code string }{
		{"* | stats count by user.name | sort count", "-1h", search.CodeLimitGroups},
		{"* | top user.name", "-1h", search.CodeLimitGroups},
		{"* | timechart span=1s count", "-4h", search.CodeLimitBuckets},
	} {
		s, err := w.svc.Create(t.Context(), boss, search.Request{Query: c.query, Earliest: c.earliest}, search.Origin{ClientIP: netip.MustParseAddr("192.0.2.7"), RequestID: "r-1"})
		if err != nil {
			t.Fatalf("Create(%q): %v", c.query, err)
		}
		if got := w.wait(t, boss, s.ID); got.State != search.Failed || got.ErrorCode != c.code {
			t.Errorf("%q = %s %s %q, muốn failed %s", c.query, got.State, got.ErrorCode, got.ErrorText, c.code)
		}
	}
	// Chưa chạm trần thì timechart ra bảng: một giờ chạm nhiều nhất hai ô, đúng trần hai nhóm.
	s := w.done(t, boss, "* | timechart span=1h count")
	page, err := w.svc.Page(t.Context(), boss, s.ID, 0)
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	total := 0
	for _, row := range page.Rows {
		n, err := strconv.Atoi(row[1])
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	if !slices.Equal(page.Columns, []string{"time", "count"}) || total != 100 {
		t.Errorf("cột %v, tổng %d; muốn time, count và 100", page.Columns, total)
	}
}
