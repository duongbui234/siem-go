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
	"slices"
	"strconv"
	"strings"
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
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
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
	admin  *pgx.Conn     // tài khoản quản trị PostgreSQL, để dựng người và làm hỏng dữ liệu
	pool   *pgxpool.Pool // role siem_api
	db     string        // database ClickHouse của bài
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
	w := &world{admin: admin, pool: pool, db: chtest.Database(t)}
	w.owners = auth.NewAuthenticator(pool, audit.NewFolder(audit.Writer(pool), slog.New(slog.DiscardHandler)))
	kept := openEvents(t, chtest.Config(w.db, "siem_search"))
	w.cfg = search.Config{
		DB: pool, Store: query.Store{Scanner: kept, Aggregator: kept}, Owners: w.owners, Progress: chquery.WithProgress,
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
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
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
	w.exec(t, "INSERT INTO siem.users (user_id, login, role_id) VALUES ($1, $2, $3)", id, login, role)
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
	for deadline := time.Now().Add(waitLimit); ; time.Sleep(20 * time.Millisecond) {
		s, err := w.svc.Get(t.Context(), by, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if s.State != search.Queued && s.State != search.Running {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("câu vẫn %s sau %s", s.State, waitLimit)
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
