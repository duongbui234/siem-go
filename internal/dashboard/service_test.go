package dashboard_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// page là tệp trang dùng chung cho các bài: một ô số có biến, một ô bảng.
const page = `id: thu
name: Trang thử
vars:
  - {name: may, label: máy, field: device.hostname}
panels:
  - title: Tổng
    viz: number
    query: device.hostname=$may | stats count()
    size: {w: 3, h: 2}
  - title: Theo người dùng
    viz: table
    query: device.hostname=$may | stats count() by user.name
    size: {w: 6, h: 3}
`

// mustPage đọc một tệp trang đúng, hay dừng bài.
func mustPage(t testing.TB, src string) dashboard.Page {
	t.Helper()
	p, err := dashboard.Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

// eventStore là kho trong bộ nhớ: trả mọi dòng, để việc lọc theo quyền hoàn toàn do query.Run làm, như kho thật được
// phép trả thừa. block, khi khác nil, giữ mỗi lần đọc tới khi nó đóng hay context bị huỷ; fail là lỗi trả thay dòng.
type eventStore struct {
	mu    sync.Mutex
	rows  []query.Row
	fail  error
	block chan struct{}
	boom  bool // Scan panic thay vì đọc
	scans atomic.Int32
}

// Scan trả các dòng của kho, mới trước.
func (s *eventStore) Scan(ctx context.Context, _ query.ScanPlan) iter.Seq2[query.Row, error] {
	s.scans.Add(1)
	s.mu.Lock()
	rows, fail, block, boom := slices.Clone(s.rows), s.fail, s.block, s.boom
	s.mu.Unlock()
	if boom {
		panic("kho hỏng")
	}
	return func(yield func(query.Row, error) bool) {
		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				yield(query.Row{}, ctx.Err())
				return
			}
		}
		if fail != nil {
			yield(query.Row{}, fail)
			return
		}
		for _, r := range rows {
			if !yield(r, nil) {
				return
			}
		}
	}
}

// set đổi điều kho làm ở các lần đọc sau.
func (s *eventStore) set(fail error, block chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail, s.block = fail, block
}

// add thêm n sự kiện của nguồn source, mới xảy ra một phút trước, của người dùng user trên máy host.
func (s *eventStore) add(n int, source, host, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for range n {
		r := query.Row{Time: time.Now().Add(-time.Minute)}
		r.Values[query.FieldEventID] = fmt.Sprintf("%032x", len(s.rows)+1)
		r.Values[query.FieldSourceID] = source
		r.Values[query.FieldDeviceHostname] = host
		r.Values[query.FieldUserName] = user
		s.rows = append(s.rows, r)
	}
}

// book là sổ kiểm toán trong bộ nhớ; fail làm mọi lần ghi hỏng.
type book struct {
	mu      sync.Mutex
	entries []audit.Entry
	fail    error
}

// actions trả tên việc của các dòng đã ghi, theo thứ tự.
func (b *book) actions() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.entries))
	for i, e := range b.entries {
		out[i] = e.Action
	}
	return out
}

// Record ghi một dòng, hay trả fail.
func (b *book) Record(_ context.Context, e audit.Entry) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		return b.fail
	}
	b.entries = append(b.entries, e)
	return nil
}

// newService dựng dịch vụ trên kho s, đường đọc thật của search, và đăng ký Close khi bài xong.
func newService(t testing.TB, s query.Scanner, records *book, lane int, pages ...dashboard.Page) *dashboard.Service {
	t.Helper()
	svc, err := dashboard.New(dashboard.Config{
		Pages:  pages,
		Reader: search.Reader{Store: query.Store{Scanner: s}, Limits: search.DefaultLimits(install.Single)},
		Audit:  records, Lane: lane, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("dashboard.New: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// person là một người xem với các quyền perms và nguồn sources (nil là mọi nguồn).
func person(login string, perms, sources []string) auth.Principal {
	return auth.UserPrincipal(auth.User{Login: login}, auth.NewRole("thu-"+login, perms, sources, false))
}

// analyst là người xem mọi nguồn, không đọc kiểm toán.
func analyst() auth.Principal { return person("truc", []string{"events.search"}, nil) }

// view mở trang "thu" và dừng bài khi View lỗi.
func view(t *testing.T, svc *dashboard.Service, by auth.Principal, vars map[string]string) dashboard.Result {
	t.Helper()
	res, err := svc.View(t.Context(), by, dashboard.Request{Page: "thu", Vars: vars}, dashboard.Origin{})
	if err != nil {
		t.Fatalf("View: %v", err)
	}
	return res
}

// count là số của ô đầu, ô "Tổng".
func count(t *testing.T, res dashboard.Result) int {
	t.Helper()
	p := res.Panels[0]
	if len(p.Rows) != 1 || len(p.Rows[0]) != 1 {
		t.Fatalf("ô Tổng = %+v, muốn một số", p)
	}
	n, err := strconv.Atoi(p.Rows[0][0])
	if err != nil {
		t.Fatalf("ô Tổng = %q: %v", p.Rows[0][0], err)
	}
	return n
}

// TestDashboard_ViewerRights: số của cùng một trang tính theo quyền người xem, và người khác quyền không nhận kết quả
// của nhau, dù mở ngay sau nhau.
func TestDashboard_ViewerRights(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(2, "a", "web1", "an")
		store.add(3, "b", "web2", "binh")
		store.add(5, query.AuditSource, "siem", "admin")
		svc := newService(t, store, &book{}, 2, mustPage(t, page))

		auditor := person("kt", []string{"events.search", "audit.read"}, nil)
		onlyA := person("a", []string{"events.search"}, []string{"a"})
		for _, c := range []struct {
			name string
			by   auth.Principal
			want int
		}{
			{"đọc được cả kiểm toán", auditor, 10},
			{"mọi nguồn, không audit.read", analyst(), 5},
			{"chỉ nguồn a", onlyA, 2},
		} {
			if got := count(t, view(t, svc, c.by, nil)); got != c.want {
				t.Errorf("%s: %d sự kiện, muốn %d", c.name, got, c.want)
			}
		}
		if got := store.scans.Load(); got != 6 {
			t.Errorf("kho đọc %d lần, muốn 6: hai ô cho mỗi mức quyền", got)
		}
		// Người thứ hai cùng quyền dùng chung kết quả đã có.
		if got := count(t, view(t, svc, person("b", []string{"events.search"}, []string{"a"}), nil)); got != 2 {
			t.Errorf("người cùng quyền: %d, muốn 2", got)
		}
		if got := store.scans.Load(); got != 6 {
			t.Errorf("người cùng quyền làm kho đọc thêm: %d lần", got)
		}
		if _, err := svc.View(t.Context(), person("kh", []string{"alerts.read"}, nil), dashboard.Request{Page: "thu"}, dashboard.Origin{}); !errors.Is(err, dashboard.ErrForbidden) {
			t.Errorf("không có events.search: err = %v, muốn ErrForbidden", err)
		}

		// Trang người dùng chia sẻ (ADR-0063, T-90): chủ xem được mọi nguồn viết một ô đếm, người chỉ xem nguồn a mở đúng trang
		// đó vẫn chỉ đếm được nguồn a, kể cả khi số của chủ vừa được cất.
		users := userServiceOn(t, store, &book{}, newMemPages(&book{}))
		owner := member("chu")
		id, err := users.Create(t.Context(), owner, dashboard.Draft{
			Name: "Chung", Panels: []dashboard.DraftPanel{{Title: "Tổng", Viz: "number", Query: "* | stats count()", Width: "3", Height: "2"}},
		}, dashboard.Origin{})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if _, err := users.SetShared(t.Context(), owner, id, true, dashboard.Origin{}); err != nil {
			t.Fatalf("SetShared: %v", err)
		}
		for _, c := range []struct {
			by   auth.Principal
			want int
		}{{owner, 5}, {onlyA, 2}, {auditor, 10}, {analyst(), 5}} {
			res, err := users.View(t.Context(), c.by, dashboard.Request{Page: id}, dashboard.Origin{})
			if err != nil {
				t.Fatalf("%s xem trang chia sẻ: %v", c.by.Actor, err)
			}
			if got := count(t, res); got != c.want {
				t.Errorf("trang chia sẻ, %s: %d sự kiện, muốn %d", c.by.Actor, got, c.want)
			}
		}
	})
}

// TestDashboard_Coalesce: hai người mở trang cùng lúc khi kho đang tính thì kho chỉ chạy một câu cho mỗi ô, và cả hai
// cùng nhận số. Kết quả còn mới được trả lại; quá freshFor thì tính lại.
func TestDashboard_Coalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(4, "a", "web1", "an")
		release := make(chan struct{})
		store.set(nil, release)
		svc := newService(t, store, &book{}, 2, mustPage(t, page))

		var wg sync.WaitGroup
		results := make([]dashboard.Result, 2)
		for i := range results {
			wg.Go(func() { results[i] = view(t, svc, analyst(), nil) })
		}
		synctest.Wait() // cả hai đang chờ trên cùng chuyến tính
		if got := store.scans.Load(); got != 2 {
			t.Fatalf("kho đang chạy %d câu, muốn 2: một cho mỗi ô", got)
		}
		close(release)
		wg.Wait()
		for i, r := range results {
			if r.Panels[0].State != dashboard.StateDone || count(t, r) != 4 {
				t.Errorf("người %d: %+v", i, r.Panels[0])
			}
		}

		store.set(nil, nil)
		store.add(1, "a", "web1", "an")
		time.Sleep(29 * time.Second)
		if got := count(t, view(t, svc, analyst(), nil)); got != 4 || store.scans.Load() != 2 {
			t.Errorf("sau 29 s: số %d, %d lần đọc; muốn số đã cất", got, store.scans.Load())
		}
		time.Sleep(2 * time.Second)
		if got := count(t, view(t, svc, analyst(), nil)); got != 5 || store.scans.Load() != 4 {
			t.Errorf("sau 31 s: số %d, %d lần đọc; muốn tính lại", got, store.scans.Load())
		}
	})
}

// TestDashboard_LeaverDoesNotCancel: người khởi động lần tính đóng trình duyệt thì lần tính vẫn chạy tiếp, và người hỏi
// sau nhận đúng kết quả đó mà kho không bị hỏi lại.
func TestDashboard_LeaverDoesNotCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(4, "a", "web1", "an")
		release := make(chan struct{})
		store.set(nil, release)
		svc := newService(t, store, &book{}, 2, mustPage(t, page))

		ctx, leave := context.WithCancel(t.Context())
		gone := make(chan error, 1)
		go func() {
			_, err := svc.View(ctx, analyst(), dashboard.Request{Page: "thu"}, dashboard.Origin{})
			gone <- err
		}()
		synctest.Wait() // hai ô đang chờ kho
		leave()
		if err := <-gone; !errors.Is(err, context.Canceled) {
			t.Fatalf("người bỏ đi nhận %v, muốn context.Canceled", err)
		}
		close(release)
		synctest.Wait() // hai lần tính xong và đã cất
		if got := count(t, view(t, svc, analyst(), nil)); got != 4 || store.scans.Load() != 2 {
			t.Errorf("người sau: số %d, %d lần đọc; muốn 4 và 2", got, store.scans.Load())
		}
	})
}

// TestDashboard_TimechartKeepsNewest: đường thời gian quá 1.000 ô thì giữ những ô mới nhất, không phải cũ nhất.
func TestDashboard_TimechartKeepsNewest(t *testing.T) {
	const src = `id: thu
name: Đường
panels:
  - {title: Theo phút, viz: line, query: '* | timechart span=1m count()', size: {w: 12, h: 3}}
`
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(3, "a", "web1", "an")
		p := view(t, newService(t, store, &book{}, 1, mustPage(t, src)), analyst(), nil).Panels[0]
		if p.State != dashboard.StateDone || len(p.Rows) != 1000 || !slices.Contains(p.Partial, query.FlagStoredRows) {
			t.Fatalf("%s: %d dòng, cờ %v", p.State, len(p.Rows), p.Partial)
		}
		total := 0
		for _, row := range p.Rows {
			n, err := strconv.Atoi(row[1])
			if err != nil {
				t.Fatalf("ô %v: %v", row, err)
			}
			total += n
		}
		if total != 3 {
			t.Errorf("1.000 ô giữ lại đếm %d sự kiện, muốn 3 sự kiện của phút vừa qua", total)
		}
	})
}

// TestDashboard_Stale: kho chậm thì ô hiện số cũ kèm giờ của số đó, không lỗi; kho chết thì số cũ kèm mã lỗi; câu chạm
// trần thì chỉ lỗi. Ô chưa từng có số thì "đang tính" rồi "hỏng".
func TestDashboard_Stale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(3, "a", "web1", "an")
		svc := newService(t, store, &book{}, 2, mustPage(t, page))
		first := view(t, svc, analyst(), nil)
		firstAt := first.Panels[0].At

		time.Sleep(time.Minute)
		store.set(nil, make(chan struct{})) // không bao giờ trả lời
		start := time.Now()
		slow := view(t, svc, analyst(), nil)
		if waited := time.Since(start); waited != 10*time.Second {
			t.Errorf("trang chờ %v, muốn 10 s", waited)
		}
		p := slow.Panels[0]
		if p.State != dashboard.StateStale || p.ErrorCode != "" || !p.At.Equal(firstAt) || count(t, slow) != 3 {
			t.Errorf("kho chậm: %+v; muốn số cũ lúc %v", p, firstAt)
		}
		// Chưa có số cho biến này: "đang tính".
		if p := view(t, svc, analyst(), map[string]string{"may": "web1"}).Panels[0]; p.State != dashboard.StatePending || p.Rows != nil {
			t.Errorf("chưa có số: %+v, muốn pending", p)
		}
		time.Sleep(time.Minute) // mọi chuyến tính đang treo hết hạn
		synctest.Wait()

		store.set(context.DeadlineExceeded, nil)
		time.Sleep(time.Minute)
		down := view(t, svc, analyst(), nil).Panels[0]
		if down.State != dashboard.StateStale || down.ErrorCode != search.CodeStoreUnavailable || !down.At.Equal(firstAt) {
			t.Errorf("kho chết: %+v; muốn số cũ kèm mã lỗi", down)
		}

		time.Sleep(time.Minute)
		store.set(&query.LimitError{Limit: query.LimitMemory}, nil)
		capped := view(t, svc, analyst(), nil).Panels[0]
		if capped.State != dashboard.StateFailed || capped.ErrorCode != search.CodeLimitMemory || capped.Rows != nil {
			t.Errorf("chạm trần: %+v; muốn chỉ lỗi", capped)
		}
		// Lỗi còn mới được trả lại, không gửi kho thêm.
		before := store.scans.Load()
		view(t, svc, analyst(), nil)
		if store.scans.Load() != before {
			t.Errorf("lỗi vừa có mà kho bị đọc lại")
		}

		time.Sleep(2 * time.Hour) // số cũ quá một giờ không còn được hiện
		store.set(context.DeadlineExceeded, nil)
		if p := view(t, svc, analyst(), nil).Panels[0]; p.State != dashboard.StateFailed {
			t.Errorf("số cũ quá keepFor: %+v; muốn failed", p)
		}
	})
}

// TestDashboard_PanelErrors: một ô hỏng không làm hỏng ô khác.
func TestDashboard_PanelErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(2, "a", "web1", "an")
		src := `id: thu
name: T
panels:
  - {title: A, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}
  - {title: B, viz: line, query: '* | timechart span=1s count() by user.name', size: {w: 3, h: 2}}
`
		svc := newService(t, store, &book{}, 2, mustPage(t, src))
		res := view(t, svc, analyst(), nil)
		if res.Panels[0].State != dashboard.StateDone || res.Panels[1].State != dashboard.StateFailed {
			t.Errorf("ô = %v %q, %v %q; muốn done và failed", res.Panels[0].State, res.Panels[0].ErrorCode, res.Panels[1].State, res.Panels[1].ErrorCode)
		}
		if res.Panels[1].ErrorCode != search.CodeLimitBuckets {
			t.Errorf("mã lỗi của ô B = %q, muốn %q", res.Panels[1].ErrorCode, search.CodeLimitBuckets)
		}
	})
}

// TestDashboard_Panic: một panic trong bộ đọc thành lỗi của ô, không làm chết tiến trình; lần sau dịch vụ vẫn chạy.
func TestDashboard_Panic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{boom: true}
		svc := newService(t, store, &book{}, 1, mustPage(t, page))
		for _, p := range view(t, svc, analyst(), nil).Panels {
			if p.State != dashboard.StateFailed || p.ErrorCode != search.CodeInternal {
				t.Errorf("ô = %v %q, muốn failed internal", p.State, p.ErrorCode)
			}
		}
		store.mu.Lock()
		store.boom = false
		store.mu.Unlock()
		store.add(1, "a", "web1", "an")
		time.Sleep(time.Minute)
		if got := count(t, view(t, svc, analyst(), nil)); got != 1 {
			t.Errorf("sau panic: %d, muốn 1", got)
		}
	})
}

// TestDashboard_Lane: làn nền giữ số câu cùng lúc trên kho đúng trần, dù trang có nhiều ô.
func TestDashboard_Lane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var panels strings.Builder
		for i := range 5 {
			fmt.Fprintf(&panels, "  - {title: P%d, viz: number, query: 'dst_endpoint.port=%d | stats count()', size: {w: 3, h: 2}}\n", i, i+1)
		}
		store := &eventStore{}
		release := make(chan struct{})
		store.set(nil, release)
		svc := newService(t, store, &book{}, 2, mustPage(t, "id: thu\nname: T\npanels:\n"+panels.String()))
		done := make(chan struct{})
		go func() {
			defer close(done)
			view(t, svc, analyst(), nil)
		}()
		synctest.Wait()
		if got := store.scans.Load(); got != 2 {
			t.Errorf("kho đang chạy %d câu, muốn 2", got)
		}
		close(release)
		<-done
		if got := store.scans.Load(); got != 5 {
			t.Errorf("kho đọc %d lần, muốn 5", got)
		}
	})
}

// TestDashboard_AuditFirst: mỗi lượt xem ghi một dòng kiểm toán có biến và câu đã thế, kể cả khi số lấy từ bộ nhớ;
// không ghi được thì không trả số và không đọc kho.
func TestDashboard_AuditFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.add(1, "a", "web1", "an")
		records := &book{}
		svc := newService(t, store, records, 2, mustPage(t, page))
		req := dashboard.Request{Page: "thu", Vars: map[string]string{"may": "web1"}, Earliest: "-1h"}
		for range 2 {
			if _, err := svc.View(t.Context(), analyst(), req, dashboard.Origin{RequestID: "r1"}); err != nil {
				t.Fatalf("View: %v", err)
			}
		}
		if len(records.entries) != 2 {
			t.Fatalf("%d dòng kiểm toán, muốn 2: kết quả cất sẵn cũng là một lần xem", len(records.entries))
		}
		e := records.entries[0]
		detail, err := json.Marshal(e.Detail)
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != dashboard.ViewAction || e.Object != "thu" || e.Actor != "truc" || e.Result != audit.OK || e.RequestID != "r1" {
			t.Errorf("dòng = %+v", e)
		}
		for _, want := range []string{`"may":"web1"`, `"earliest":"-1h"`, `device.hostname=web1 | stats count() as count`} {
			if !strings.Contains(string(detail), want) {
				t.Errorf("chi tiết %s thiếu %q", detail, want)
			}
		}

		records.fail = errors.New("postgres down")
		before := store.scans.Load()
		if _, err := svc.View(t.Context(), analyst(), dashboard.Request{Page: "thu", Vars: map[string]string{"may": "web2"}}, dashboard.Origin{}); !errors.Is(err, records.fail) {
			t.Errorf("err = %v, muốn lỗi ghi kiểm toán", err)
		}
		synctest.Wait()
		if store.scans.Load() != before {
			t.Error("kho bị đọc khi chưa ghi được kiểm toán")
		}
	})
}

// TestDashboard_Inputs: tham số sai của người xem là lỗi rõ tên tham số, trước khi đọc kho.
func TestDashboard_Inputs(t *testing.T) {
	store := &eventStore{}
	ipPage := `id: ip
name: T
vars: [{name: ip, field: src_endpoint.ip}]
panels:
  - {title: A, viz: number, query: 'src_endpoint.ip=$ip | stats count()', size: {w: 3, h: 2}}
`
	svc := newService(t, store, &book{}, 1, mustPage(t, page), mustPage(t, ipPage))
	for _, c := range []struct {
		name  string
		req   dashboard.Request
		param string
	}{
		{"biến lạ", dashboard.Request{Page: "thu", Vars: map[string]string{"x": "1"}}, "var.x"},
		{"quá dài", dashboard.Request{Page: "thu", Vars: map[string]string{"may": strings.Repeat("a", 1025)}}, "var.may"},
		{"ký tự điều khiển", dashboard.Request{Page: "thu", Vars: map[string]string{"may": "a\x00"}}, "var.may"},
		{"không phải UTF-8", dashboard.Request{Page: "thu", Vars: map[string]string{"may": "\xff"}}, "var.may"},
		{"sai kiểu", dashboard.Request{Page: "ip", Vars: map[string]string{"ip": "abc"}}, "var.ip"},
		{"mốc sai", dashboard.Request{Page: "thu", Earliest: "hôm qua"}, "earliest"},
		{"mốc sau sai", dashboard.Request{Page: "thu", Latest: "mai"}, "latest"},
		{"khoảng ngược", dashboard.Request{Page: "thu", Earliest: "now", Latest: "-1h"}, "earliest"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := svc.View(t.Context(), analyst(), c.req, dashboard.Origin{})
			var in *dashboard.InputError
			if !errors.As(err, &in) || in.Param != c.param {
				t.Errorf("err = %v, muốn InputError ở %q", err, c.param)
			}
		})
	}
	if _, err := svc.View(t.Context(), analyst(), dashboard.Request{Page: "khong"}, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
		t.Errorf("trang lạ: %v", err)
	}
	if store.scans.Load() != 0 {
		t.Errorf("yêu cầu sai vẫn đọc kho %d lần", store.scans.Load())
	}
}

// TestDashboard_Profile giữ ba lời hứa của trang hồ sơ: số tính theo quyền người xem và chỉ về đúng thực thể, thiếu thực
// thể thì không đọc kho, và trang hồ sơ với trang bảng số là hai không gian mã riêng.
func TestDashboard_Profile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		profile := mustPage(t, `id: nguoi
name: Hồ sơ người
vars: [{name: v, field: user.name, required: true}]
panels:
  - {title: A, viz: number, query: 'user.name=$v OR device.hostname=$v | stats count()', size: {w: 3, h: 2}}
`)
		store := &eventStore{}
		store.add(2, "a", "web1", "an")
		store.add(3, "b", "web2", "an")
		store.add(7, "b", "web2", "binh")
		records := &book{}
		svc, err := dashboard.New(dashboard.Config{
			Pages: []dashboard.Page{mustPage(t, page)}, Profiles: []dashboard.Page{profile},
			Reader: search.Reader{Store: query.Store{Scanner: store}, Limits: search.DefaultLimits(install.Single)},
			Audit:  records, Lane: 2, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
		})
		if err != nil {
			t.Fatalf("dashboard.New: %v", err)
		}
		defer svc.Close()
		open := func(by auth.Principal, req dashboard.Request) (dashboard.Result, error) {
			return svc.View(t.Context(), by, req, dashboard.Origin{})
		}
		ask := dashboard.Request{Page: "nguoi", Profile: true, Vars: map[string]string{"v": "an"}}

		for _, c := range []struct {
			by   auth.Principal
			want int
		}{{analyst(), 5}, {person("a", []string{"events.search"}, []string{"a"}), 2}} {
			res, err := open(c.by, ask)
			if err != nil {
				t.Fatalf("View: %v", err)
			}
			if got := count(t, res); got != c.want {
				t.Errorf("số sự kiện của an = %d, muốn %d", got, c.want)
			}
		}
		if got := records.entries[0].Object; got != "profiles/nguoi" {
			t.Errorf("kiểm toán ghi %q, muốn profiles/nguoi", got)
		}

		scans := store.scans.Load()
		for _, vars := range []map[string]string{nil, {"v": ""}} {
			_, err := open(analyst(), dashboard.Request{Page: "nguoi", Profile: true, Vars: vars})
			var in *dashboard.InputError
			if !errors.As(err, &in) || in.Param != "var.v" {
				t.Errorf("thiếu thực thể (%v): %v", vars, err)
			}
		}
		for _, req := range []dashboard.Request{{Page: "nguoi"}, {Page: "thu", Profile: true}} {
			if _, err := open(analyst(), req); !errors.Is(err, dashboard.ErrNoPage) {
				t.Errorf("mở %+v: %v, muốn ErrNoPage", req, err)
			}
		}
		if got := store.scans.Load(); got != scans {
			t.Errorf("yêu cầu bị từ chối vẫn đọc kho %d lần", got-scans)
		}
		if pages := svc.Pages(); len(pages) != 1 || pages[0].ID != "thu" {
			t.Errorf("Pages() = %+v, trang hồ sơ không được lẫn vào danh sách", pages)
		}
	})
}

// TestDashboard_Close: Close huỷ câu đang chạy, chờ nó xong, và từ đó không tính thêm gì.
func TestDashboard_Close(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		store.set(nil, make(chan struct{}))
		svc := newService(t, store, &book{}, 2, mustPage(t, page))
		var res dashboard.Result
		done := make(chan struct{})
		go func() {
			defer close(done)
			res = view(t, svc, analyst(), nil)
		}()
		synctest.Wait()
		svc.Close()
		<-done
		if res.Panels[0].State != dashboard.StateFailed {
			t.Errorf("ô = %+v, muốn failed khi đang tắt", res.Panels[0])
		}
		before := store.scans.Load()
		if p := view(t, svc, analyst(), map[string]string{"may": "x"}).Panels[0]; p.ErrorCode != dashboard.CodeBusy {
			t.Errorf("sau Close: %+v", p)
		}
		if store.scans.Load() != before {
			t.Error("sau Close vẫn đọc kho")
		}
		svc.Close() // gọi lại được
	})
}

// TestDashboard_Bounded: giá trị biến do người xem đặt không làm số mục cất phình quá trần.
func TestDashboard_Bounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &eventStore{}
		svc := newService(t, store, &book{}, 4, mustPage(t, page))
		for i := range 200 {
			view(t, svc, analyst(), map[string]string{"may": "h" + strconv.Itoa(i)})
		}
		if n := dashboard.Entries(svc); n > 256 {
			t.Errorf("%d mục được cất, muốn không quá 256", n)
		}
	})
}
