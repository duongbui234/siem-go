package dashboard_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// memPages là dashboard.UserPages trong bộ nhớ, giữ đúng những điều kho thật giữ mà dịch vụ dựa vào: tên lấy từ tệp,
// điều kiện chủ và số bản khi sửa, và dòng kiểm toán đi cùng thay đổi (lưu ở book).
type memPages struct {
	mu    sync.Mutex
	rows  map[string]dashboard.Stored
	book  *book
	fail  error                // khác nil: mọi lần ghi hỏng như PostgreSQL chết
	names map[uuid.UUID]string // tên đăng nhập của chủ
	// denied là các lần bị từ chối mà dịch vụ báo (Denied).
	denied []string
}

// newMemPages trả kho rỗng ghi kiểm toán vào book.
func newMemPages(records *book) *memPages {
	return &memPages{rows: map[string]dashboard.Stored{}, book: records, names: map[uuid.UUID]string{}}
}

// List cài dashboard.UserPages; như kho thật, không trả tệp của trang người xem không mở được.
func (m *memPages) List(_ context.Context, viewer uuid.UUID, all bool) ([]dashboard.Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []dashboard.Stored
	for _, row := range m.rows {
		mine := row.OwnerID != uuid.Nil && row.OwnerID == viewer
		if !row.Shared && !mine {
			if !all {
				continue
			}
			row.Summary = dashboard.Summary{}
		}
		row.Source = ""
		out = append(out, row)
	}
	return out, nil
}

// Get cài dashboard.UserPages.
func (m *memPages) Get(_ context.Context, key string) (dashboard.Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[key]
	if !ok {
		return dashboard.Stored{}, dashboard.ErrNoPage
	}
	return row, nil
}

// put đặt row sau khi đọc tên từ tệp, và ghi dòng kiểm toán của note. Người gọi giữ m.mu.
func (m *memPages) put(row dashboard.Stored, note dashboard.Note) error {
	p, err := dashboard.ParseUser([]byte(row.Source))
	if err != nil {
		return err
	}
	row.Name, row.Summary, row.Owner, row.UpdatedAt = p.Name, dashboard.SummaryOf(p), m.names[row.OwnerID], time.Now()
	m.rows[row.Key] = row
	return m.book.Record(context.Background(), note(row))
}

// Add cài dashboard.UserPages.
func (m *memPages) Add(_ context.Context, row dashboard.Stored, note dashboard.Note) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	row.Revision = 1
	return m.put(row, note)
}

// Update cài dashboard.UserPages.
func (m *memPages) Update(_ context.Context, row dashboard.Stored, note dashboard.Note) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	old, ok := m.rows[row.Key]
	switch {
	case !ok:
		return dashboard.ErrNoPage
	case old.OwnerID != row.OwnerID || old.Revision != row.Revision:
		return dashboard.ErrStale
	}
	old.Source, old.Revision = row.Source, old.Revision+1
	return m.put(old, note)
}

// SetShared cài dashboard.UserPages; như kho thật, đã đúng vậy thì không ghi gì và trang không chủ không bỏ chia sẻ được.
func (m *memPages) SetShared(_ context.Context, key string, shared bool, note dashboard.Note) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	row, ok := m.rows[key]
	switch {
	case !ok:
		return dashboard.ErrNoPage
	case row.Shared == shared:
		return nil
	case !shared && row.OwnerID == uuid.Nil:
		return errors.New("check constraint: a page without an owner must be shared")
	}
	row.Shared = shared
	m.rows[key] = row
	return m.book.Record(context.Background(), note(row))
}

// Delete cài dashboard.UserPages.
func (m *memPages) Delete(_ context.Context, key string, note dashboard.Note) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	row, ok := m.rows[key]
	if !ok {
		return dashboard.ErrNoPage
	}
	delete(m.rows, key)
	return m.book.Record(context.Background(), note(row))
}

// Denied cài dashboard.Denials: giữ "ai việc trang" của mỗi lần bị từ chối vào denied.
func (m *memPages) Denied(_ context.Context, _ string, e audit.Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.denied = append(m.denied, e.Actor+" "+e.Action+" "+e.Object)
}

// member là một người có UserID, để làm chủ trang.
func member(login string, perms ...string) auth.Principal {
	if len(perms) == 0 {
		perms = []string{"events.search"}
	}
	return auth.UserPrincipal(auth.User{ID: uuid.New(), Login: login}, auth.NewRole("thu-"+login, perms, nil, false))
}

// userService dựng dịch vụ có kho trang người dùng và trang đi kèm "thu", trên một kho sự kiện rỗng.
func userService(t testing.TB, records *book, pages *memPages) *dashboard.Service {
	t.Helper()
	return userServiceOn(t, &eventStore{}, records, pages)
}

// userServiceOn như userService nhưng đếm sự kiện của events, cho bài so số theo quyền người xem.
func userServiceOn(t testing.TB, events *eventStore, records *book, pages *memPages) *dashboard.Service {
	t.Helper()
	svc, err := dashboard.New(dashboard.Config{
		Pages: []dashboard.Page{mustPage(t, page)}, Users: pages, Denials: pages,
		Reader: search.Reader{Store: query.Store{Scanner: events}, Limits: search.DefaultLimits(install.Single)},
		Audit:  records, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("dashboard.New: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// twoPanels là form của một trang hai ô, đúng như người dùng gõ.
func twoPanels(name string) dashboard.Draft {
	return dashboard.Draft{
		Name: name, Refresh: "1m",
		Vars: []dashboard.DraftVar{{Name: "may", Label: "máy", Field: "device.hostname"}},
		Panels: []dashboard.DraftPanel{
			{Title: "Tổng", Viz: "number", Query: "device.hostname=$may | stats count()", Width: "3", Height: "2"},
			{Title: "Theo người", Viz: "table", Query: "device.hostname=$may\r\n| top 5 user.name", Width: "6", Height: "3"},
		},
	}
}

// create tạo một trang cho by và dừng bài khi lỗi.
func create(t testing.TB, svc *dashboard.Service, by auth.Principal, name string) string {
	t.Helper()
	id, err := svc.Create(context.Background(), by, twoPanels(name), dashboard.Origin{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return id
}

// TestDashboard_Audited đi trọn đường của chủ trang: tạo từ form, xem, sửa, chép một trang đi kèm và xoá.
// Trang lưu là YAML cùng định dạng trang đi kèm, và mọi lần ghi để lại một dòng kiểm toán mang câu của các ô.
func TestDashboard_Audited(t *testing.T) {
	t.Parallel()
	records := &book{}
	pages := newMemPages(records)
	svc := userService(t, records, pages)
	ctx := t.Context()
	an := member("an")

	id := create(t, svc, an, "Đăng nhập")
	if !dashboard.IsKey(id) {
		t.Fatalf("Create = %q, muốn mã u-…", id)
	}
	stored := pages.rows[id]
	for _, want := range []string{"id: " + id + "\n", "name: Đăng nhập\n", "refresh: 1m\n", "query: |-\n", "| top 5 user.name"} {
		if !strings.Contains(stored.Source, want) {
			t.Errorf("tệp lưu thiếu %q:\n%s", want, stored.Source)
		}
	}
	if strings.Contains(stored.Source, "\r") {
		t.Errorf("tệp lưu còn ký tự \\r:\n%q", stored.Source)
	}

	res, err := svc.View(ctx, an, dashboard.Request{Page: id, Vars: map[string]string{"may": "web1"}}, dashboard.Origin{})
	if err != nil {
		t.Fatalf("View: %v", err)
	}
	if res.Page.ID != id || len(res.Panels) != 2 || res.Panels[0].State != dashboard.StateDone {
		t.Fatalf("View = %+v", res)
	}
	want := dashboard.Access{
		Mine: true, CanEdit: true, CanDelete: true, CanCopy: true, CanExport: true, CanShare: true, UpdatedAt: stored.UpdatedAt,
	}
	if res.Access != want {
		t.Errorf("Access = %+v, muốn %+v", res.Access, want)
	}

	editing, err := svc.Editing(ctx, an, id)
	if err != nil || editing.Revision != 1 || len(editing.Draft.Panels) != 2 || editing.Draft.Panels[1].Width != "6" {
		t.Fatalf("Editing = %+v, %v", editing, err)
	}
	d := editing.Draft
	d.Name = "Đăng nhập hỏng"
	if err := svc.Update(ctx, an, id, 1, d, dashboard.Origin{}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := pages.rows[id]; got.Name != "Đăng nhập hỏng" || got.Revision != 2 {
		t.Errorf("sau Update: %+v", got)
	}
	// Bản đã đổi từ lúc mở form: không ghi đè.
	if err := svc.Update(ctx, an, id, 1, d, dashboard.Origin{}); !errors.Is(err, dashboard.ErrStale) {
		t.Errorf("Update với số bản cũ: %v, muốn ErrStale", err)
	}

	copied, err := svc.Copy(ctx, an, "thu", dashboard.Origin{})
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if got := pages.rows[copied]; got.Name != "Trang thử (bản chép)" || got.Shared || !strings.Contains(got.Source, "id: "+copied) {
		t.Errorf("bản chép = %+v", got)
	}
	if err := svc.Delete(ctx, an, copied, dashboard.Origin{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	var got []string
	for _, e := range records.entries {
		if e.Action != dashboard.ViewAction {
			got = append(got, e.Action+" "+e.Object)
		}
	}
	wantActions := []string{
		"dashboard.create " + id, "dashboard.update " + id, "dashboard.create " + copied, "dashboard.delete " + copied,
	}
	if !slices.Equal(got, wantActions) {
		t.Errorf("kiểm toán = %q, muốn %q", got, wantActions)
	}
	last := records.entries[len(records.entries)-1]
	if detail := fmt.Sprintf("%+v", last.Detail); !strings.Contains(detail, "device.hostname=$may | stats count()") ||
		!strings.Contains(detail, "SHA256:") {
		t.Errorf("chi tiết kiểm toán thiếu câu hay băm: %s", detail)
	}
}

// TestDashboard_PanelError khoá rằng lỗi lúc lưu nói được ô hay biến nào sai, và trang người dùng không dùng được thứ
// chỉ trang đi kèm mới có.
func TestDashboard_PanelError(t *testing.T) {
	t.Parallel()
	records := &book{}
	svc := userService(t, records, newMemPages(records))
	for _, tt := range []struct {
		name         string
		edit         func(*dashboard.Draft)
		panel, varAt int // số ô, số biến bị báo, đếm từ 0; -1 là không
		field        string
		text         string
	}{
		{"câu sai cú pháp", func(d *dashboard.Draft) { d.Panels[1].Query = "| stats count(" }, 1, -1, "query", "query:"},
		{"lưới ATT&CK", func(d *dashboard.Draft) { d.Panels[0].Viz, d.Panels[0].Query = "attack", "" }, 0, -1, "viz", "ship with siem-go"},
		{"bảng tra", func(d *dashboard.Draft) { d.Panels[0].Query = "* | lookup ip_xau src_endpoint.ip" }, 0, -1, "query", "lookup"},
		{"cỡ không phải số", func(d *dashboard.Draft) { d.Panels[1].Width = "rộng" }, 1, -1, "size", "size needs"},
		{"ô không tiêu đề", func(d *dashboard.Draft) { d.Panels[1].Title = "  " }, 1, -1, "title", "title"},
		{"trường biến không có", func(d *dashboard.Draft) { d.Vars[0].Field = "khong.co" }, -1, 0, "", "not an event field"},
		{"tên trang trống", func(d *dashboard.Draft) { d.Name = "" }, -1, -1, "", "name must be"},
		{"không ô nào", func(d *dashboard.Draft) { d.Panels = nil }, -1, -1, "", "1 to 20 panels"},
	} {
		d := twoPanels("Thử")
		tt.edit(&d)
		_, err := svc.Create(t.Context(), member("an"), d, dashboard.Origin{})
		var invalid *dashboard.InvalidError
		if !errors.As(err, &invalid) || !strings.Contains(err.Error(), tt.text) {
			t.Errorf("%s: lỗi %v, muốn *InvalidError chứa %q", tt.name, err, tt.text)
			continue
		}
		var panel *dashboard.PanelError
		if got := errors.As(err, &panel); got != (tt.panel >= 0) || got && (panel.Index != tt.panel || panel.Field != tt.field) {
			t.Errorf("%s: PanelError %+v, muốn ô %d khoá %q", tt.name, panel, tt.panel, tt.field)
		}
		var variable *dashboard.VarError
		if got := errors.As(err, &variable); got != (tt.varAt >= 0) || got && variable.Index != tt.varAt {
			t.Errorf("%s: VarError %+v, muốn biến %d", tt.name, variable, tt.varAt)
		}
	}
	if len(records.entries) != 0 {
		t.Errorf("trang bị từ chối vẫn có %d dòng kiểm toán", len(records.entries))
	}
}

// TestDashboard_Limits khoá trần của một trang: 20 ô, 10 biến, 64 KiB. Trần số trang do kho giữ và được thử trên
// PostgreSQL (internal/content).
func TestDashboard_Limits(t *testing.T) {
	t.Parallel()
	records := &book{}
	svc := userService(t, records, newMemPages(records))
	// grow trả form hai ô được thêm cho đủ panels ô và vars biến.
	grow := func(panels, vars int) dashboard.Draft {
		d := twoPanels("Nhiều")
		for len(d.Panels) < panels {
			d.Panels = append(d.Panels, d.Panels[0])
		}
		for i := len(d.Vars); i < vars; i++ {
			d.Vars = append(d.Vars, dashboard.DraftVar{Name: fmt.Sprintf("v%d", i), Field: "user.name"})
		}
		return d
	}
	for _, tt := range []struct {
		name string
		d    dashboard.Draft
		want string // rỗng: lưu được
	}{
		{"20 ô, 10 biến", grow(20, 10), ""},
		{"21 ô", grow(21, 1), "1 to 20 panels"},
		{"11 biến", grow(2, 11), "more than 10 variables"},
		{"câu quá 64 KiB", func() dashboard.Draft {
			d := twoPanels("Dài")
			d.Panels[0].Query = strings.Repeat("a ", 33<<10) + "| stats count()"
			return d
		}(), "larger than 65536 bytes"},
	} {
		_, err := svc.Create(t.Context(), member("an"), tt.d, dashboard.Origin{})
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: lỗi %v, muốn chứa %q", tt.name, err, tt.want)
		}
	}
}

// TestDashboard_PrivatePageHidden_T90: trang riêng của người khác không lộ cả việc nó tồn tại. Người có users.write thấy
// tên trong danh sách và xoá được, nhưng không mở, không sửa, không xuất, không chép được.
func TestDashboard_PrivatePageHidden_T90(t *testing.T) {
	t.Parallel()
	records := &book{}
	pages := newMemPages(records)
	svc := userService(t, records, pages)
	ctx := t.Context()
	owner, other, admin := member("an"), member("binh"), member("qt", "events.search", "users.write")
	pages.names[owner.UserID] = "an"
	id := create(t, svc, owner, "Riêng của An")

	for _, by := range []auth.Principal{other, admin} {
		if _, err := svc.View(ctx, by, dashboard.Request{Page: id}, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s xem: %v, muốn ErrNoPage", by.Actor, err)
		}
		if _, err := svc.Editing(ctx, by, id); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s mở form sửa: %v, muốn ErrNoPage", by.Actor, err)
		}
		if err := svc.Update(ctx, by, id, 1, twoPanels("Đè"), dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s sửa: %v, muốn ErrNoPage", by.Actor, err)
		}
		if _, err := svc.Copy(ctx, by, id, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s chép: %v, muốn ErrNoPage", by.Actor, err)
		}
		if _, err := svc.Source(ctx, by, id); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s đọc tệp: %v, muốn ErrNoPage", by.Actor, err)
		}
	}
	// list trả mã các trang người dùng mà by thấy, kèm việc mở được không.
	list := func(by auth.Principal) map[string]bool {
		rows, err := svc.List(ctx, by)
		if err != nil {
			t.Fatalf("List %s: %v", by.Actor, err)
		}
		out := map[string]bool{}
		for _, r := range rows {
			if !r.Builtin {
				out[r.ID] = r.Openable
				if !r.Openable && (r.Panels != 0 || r.Vars != nil) {
					t.Errorf("%s thấy nội dung trang riêng: %+v", by.Actor, r)
				}
			}
		}
		return out
	}
	if got := list(other); len(got) != 0 {
		t.Errorf("người khác thấy %v", got)
	}
	if got := list(admin); len(got) != 1 || got[id] {
		t.Errorf("admin thấy %v, muốn chỉ tên", got)
	}
	if got := list(owner); !got[id] {
		t.Errorf("chủ trang thấy %v", got)
	}
	rows, err := svc.List(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	last := rows[len(rows)-1]
	if last.Panels != 2 || len(last.Vars) != 1 || last.Vars[0].Name != "may" || last.Vars[0].Field != query.FieldDeviceHostname {
		t.Errorf("danh sách của chủ thiếu tóm tắt: %+v", last)
	}
	// share gọi SetShared và so cả hai kết quả: còn mở được không, và lỗi.
	share := func(by auth.Principal, shared, wantVisible bool, want error) {
		t.Helper()
		visible, err := svc.SetShared(ctx, by, id, shared, dashboard.Origin{})
		if visible != wantVisible || !errors.Is(err, want) {
			t.Errorf("%s đặt shared=%v: (%v, %v), muốn (%v, %v)", by.Actor, shared, visible, err, wantVisible, want)
		}
	}
	// Trang còn riêng: người thường không đụng được việc chia sẻ, admin không bật được hộ chủ.
	share(other, true, false, dashboard.ErrNoPage)
	share(other, false, false, dashboard.ErrNoPage)
	share(admin, true, false, dashboard.ErrNotOwner)
	before := records.actions()
	share(admin, false, false, nil) // đã riêng sẵn: không làm gì, không dòng nào
	if got := records.actions(); !slices.Equal(got, before) {
		t.Errorf("việc không đổi gì vẫn ghi kiểm toán: %v", got[len(before):])
	}

	share(owner, true, true, nil)
	res, err := svc.View(ctx, other, dashboard.Request{Page: id}, dashboard.Origin{})
	if err != nil {
		t.Fatalf("người khác xem trang chia sẻ: %v", err)
	}
	want := dashboard.Access{Shared: true, Owner: "an", UpdatedAt: res.Access.UpdatedAt, CanCopy: true, CanExport: true}
	if res.Access != want {
		t.Errorf("Access của người khác = %+v, muốn %+v", res.Access, want)
	}
	if _, err := svc.Source(ctx, other, id); err != nil {
		t.Errorf("người khác xuất trang chia sẻ: %v", err)
	}
	// Chia sẻ là cho xem, không cho sửa, xoá hay tắt chia sẻ.
	if err := svc.Update(ctx, other, id, 1, twoPanels("Đè"), dashboard.Origin{}); !errors.Is(err, dashboard.ErrNotOwner) {
		t.Errorf("người khác sửa trang chia sẻ: %v, muốn ErrNotOwner", err)
	}
	if err := svc.Delete(ctx, other, id, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNotOwner) {
		t.Errorf("người khác xoá trang chia sẻ: %v, muốn ErrNotOwner", err)
	}
	share(other, false, false, dashboard.ErrNotOwner)
	// Người qua được quyền của đường mà không phải chủ để lại dấu; trang riêng của người khác thì không, vì với họ nó
	// không tồn tại.
	wantDenied := []string{
		"qt dashboard.share " + id, "binh dashboard.update " + id, "binh dashboard.delete " + id, "binh dashboard.unshare " + id,
	}
	if !slices.Equal(pages.denied, wantDenied) {
		t.Errorf("lần bị từ chối = %q, muốn %q", pages.denied, wantDenied)
	}

	// Admin tắt chia sẻ, rồi chính họ và người khác lại không mở được.
	share(admin, false, false, nil)
	for _, by := range []auth.Principal{other, admin} {
		if _, err := svc.View(ctx, by, dashboard.Request{Page: id}, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
			t.Errorf("%s xem sau khi tắt chia sẻ: %v, muốn ErrNoPage", by.Actor, err)
		}
	}
	if got := records.actions(); !slices.Contains(got, dashboard.ActionShare) || got[len(got)-1] != dashboard.ActionUnshare {
		t.Errorf("kiểm toán %v, muốn có share rồi unshare", got)
	}

	if err := svc.Delete(ctx, other, id, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNoPage) {
		t.Errorf("người khác xoá: %v, muốn ErrNoPage", err)
	}
	if err := svc.Delete(ctx, admin, id, dashboard.Origin{}); err != nil {
		t.Errorf("admin xoá: %v", err)
	}
	if len(pages.rows) != 0 {
		t.Errorf("còn %d trang", len(pages.rows))
	}
}

// handWritten là một tệp trang viết tay, có chú thích và "id" trùng trang đi kèm: thứ người ta gửi nhau.
const handWritten = `# Đăng nhập theo máy, chép từ tài liệu nội bộ.
id: thu
name: Đăng nhập theo máy
panels:
  - title: Tổng
    viz: number
    query: "* | stats count()"
    size: {w: 3, h: 2}
`

// TestDashboard_ExportImportRoundTrip: tệp xuất ra đúng là tệp đang lưu (cả chú thích), nhập lại cho đúng trang đó; nhập
// luôn tạo trang mới của người nhập, chưa chia sẻ, không đè trang nào dù trùng "id"; tệp sai không tạo gì.
func TestDashboard_ExportImportRoundTrip(t *testing.T) {
	t.Parallel()
	records := &book{}
	pages := newMemPages(records)
	svc := userService(t, records, pages)
	ctx := t.Context()
	an, binh := member("an"), member("binh")
	// export trả tệp của trang id như by tải về.
	export := func(by auth.Principal, id string) dashboard.File {
		t.Helper()
		file, err := svc.Source(ctx, by, id)
		if err != nil {
			t.Fatalf("Source %s: %v", id, err)
		}
		return file
	}
	// imported nhập data và trả mã trang mới.
	imported := func(by auth.Principal, data []byte) string {
		t.Helper()
		id, err := svc.Import(ctx, by, data, dashboard.Origin{})
		if err != nil {
			t.Fatalf("Import: %v\n%s", err, data)
		}
		if row := pages.rows[id]; row.OwnerID != by.UserID || row.Shared || !dashboard.IsKey(id) {
			t.Fatalf("trang nhập = %+v, muốn trang riêng của người nhập", row)
		}
		return id
	}

	// Trang tạo từ form: xuất, xoá, nhập lại; tệp và trang như cũ.
	id := create(t, svc, an, "Từ form")
	file := export(an, id)
	if file.ID != id {
		t.Errorf("tên tệp = %q, muốn %q", file.ID, id)
	}
	before, err := svc.Editing(ctx, an, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, an, id, dashboard.Origin{}); err != nil {
		t.Fatal(err)
	}
	again := imported(an, file.Data)
	if got := export(an, again); string(got.Data) != string(file.Data) || got.ID != id {
		t.Errorf("xuất lại khác: id %q\n%s", got.ID, got.Data)
	}
	after, err := svc.Editing(ctx, an, again)
	if err != nil || fmt.Sprintf("%+v", after.Draft) != fmt.Sprintf("%+v", before.Draft) {
		t.Errorf("trang nhập lại = %+v, %v; muốn %+v", after.Draft, err, before.Draft)
	}

	// Tệp viết tay: giữ nguyên chú thích, "id" trùng trang đi kèm chỉ là tên tệp, trang đi kèm không đổi.
	mine := imported(an, []byte(handWritten))
	theirs := imported(binh, []byte(handWritten))
	if mine == theirs {
		t.Errorf("hai lần nhập ra cùng mã %s", mine)
	}
	if got := export(an, mine); string(got.Data) != handWritten || got.ID != "thu" {
		t.Errorf("xuất tệp viết tay: id %q\n%s", got.ID, got.Data)
	}
	if got := export(an, "thu"); string(got.Data) != page {
		t.Errorf("trang đi kèm đổi sau khi nhập:\n%s", got.Data)
	}
	// Trang đi kèm xuất được và nhập thành trang của mình.
	copied := imported(an, export(an, "thu").Data)
	if res, err := svc.View(ctx, an, dashboard.Request{Page: copied}, dashboard.Origin{}); err != nil || len(res.Panels) == 0 {
		t.Errorf("trang đi kèm nhập lại: %+v, %v", res, err)
	}

	stored := len(pages.rows)
	for name, data := range map[string]string{
		"rỗng":          "",
		"khoá lạ":       handWritten + "mau: do\n",
		"câu sai":       strings.Replace(handWritten, "stats count()", "stats nope()", 1),
		"biến bắt buộc": "id: a\nname: a\nvars: [{name: u, label: u, field: user.name, required: true}]\npanels: []\n",
		"quá 64 KiB":    handWritten + "#" + strings.Repeat("x", 64<<10) + "\n",
		"không UTF-8":   handWritten + "# \xff\n",
		"hai tài liệu":  handWritten + "---\nid: b\n",
		"bí danh YAML":  "id: a\nname: &n a\nlicense: *n\npanels: []\n",
	} {
		var invalid *dashboard.InvalidError
		if _, err := svc.Import(ctx, an, []byte(data), dashboard.Origin{}); !errors.As(err, &invalid) {
			t.Errorf("%s: %v, muốn InvalidError", name, err)
		}
	}
	if len(pages.rows) != stored {
		t.Errorf("tệp sai vẫn tạo %d trang", len(pages.rows)-stored)
	}
}

// TestDashboard_Writers khoá ai được ghi: cần events.search và là một người thật; trang đi kèm không sửa, không xoá
// được; kho hỏng thì lỗi đi ra nguyên.
func TestDashboard_Writers(t *testing.T) {
	t.Parallel()
	records := &book{}
	pages := newMemPages(records)
	svc := userService(t, records, pages)
	ctx := t.Context()
	for _, by := range []auth.Principal{{}, member("khach", "alerts.read"), person("may", []string{"events.search"}, nil)} {
		if _, err := svc.Create(ctx, by, twoPanels("x"), dashboard.Origin{}); !errors.Is(err, dashboard.ErrForbidden) {
			t.Errorf("%q tạo: %v, muốn ErrForbidden", by.Actor, err)
		}
		if _, err := svc.Import(ctx, by, []byte(handWritten), dashboard.Origin{}); !errors.Is(err, dashboard.ErrForbidden) {
			t.Errorf("%q nhập: %v, muốn ErrForbidden", by.Actor, err)
		}
		if _, err := svc.SetShared(ctx, by, "thu", true, dashboard.Origin{}); !errors.Is(err, dashboard.ErrForbidden) {
			t.Errorf("%q chia sẻ: %v, muốn ErrForbidden", by.Actor, err)
		}
	}
	// Trang không chủ (siemctl content import tạo) luôn chia sẻ: chỉ xoá được, và chỉ người quản người dùng.
	nobody := dashboard.Stored{Key: dashboard.NewKey(), Shared: true, Revision: 1, Source: handWritten}
	pages.rows[nobody.Key] = nobody
	admin := member("qt", "events.search", "users.write")
	if _, err := svc.SetShared(ctx, admin, nobody.Key, false, dashboard.Origin{}); !errors.Is(err, dashboard.ErrOwnerless) {
		t.Errorf("tắt chia sẻ trang không chủ: %v, muốn ErrOwnerless", err)
	}
	if _, err := svc.SetShared(ctx, member("an"), nobody.Key, false, dashboard.Origin{}); !errors.Is(err, dashboard.ErrNotOwner) {
		t.Errorf("người thường tắt chia sẻ trang không chủ: %v, muốn ErrNotOwner", err)
	}
	an := member("an")
	if err := svc.Update(ctx, an, "thu", 1, twoPanels("x"), dashboard.Origin{}); !errors.Is(err, dashboard.ErrNotOwner) {
		t.Errorf("sửa trang đi kèm: %v, muốn ErrNotOwner", err)
	}
	if err := svc.Delete(ctx, member("qt", "events.search", "users.write"), "thu", dashboard.Origin{}); !errors.Is(err, dashboard.ErrNotOwner) {
		t.Errorf("xoá trang đi kèm: %v, muốn ErrNotOwner", err)
	}
	pages.fail = errors.New("postgres chết")
	if _, err := svc.Create(ctx, an, twoPanels("x"), dashboard.Origin{}); err == nil || err.Error() != "postgres chết" {
		t.Errorf("kho hỏng: %v", err)
	}
}

// TestDashboard_BrokenPanelStaysAlone: trang đã lưu mà bản này không hiểu một ô thì chỉ ô đó hỏng, các ô khác vẫn chạy.
func TestDashboard_BrokenPanelStaysAlone(t *testing.T) {
	t.Parallel()
	records := &book{}
	pages := newMemPages(records)
	svc := userService(t, records, pages)
	an := member("an")
	id := create(t, svc, an, "Cũ")
	row := pages.rows[id]
	row.Source = strings.Replace(row.Source, "viz: table", "viz: sankey", 1) + "khoa_moi: 1\n"
	pages.rows[id] = row

	res, err := svc.View(t.Context(), an, dashboard.Request{Page: id}, dashboard.Origin{})
	if err != nil {
		t.Fatalf("View: %v", err)
	}
	if got := res.Panels[0].State; got != dashboard.StateDone {
		t.Errorf("ô đúng = %v", got)
	}
	if got := res.Panels[1]; got.State != dashboard.StateFailed || got.ErrorCode != dashboard.CodeBadPanel || got.Spec.Broken == "" {
		t.Errorf("ô hỏng = %+v", got)
	}
	if res.Access.CanCopy {
		t.Error("trang có cách vẽ lạ vẫn chép được")
	}
}

// TestBuiltinPageIDs_Reserved: trang đi kèm không được mang mã của trang người dùng hay của đường web.
func TestBuiltinPageIDs_Reserved(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"u-0123456789abcdef", "u-x", "new", "import"} {
		if !dashboard.Reserved(id) {
			t.Errorf("Reserved(%q) = false", id)
		}
		fsys := fstest.MapFS{"d/" + id + ".yaml": &fstest.MapFile{Data: []byte(strings.Replace(page, "id: thu", "id: "+id, 1))}}
		if _, err := dashboard.Load(fsys, "d"); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("Load trang mang mã %q: %v", id, err)
		}
	}
	for _, id := range []string{"tong-quan", "newest", "user"} {
		if dashboard.Reserved(id) {
			t.Errorf("Reserved(%q) = true", id)
		}
	}
	keys := map[string]bool{}
	for range 100 {
		k := dashboard.NewKey()
		if !dashboard.IsKey(k) || keys[k] {
			t.Fatalf("NewKey = %q", k)
		}
		keys[k] = true
	}
}

// FuzzParseUser: tệp bất kỳ hoặc bị từ chối, hoặc thành một trang đọc lại được, không panic và không vượt trần.
func FuzzParseUser(f *testing.F) {
	f.Add([]byte(page))
	f.Add([]byte("id: a\nname: b\npanels:\n  - {title: c, viz: table, query: '*', size: {w: 1, h: 1}}\n"))
	f.Add([]byte("a: &a [x]\nb: *a\n"))
	f.Add([]byte("id: a\nname: \"\\x00\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := dashboard.ParseUser(data)
		if err != nil {
			return
		}
		if len(data) > 64<<10 || len(p.Panels) > dashboard.MaxPanels || len(p.Vars) > dashboard.MaxVars {
			t.Fatalf("nhận tệp vượt trần: %d byte, %d ô, %d biến", len(data), len(p.Panels), len(p.Vars))
		}
		if _, err := dashboard.ParseUser([]byte(p.Source)); err != nil {
			t.Fatalf("Source không đọc lại được: %v", err)
		}
	})
}
