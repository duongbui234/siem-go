//go:build integration

package search_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// fixedTable là bảng tra "xau" một cột, cài query.Tables và query.LookupTable. Phần đọc bảng thật (lookup.Cache) được thử
// ở gói lookup, phần nối ở app; bài này chỉ thử quyền và việc ghi số bản của câu tìm.
type fixedTable []string

// Table trả chính nó khi hỏi "xau".
func (f fixedTable) Table(name string) (query.LookupTable, bool) { return f, name == "xau" }

// Version là số bản cố định.
func (fixedTable) Version() int64 { return 7 }

// Columns trả tên cột khoá.
func (fixedTable) Columns() []string { return []string{"ip"} }

// Len trả số dòng.
func (f fixedTable) Len() int { return len(f) }

// Row trả dòng thứ i.
func (f fixedTable) Row(i int) []string { return []string{f[i]} }

// Form: khoá là địa chỉ.
func (fixedTable) Form() query.KeyForm { return query.KeyIP }

// Dictionary rỗng: bảng giả không có trong kho, nên câu chạy bằng Go.
func (fixedTable) Dictionary() string { return "" }

// Find tra một khoá.
func (f fixedTable) Find(value string) ([]string, bool) {
	if i := slices.Index(f, value); i >= 0 {
		return f.Row(i), true
	}
	return nil, false
}

// denied nhớ các lần từ chối được ghi.
type denied struct{ actors []string }

// Denied thực hiện search.Denials. Bài gọi Create từ một goroutine nên không cần khoá.
func (d *denied) Denied(_ context.Context, typed string, _ audit.Entry) {
	d.actors = append(d.actors, typed)
}

// TestSearch_Lookup_T82: câu đọc bảng tra chỉ nhận từ người có quyền xem luật, lần từ chối vào kiểm toán và không câu nào
// được cất; câu chạy xong ghi số bản đã đọc; người mất quyền đó không mở lại được kết quả.
func TestSearch_Lookup_T82(t *testing.T) {
	t.Parallel()
	refused := &denied{}
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Denials = refused
		cfg.Tables = func(context.Context, []string) (query.Tables, error) { return fixedTable{"203.0.113.5"}, nil }
	})
	w.start(t)
	analyst, viewer := w.user(t, "truc", "analyst", nil), w.user(t, "xem", "viewer", nil)

	for _, q := range []string{"| inputlookup xau", "* | lookup xau src_endpoint.ip as x"} {
		_, err := w.svc.Create(t.Context(), viewer, search.Request{Query: q}, search.Origin{ClientIP: netip.MustParseAddr("192.0.2.7")})
		if !errors.Is(err, search.ErrLookupAccess) {
			t.Errorf("viewer đặt %q: %v, muốn ErrLookupAccess", q, err)
		}
	}
	if len(refused.actors) != 2 || w.count(t, "SELECT count(*) FROM siem.searches") != 0 {
		t.Errorf("ghi từ chối %v, số câu đã cất %d", refused.actors, w.count(t, "SELECT count(*) FROM siem.searches"))
	}
	var syntax *query.SyntaxError
	if _, err := w.svc.Create(t.Context(), analyst, search.Request{Query: "| inputlookup khac"}, search.Origin{}); !errors.As(err, &syntax) {
		t.Errorf("bảng không có: %v, muốn *query.SyntaxError", err)
	}

	done := w.done(t, analyst, "| inputlookup xau")
	page, err := w.svc.Page(t.Context(), analyst, done.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.column(t, analyst, done.ID, slices.Index(page.Columns, "ip")); !slices.Equal(got, []string{"203.0.113.5"}) {
		t.Errorf("dòng của bảng = %v", got)
	}
	if want := []query.TableUse{{Table: "xau", Version: 7}}; !slices.Equal(done.Lookups, want) {
		t.Errorf("bảng đã dùng = %v, muốn %v", done.Lookups, want)
	}

	w.exec(t, "UPDATE siem.users SET role_id = 'viewer' WHERE user_id = $1", analyst.UserID)
	lost := w.who(t, analyst.UserID)
	if _, err := w.svc.Get(t.Context(), lost, done.ID); !errors.Is(err, search.ErrNotFound) {
		t.Errorf("mất quyền xem luật mà vẫn mở được: %v", err)
	}
	recent, err := w.svc.Recent(t.Context(), lost, 10)
	if err != nil || len(recent) != 0 {
		t.Errorf("câu gần đây sau khi mất quyền = %v, %v", recent, err)
	}
}

// TestSearch_Seen_T89: câu đọc lịch sử lần đầu thấy chỉ nhận từ người được đọc mọi nguồn, vì bảng first_seen gom từ mọi
// nguồn: lần từ chối vào kiểm toán và không câu nào được cất. Phạm vi hẹp đi sau khi đặt thì câu hỏng "access-lost" thay
// vì chạy.
func TestSearch_Seen_T89(t *testing.T) {
	t.Parallel()
	const q = "* | lookup first_seen_domain query.hostname as fs | where fs.known=yes"
	refused := &denied{}
	w := newWorld(t, func(cfg *search.Config) { cfg.Denials = refused })
	limited := w.user(t, "gioi-han", "", []string{"web-01"})
	if _, err := w.svc.Create(t.Context(), limited, search.Request{Query: q}, search.Origin{}); !errors.Is(err, query.ErrNeedAllSources) {
		t.Errorf("người đọc vài nguồn đặt được: %v, muốn ErrNeedAllSources", err)
	}
	if len(refused.actors) != 1 || w.count(t, "SELECT count(*) FROM siem.searches") != 0 {
		t.Errorf("ghi từ chối %v, số câu đã cất %d", refused.actors, w.count(t, "SELECT count(*) FROM siem.searches"))
	}

	analyst := w.user(t, "truc", "analyst", nil)
	s := w.create(t, analyst, q)
	w.exec(t, "INSERT INTO siem.roles (role_id, permissions, source_ids) VALUES ('hep', '{events.search}', '{web-01}')")
	w.exec(t, "UPDATE siem.users SET role_id = 'hep' WHERE user_id = $1", analyst.UserID)
	w.start(t)
	narrowed := w.who(t, analyst.UserID)
	got := w.wait(t, narrowed, s.ID)
	if got.State != search.Failed || got.ErrorCode != search.CodeAccessLost {
		t.Errorf("câu của người bị hẹp phạm vi = %s %s %q, muốn failed access-lost", got.State, got.ErrorCode, got.ErrorText)
	}
}
