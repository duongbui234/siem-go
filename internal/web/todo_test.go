package web_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
)

// Seam: trang /todo và lời nhắc sao lưu trên /health, qua api.Handler thật trên một HealthStore giả (LLD 13 mục 3.10).

// mainLinks trả đích của mọi link trong thân trang, không tính thanh đầu.
func mainLinks(t *testing.T, doc *html.Node) []string {
	t.Helper()
	main := elements(doc, "main")
	if len(main) != 1 {
		t.Fatalf("trang có %d thẻ main", len(main))
	}
	var links []string
	for _, a := range elements(main[0], "a") {
		links = append(links, attr(a, "href"))
	}
	return links
}

// TestWeb_Todo: bản vừa cài thấy đủ bốn việc kèm link; làm xong hết thì trang nói không còn việc nào.
func TestWeb_Todo(t *testing.T) {
	t.Parallel()
	h, _ := newHealth(t, admin(), fakeHealth{todo: api.TodoFacts{IdleRules: 28}}, platforminstall.Single)
	code, doc, body := page(t, h, "/todo")
	if code != http.StatusOK {
		t.Fatalf("/todo = %d %s", code, body)
	}
	if got := len(elements(doc, "section")); got != 4 {
		t.Errorf("số việc = %d, muốn 4:\n%s", got, body)
	}
	if got, want := mainLinks(t, doc), []string{"/sources", "/feeds", "/library"}; !slices.Equal(got, want) {
		t.Errorf("link = %q, muốn %q", got, want)
	}
	wantAll(t, text(elements(doc, "main")[0]), "mất máy là mất hết", "28 luật")
	if forms := elements(elements(doc, "main")[0], "form"); len(forms) != 0 {
		t.Errorf("trang việc cần làm không được có nút bỏ qua, mà có %d form", len(forms))
	}

	seen := time.Now()
	done := api.TodoFacts{
		Backup:  platforminstall.BackupPlaces{Database: true, Events: true},
		Sources: []api.HealthSource{{ID: "bastion", LastSeen: &seen}}, Lists: 1, FromLibrary: 1,
	}
	h, _ = newHealth(t, admin(), fakeHealth{todo: done}, platforminstall.Single)
	code, doc, body = page(t, h, "/todo")
	if code != http.StatusOK || len(elements(doc, "section")) != 0 || !strings.Contains(body, "Không còn việc nào.") {
		t.Errorf("/todo khi đã xong = %d %s", code, body)
	}
}

// TestWeb_Todo_Links: người chỉ xem được sức khoẻ vẫn thấy đủ việc, nhưng không được dẫn vào những trang họ không mở
// được.
func TestWeb_Todo_Links(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{Login: "khoe-1"}, auth.NewRole("khoe", []string{"health.read"}, nil, false))
	h, _ := newHealth(t, who, fakeHealth{todo: api.TodoFacts{IdleRules: 1}}, platforminstall.Single)
	code, doc, body := page(t, h, "/todo")
	if code != http.StatusOK || len(elements(doc, "section")) != 4 {
		t.Fatalf("/todo = %d %s", code, body)
	}
	if got := mainLinks(t, doc); len(got) != 0 {
		t.Errorf("link = %q, muốn không có", got)
	}
}

// TestWeb_Todo_Refused: không có health.read thì 403; PostgreSQL không đọc được thì 503, không phải "không còn việc".
func TestWeb_Todo_Refused(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{Login: "khac-1"}, auth.NewRole("khac", []string{"alerts.read"}, nil, false))
	h, _ := newHealth(t, who, fakeHealth{}, platforminstall.Single)
	if code, _, body := page(t, h, "/todo"); code != http.StatusForbidden || strings.Contains(body, "sao lưu") {
		t.Errorf("/todo thiếu quyền = %d %s", code, body)
	}
	h, _ = newHealth(t, admin(), fakeHealth{err: errors.New("connection refused")}, platforminstall.Single)
	code, _, body := page(t, h, "/todo")
	if code != http.StatusServiceUnavailable || strings.Contains(body, "connection refused") || strings.Contains(body, "Không còn việc nào.") {
		t.Errorf("/todo khi PostgreSQL hỏng = %d %s", code, body)
	}
}

// TestWeb_Health_Backup: thiếu một trong hai nơi chép ra ngoài máy thì trang sức khoẻ còn lời nhắc, không có nút tắt;
// khai đủ thì lời nhắc tự mất.
func TestWeb_Health_Backup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		places platforminstall.BackupPlaces
		want   string
	}{
		{"chưa khai gì", platforminstall.BackupPlaces{}, "mất máy là mất hết"},
		{"chỉ có PostgreSQL", platforminstall.BackupPlaces{Database: true}, "sự kiện chưa được xuất"},
		{"chỉ có sự kiện", platforminstall.BackupPlaces{Events: true}, "PostgreSQL chưa được sao lưu"},
		{"đủ cả hai", platforminstall.BackupPlaces{Database: true, Events: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.Backup = tc.places
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			got := sectionText(t, h, "install")
			if tc.want == "" {
				if strings.Contains(got, "Sao lưu:") {
					t.Errorf("đã khai đủ mà vẫn nhắc: %s", got)
				}
				return
			}
			wantAll(t, got, "Sao lưu:", tc.want, "Việc cần làm")
		})
	}
}
