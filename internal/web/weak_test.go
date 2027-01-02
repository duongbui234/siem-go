package web_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// Nhãn "danh tính yếu" và việc khai địa chỉ syslog không mã hoá trên trang (LLD 10 mục 3.11, ticket 57). Cùng seam với
// sources_test.go: api.Handler → web.Site → api.SourceDesk thật → kho giả.

// weakLabel là chữ phải có ở mọi nơi hiện một nguồn nhận danh tính yếu.
const weakLabel = "danh tính yếu"

// weakStore là kho giả có nguồn "bastion" khai một địa chỉ, "web-01" không khai gì, và một địa chỉ lạ đang gửi.
func weakStore() *fakeSources {
	declared := sourceRecord("bastion", 0, time.Minute)
	declared.Addresses = []api.SourceAddress{{
		Channel: api.ChannelSyslogTCP, CIDR: "10.0.0.1/32", CreatedAt: time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC),
	}}
	return &fakeSources{
		records: []api.SourceRecord{declared, sourceRecord("web-01", 0, time.Minute)},
		senders: []api.UndeclaredSender{{
			Channel: api.ChannelSyslogTCP, Address: "192.0.2.77", LastSeen: time.Now().Add(-3 * time.Minute), Dropped: 4,
		}},
	}
}

// low trả chữ chính của trang ở dạng thường, để so nhãn không phụ thuộc hoa thường.
func low(t *testing.T, h http.Handler, target string) (string, string) {
	t.Helper()
	code, doc, body := page(t, h, target)
	if code != http.StatusOK {
		t.Fatalf("%s = %d %s", target, code, body)
	}
	return strings.ToLower(mainText(doc)), body
}

// TestSource_WeakIdentityShown: nhãn "danh tính yếu" ở trang danh sách nguồn, trang một nguồn, trang sự kiện
// (source_auth = address) và trang cảnh báo (nguồn của cảnh báo có khai địa chỉ); nơi không dính danh tính yếu thì
// không có nhãn (T-35).
func TestSource_WeakIdentityShown(t *testing.T) {
	t.Parallel()

	t.Run("trang nguồn", func(t *testing.T) {
		t.Parallel()
		f := newSources(t, admin(), weakStore(), nil)
		if row := strings.Join(cells(t, "/sources", f.h, "/sources/bastion"), " | "); !strings.Contains(strings.ToLower(row), weakLabel) {
			t.Errorf("dòng bastion không có nhãn: %s", row)
		}
		if row := strings.Join(cells(t, "/sources", f.h, "/sources/web-01"), " | "); strings.Contains(strings.ToLower(row), weakLabel) {
			t.Errorf("dòng web-01 có nhãn: %s", row)
		}
		text, _ := low(t, f.h, "/sources/bastion")
		for _, part := range []string{weakLabel, "10.0.0.1/32", "không mã hoá", "syslog tcp"} {
			if !strings.Contains(text, part) {
				t.Errorf("trang bastion thiếu %q: %s", part, text)
			}
		}
		// web-01 chưa khai gì: có chỗ khai (và nói trước đó là danh tính yếu), nhưng không có dòng nói nó đang nhận.
		code, doc, _ := page(t, f.h, "/sources/web-01")
		if code != http.StatusOK {
			t.Fatal(code)
		}
		for _, dt := range elements(doc, "dt") {
			if mainText(dt) == "Danh tính" {
				t.Error("nguồn không khai địa chỉ mà có dòng Danh tính")
			}
		}
	})

	t.Run("trang sự kiện", func(t *testing.T) {
		t.Parallel()
		for auth, want := range map[string]bool{"address": true, "token": false, "mtls": false} {
			rec := record(func(*[query.NumFields]string) {})
			rec.Others = []query.Column{{Name: "source_auth", Value: auth}}
			h := eventsHandler(t, &fakeAlerts{}, &fakeSearches{events: map[string]query.Record{eventID: rec}}, vnAnalyst())
			text, _ := low(t, h, eventPath)
			if got := strings.Contains(text, weakLabel); got != want {
				t.Errorf("source_auth %s: có nhãn = %v, muốn %v: %s", auth, got, want, text)
			}
		}
	})

	t.Run("trang cảnh báo", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			sources []string
			who     auth.Principal
			want    bool
		}{
			"một nguồn yếu":           {[]string{"bastion", "web-01"}, analyst(), true},
			"không nguồn nào":         {[]string{"web-01"}, analyst(), false},
			"người không xem nguồn":   {[]string{"bastion"}, principal("xem-1", auth.RoleViewer), true},
			"người chỉ xem vài nguồn": {[]string{"bastion"}, principal("truc-2", auth.RoleAnalyst, "bastion"), true},
		} {
			a := bruteForce()
			a.SourceIDs = tc.sources
			h := weakAlertHandler(t, a, tc.who, weakStore())
			text, _ := low(t, h, "/alerts/"+a.ID)
			if got := strings.Contains(text, weakLabel); got != tc.want {
				t.Errorf("%s: có nhãn = %v, muốn %v: %s", name, got, tc.want, text)
			}
		}
		// Không hỏi được kho thì trang vẫn mở, và nói là không biết, thay vì im như thể không có nguồn yếu nào.
		a := bruteForce()
		broken := weakStore()
		broken.weakErr = errStore
		text, _ := low(t, weakAlertHandler(t, a, analyst(), broken), "/alerts/"+a.ID)
		if !strings.Contains(text, "không hỏi được") || !strings.Contains(text, weakLabel) {
			t.Errorf("kho hỏng: %s", text)
		}
	})
}

// TestWeb_Sources_Undeclared_T35: trang nguồn kể địa chỉ đang gửi mà chưa được khai. Người được ghi có form khai ngay;
// người chỉ đọc thấy danh sách không form; người chỉ xem vài nguồn không thấy gì (địa chỉ đó chưa thuộc nguồn nào).
func TestWeb_Sources_Undeclared_T35(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		who         auth.Principal
		seen, forms bool
	}{
		"quản trị":          {admin(), true, true},
		"người trực":        {analyst(), true, false},
		"chỉ xem vài nguồn": {principal("truc-2", auth.RoleAnalyst, "bastion"), false, false},
	} {
		f := newSources(t, tc.who, weakStore(), nil)
		text, body := low(t, f.h, "/sources")
		if got := strings.Contains(text, "192.0.2.77"); got != tc.seen {
			t.Errorf("%s: thấy địa chỉ lạ = %v: %s", name, got, text)
		}
		if tc.seen && !strings.Contains(text, "chưa được khai") {
			t.Errorf("%s: thiếu câu chưa được khai: %s", name, text)
		}
		if got := strings.Contains(body, `action="/source-addresses"`); got != tc.forms {
			t.Errorf("%s: có form khai = %v", name, got)
		}
	}
}

// TestWeb_Source_Address_T35: khai và bỏ khai từ trang đi qua api.SourceDesk rồi chuyển hướng về trang nguồn; kho từ
// chối thì trang nói lý do, giữ chữ đã gõ và không đổi gì; người không được ghi bị 403, có dòng kiểm toán.
func TestWeb_Source_Address_T35(t *testing.T) {
	t.Parallel()
	f := newSources(t, admin(), weakStore(), nil)
	add := url.Values{"source": {"web-01"}, "channel": {"syslog_tcp"}, "cidr": {"192.0.2.77"}}
	code, location, _, _ := post(t, f.h, "/source-addresses", add)
	if code != http.StatusSeeOther || location != "/sources/web-01?address=added" {
		t.Fatalf("khai = %d %q", code, location)
	}
	if text, _ := low(t, f.h, location); !strings.Contains(text, "192.0.2.77") || !strings.Contains(text, weakLabel) {
		t.Errorf("sau khi khai: %s", text)
	}
	remove := url.Values{"source": {"web-01"}, "channel": {"syslog_tcp"}, "cidr": {"192.0.2.77"}}
	code, location, _, _ = post(t, f.h, "/source-addresses/remove", remove)
	if code != http.StatusSeeOther || location != "/sources/web-01?address=removed" {
		t.Fatalf("bỏ khai = %d %q", code, location)
	}
	want := []string{"address add web-01 syslog_tcp 192.0.2.77", "address remove web-01 syslog_tcp 192.0.2.77"}
	if diff := cmp.Diff(want, f.store.writes); diff != "" {
		t.Errorf("việc tới kho (-muốn +có):\n%s", diff)
	}

	// Kho từ chối: 400 kèm lý do, ô giữ chữ đã gõ.
	code, _, doc, body := post(t, f.h, "/source-addresses", url.Values{"source": {"web-01"}, "channel": {"syslog_tcp"}, "cidr": {"router-7"}})
	kept := slices.ContainsFunc(elements(doc, "input"), func(n *html.Node) bool {
		return attr(n, "name") == "cidr" && attr(n, "value") == "router-7"
	})
	if code != http.StatusBadRequest || !strings.Contains(body, "Chưa lưu") || !kept {
		t.Errorf("kho từ chối = %d, giữ chữ = %v\n%s", code, kept, body)
	}
	if code, _, _, _ := post(t, f.h, "/source-addresses", url.Values{"channel": {"syslog_tcp"}, "cidr": {"10.9.9.9"}}); code != http.StatusBadRequest {
		t.Errorf("không chọn nguồn = %d", code)
	}
	if code, _, _, _ := post(t, f.h, "/source-addresses/remove", url.Values{"source": {"web-01"}, "channel": {"syslog_tcp"}, "cidr": {"10.9.9.9/32"}}); code != http.StatusNotFound {
		t.Errorf("bỏ khai dải không có = %d", code)
	}

	reader := newSources(t, analyst(), weakStore(), nil)
	for _, target := range []string{"/source-addresses", "/source-addresses/remove"} {
		if code, _, _, _ := post(t, reader.h, target, add); code != http.StatusForbidden {
			t.Errorf("%s bởi người chỉ đọc = %d", target, code)
		}
	}
	if len(reader.store.writes) != 0 || len(reader.denials.lines) != 2 {
		t.Errorf("kho = %v, kiểm toán từ chối = %v", reader.store.writes, reader.denials.lines)
	}
}

// weakAlertHandler dựng cổng có trang cảnh báo của a, người đăng nhập who, với kho nguồn store.
func weakAlertHandler(t *testing.T, a alert.Alert, who auth.Principal, store *fakeSources) http.Handler {
	t.Helper()
	h, _ := webHandlerSources(t, &fakeAlerts{rows: []alert.Alert{a}}, &fakeTriage{}, &fakeHistory{}, who, api.NewSourceDesk(store, nil, 300, noDenials{}))
	return h
}
