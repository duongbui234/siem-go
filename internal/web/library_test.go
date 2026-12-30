package web_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// shippedSigma là kho thật đi kèm binary, dịch một lần cho mọi test của gói: trang được thử trên đúng dữ liệu nó sẽ
// hiện (tên tác giả có đủ loại ký tự, hàng nghìn luật phải chia trang).
var shippedSigma = sync.OnceValues(func() (*sigma.Catalog, error) {
	sources, err := sigma.Builtin()
	if err != nil {
		return nil, err
	}
	return sigma.Load(content.Sigma, sources)
})

// sigmaRules trả một luật đã kêu trên mẫu thật và một luật chưa, lấy từ kho đi kèm.
func sigmaRules(t *testing.T) (verified, unverified sigma.Rule) {
	t.Helper()
	c, err := shippedSigma()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Entries() {
		switch {
		case e.Skip != nil:
		case c.Verified(e.Rule.ID) && verified.ID == "":
			verified = e.Rule
		case !c.Verified(e.Rule.ID) && unverified.ID == "":
			unverified = e.Rule
		}
	}
	if verified.ID == "" || unverified.ID == "" {
		t.Fatal("kho phải có cả luật đã kêu lẫn chưa kêu trên mẫu")
	}
	return verified, unverified
}

// withSigma đưa kho đi kèm vào bàn làm việc của cổng.
func withSigma() api.RuleDeskOption { return api.SigmaLibrary(shippedSigma) }

// TestWeb_Library: trang kho chia 50 dòng và giữ bộ lọc qua trang; không trang nào có nút thêm nhiều luật; trang một
// luật có tác giả, bản gốc, giấy phép và một nút thêm đúng luật đó, ở nháp.
func TestWeb_Library(t *testing.T) {
	t.Parallel()
	verified, _ := sigmaRules(t)
	store := newFakeRules(t)
	f := newRules(t, store, admin(), withSigma())

	code, doc, body := page(t, f.h, "/library?level=high")
	if code != http.StatusOK || len(rows(doc)) != 50 {
		t.Fatalf("GET /library = %d, %d dòng: %.300s", code, len(rows(doc)), body)
	}
	for _, row := range rows(doc) {
		if row[2] != "cao" {
			t.Fatalf("lọc mức cao mà có dòng %v", row)
		}
	}
	// Nút duy nhất là "Lọc": không chọn nhiều, không "thêm tất cả" (ADR-0058).
	if got := buttons(t, doc); !slices.Equal(got, []string{"Lọc"}) || len(elements(doc, "input")) != 1 {
		t.Errorf("nút %v, %d ô nhập; muốn chỉ nút Lọc và ô kỹ thuật", got, len(elements(doc, "input")))
	}
	next := slices.IndexFunc(hrefs(doc), func(h string) bool { return strings.Contains(h, "after=") })
	if next < 0 || !strings.Contains(hrefs(doc)[next], "level=high") {
		t.Fatalf("thiếu liên kết trang sau giữ bộ lọc: %v", hrefs(doc))
	}
	code, second, _ := page(t, f.h, hrefs(doc)[next])
	if code != http.StatusOK || len(rows(second)) == 0 || rows(second)[0][0] == rows(doc)[0][0] ||
		!slices.Contains(hrefs(second), "/library?level=high") {
		t.Errorf("trang hai = %d, liên kết %v", code, hrefs(second))
	}

	target := "/library/" + verified.ID
	code, doc, body = page(t, f.h, target)
	if code != http.StatusOK || !slices.Equal(buttons(t, doc), []string{"Thêm vào luật"}) {
		t.Fatalf("GET %s = %d, nút %v", target, code, buttons(t, doc))
	}
	for _, link := range []string{verified.Reference, "https://github.com/SigmaHQ/Detection-Rule-License"} {
		if !slices.ContainsFunc(hrefs(doc), func(h string) bool { return strings.HasPrefix(h, link) }) {
			t.Errorf("thiếu liên kết %s trong %v", link, hrefs(doc))
		}
	}
	if !strings.Contains(body, "Tác giả") || strings.Contains(body, "chưa kêu trên mẫu thật") {
		t.Errorf("trang luật đã kêu trên mẫu: %.500s", body)
	}

	code, location, _, body := post(t, f.h, target, url.Values{})
	if code != http.StatusSeeOther || location != "/rules/"+verified.ID+"?added=1" {
		t.Fatalf("thêm = %d %s %.300s", code, location, body)
	}
	if want := []string{"create " + verified.ID + " by qt-1"}; !slices.Equal(store.writes, want) {
		t.Errorf("ghi %v, muốn đúng một luật", store.writes)
	}
	code, _, body = page(t, f.h, location)
	if code != http.StatusOK || !strings.Contains(body, "Đã thêm từ kho") || !strings.Contains(body, "nháp") {
		t.Errorf("trang luật vừa thêm = %d %.500s", code, body)
	}
	if strings.Contains(body, "Bản gốc đã đổi") {
		t.Error("luật vừa thêm không được báo bản gốc đã đổi")
	}
	// Đã có rồi: trang kho dẫn sang luật thay cho nút, và bấm lại là 409.
	_, doc, _ = page(t, f.h, target)
	if len(buttons(t, doc)) != 0 || !slices.Contains(hrefs(doc), "/rules/"+verified.ID) {
		t.Errorf("đã thêm mà vẫn còn nút %v", buttons(t, doc))
	}
	code, _, _, body = post(t, f.h, target, url.Values{})
	if code != http.StatusConflict || !strings.Contains(body, "Chưa thêm") {
		t.Errorf("thêm lần hai = %d %.300s", code, body)
	}
	if code, _, _ := page(t, f.h, "/library/khong-co"); code != http.StatusNotFound {
		t.Errorf("mã lạ = %d, muốn 404", code)
	}
}

// TestWeb_Library_ReadOnly: vai chỉ có rules.read xem được kho nhưng không có nút thêm, và gửi form tay cũng bị từ
// chối. Không vai dựng sẵn nào đọc luật mà không viết nháp được, nên bài này khai một vai riêng.
func TestWeb_Library_ReadOnly(t *testing.T) {
	t.Parallel()
	verified, _ := sigmaRules(t)
	store := newFakeRules(t)
	reader := auth.UserPrincipal(auth.User{Login: "doc-1"}, auth.NewRole("doc-luat", []string{string(auth.RulesRead)}, nil, false))
	f := newRules(t, store, reader, withSigma())
	code, doc, _ := page(t, f.h, "/library/"+verified.ID)
	if code != http.StatusOK || len(buttons(t, doc)) != 0 {
		t.Errorf("người đọc: %d, nút %v", code, buttons(t, doc))
	}
	code, _, _, _ = post(t, f.h, "/library/"+verified.ID, url.Values{})
	if code != http.StatusForbidden || len(store.writes) != 0 {
		t.Errorf("người đọc gửi form = %d, ghi %v", code, store.writes)
	}
}

// TestWeb_Library_Gate: bấm đổi chế độ một luật Sigma chưa kêu trên mẫu thì trang nói bằng tiếng Việt vì sao và phải
// làm gì; không có gì được ghi.
func TestWeb_Library_Gate(t *testing.T) {
	t.Parallel()
	_, unverified := sigmaRules(t)
	store := newFakeRules(t, string(unverified.YAML))
	f := newRules(t, store, admin(), withSigma())
	code, _, _, body := post(t, f.h, "/rules/"+unverified.ID+"/mode", url.Values{"to": {"record"}, "version": {"1"}})
	if code != http.StatusConflict || !strings.Contains(body, "chưa kêu trên mẫu thật") || len(store.writes) != 0 {
		t.Errorf("đổi chế độ = %d, ghi %v: %.600s", code, store.writes, body)
	}
}

// TestWeb_Library_UpstreamChanged: luật thêm từ kho mà câu lúc thêm khác câu trong kho đang đi kèm thì trang luật báo
// "bản gốc đã đổi" kèm cả hai câu. Bản của người dùng không bị đụng.
func TestWeb_Library_UpstreamChanged(t *testing.T) {
	t.Parallel()
	verified, _ := sigmaRules(t)
	old := strings.Replace(string(verified.YAML), "query: ", "query: 'cau-cu-luc-them' # ", 1)
	if !strings.Contains(old, "query: 'cau-cu-luc-them' # ") {
		t.Fatalf("tệp luật không có khoá query trên một dòng:\n%s", verified.YAML)
	}
	store := newFakeRules(t, old)
	f := newRules(t, store, analyst(), withSigma())
	code, doc, body := page(t, f.h, "/rules/"+verified.ID)
	if code != http.StatusOK || !strings.Contains(body, "Bản gốc đã đổi") || !strings.Contains(body, "cau-cu-luc-them") {
		t.Fatalf("GET luật cũ = %d %.800s", code, body)
	}
	if !slices.Contains(hrefs(doc), "/library/"+verified.ID) {
		t.Errorf("thiếu liên kết sang bản trong kho: %v", hrefs(doc))
	}
	if len(store.writes) != 0 {
		t.Errorf("xem trang mà ghi %v", store.writes)
	}
}
