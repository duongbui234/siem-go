package web_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
)

// TestWeb_Rule_Managed_T13: luật do Git quản thì trang chỉ cho xem và thử: không nút lưu, không nút đổi chế độ, và nói
// phải làm gì. POST từ một trang cũ nhận 409, không ghi gì.
func TestWeb_Rule_Managed_T13(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("tu-git", 1, "record", 10))
	store.rules[0].Managed = true
	f := newRules(t, store, admin())

	code, doc, body := page(t, f.h, "/rules/tu-git")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	for _, want := range []string{"giữ trong Git", "siemctl rule sync", "siemctl rule release tu-git"} {
		if !strings.Contains(mainText(doc), want) {
			t.Errorf("trang thiếu %q", want)
		}
	}
	if got, want := buttons(t, doc), []string{"Thử chữ trong ô, không lưu"}; !slices.Equal(got, want) {
		t.Errorf("nút = %q, muốn %q", got, want)
	}
	code, _, doc, _ = post(t, f.h, "/rules/tu-git", url.Values{"source": {ruleFile("tu-git", 2, "record", 11)}})
	if code != http.StatusConflict || !strings.Contains(mainText(doc), "Git") {
		t.Errorf("lưu = %d %s", code, mainText(doc))
	}
	if len(store.writes) != 0 {
		t.Errorf("đã ghi: %v", store.writes)
	}
}

// TestWeb_Rule_Shipped_T13: trang luật đi kèm lưu thành bản sao: form gửi tới /copy, bản sao được tạo ở chế độ ghi nhận và
// trang chuyển tới nó; POST kiểu cũ nhận 409; mã đã có thì giữ chữ đã gõ.
func TestWeb_Rule_Shipped_T13(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 3, "alert", 10))
	f := newRules(t, store, admin(), api.ShippedRules([]string{"do-mat-khau"}))

	code, doc, body := page(t, f.h, "/rules/do-mat-khau")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	if got := buttons(t, doc); !slices.Contains(got, "Lưu thành bản sao") || slices.Contains(got, "Lưu") ||
		!slices.Contains(got, "Tạm dừng") {
		t.Errorf("nút = %q; muốn lưu thành bản sao, và vẫn đổi được chế độ", got)
	}
	if !slices.Contains(forms(doc), "/rules/do-mat-khau/copy") {
		t.Errorf("form = %q", forms(doc))
	}
	// Ô sửa giữ nguyên bản đang lưu, không cộng version: bản sao bắt đầu lại từ 1.
	if got := editor(t, doc); got != ruleFile("do-mat-khau", 3, "alert", 10) {
		t.Errorf("ô sửa = %q", got)
	}

	typed := ruleFile("do-mat-khau", 3, "alert", 5)
	code, _, doc, _ = post(t, f.h, "/rules/do-mat-khau", url.Values{"source": {typed}})
	if code != http.StatusConflict || !strings.Contains(mainText(doc), "không sửa tại chỗ") {
		t.Errorf("lưu tại chỗ = %d %s", code, mainText(doc))
	}
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau/copy", url.Values{"source": {typed}})
	if code != http.StatusSeeOther || to != "/rules/do-mat-khau-ban-sao?copied=1" {
		t.Fatalf("chép = %d %q %s", code, to, body)
	}
	if want := []string{"create do-mat-khau-ban-sao by qt-1"}; !slices.Equal(store.writes, want) {
		t.Errorf("đã ghi %v, muốn %v", store.writes, want)
	}
	copied, _ := store.find("do-mat-khau-ban-sao")
	if copied.Version != 1 || copied.Mode != "record" || !strings.Contains(copied.Source, "lan >= 5") ||
		!strings.Contains(copied.Source, "(bản sao)") {
		t.Errorf("bản sao = %+v", copied)
	}
	if _, doc, _ := page(t, f.h, to); !strings.Contains(mainText(doc), "Luật gốc vẫn chạy") {
		t.Errorf("trang bản sao không nhắc luật gốc: %s", mainText(doc))
	}

	code, _, doc, _ = post(t, f.h, "/rules/do-mat-khau/copy", url.Values{"source": {typed}})
	if code != http.StatusConflict || editor(t, doc) != typed || !strings.Contains(mainText(doc), "Đổi dòng id") {
		t.Errorf("chép lần hai = %d %s", code, mainText(doc))
	}
}

// TestWeb_Rule_Shipped_DraftOnly: người chỉ có rules.draft vẫn chép được luật đang canh, và bản sao là nháp.
func TestWeb_Rule_Shipped_DraftOnly(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 1, "alert", 10))
	writer := auth.UserPrincipal(auth.User{Login: "vn-1"}, auth.NewRole("nguoi-viet",
		[]string{string(auth.RulesRead), string(auth.RulesDraft)}, nil, false))
	f := newRules(t, store, writer, api.ShippedRules([]string{"do-mat-khau"}))

	_, doc, _ := page(t, f.h, "/rules/do-mat-khau")
	if got := buttons(t, doc); !slices.Contains(got, "Lưu thành bản sao") {
		t.Fatalf("nút = %q", got)
	}
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau/copy", url.Values{"source": {ruleFile("do-mat-khau", 1, "alert", 10)}})
	copied, ok := store.find("do-mat-khau-ban-sao")
	if code != http.StatusSeeOther || !ok || copied.Mode != "draft" {
		t.Errorf("chép = %d %q %s, chế độ %q", code, to, body, copied.Mode)
	}
}
