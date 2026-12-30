package app

import (
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/internal/dashboard"
)

// TestPageReads_Profiles giữ trang hồ sơ trong câu báo đổi định dạng. Câu của trang địa chỉ đặt biến dưới OR, chỉ biên
// dịch được khi đưa đúng danh sách biến bắt buộc; quên thì ô bị bỏ qua trong im lặng và người vận hành không biết trang
// nào sẽ trống sau khi parser đổi.
func TestPageReads_Profiles(t *testing.T) {
	pages, err := shippedPages()
	if err != nil {
		t.Fatal(err)
	}
	readers := func(field string) []string {
		var out []string
		for _, p := range pages {
			if pageReads(p, func(name string) bool { return name == field }) {
				out = append(out, p.ID)
			}
		}
		return out
	}
	// Ở trang địa chỉ, user.name chỉ có trong những ô đặt biến dưới OR.
	for _, c := range []struct{ field, page string }{
		{"user.name", "profiles/ip"},
		{"device.hostname", "profiles/ip"},
		{"process.name", "profiles/may"},
		{"class_uid", "profiles/nguoi"},
	} {
		if got := readers(c.field); !slices.Contains(got, c.page) {
			t.Errorf("trang đọc %s = %q, thiếu %s", c.field, got, c.page)
		}
	}
	if !slices.ContainsFunc(pages, func(p dashboard.Page) bool { return p.ID == "profiles/nguoi" }) {
		t.Error("trang hồ sơ không mang tiền tố profiles/")
	}
}
