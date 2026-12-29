package secretbox_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// key dựng một khoá từ một ký tự hex lặp 64 lần.
func key(t *testing.T, digit string) secretbox.Key {
	t.Helper()
	k, err := secretbox.ParseKey(logging.Secret(strings.Repeat(digit, 64)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSeal_BoundToItsPlace: mở được đúng ở chỗ đã khoá. Chép sang kênh khác, đổi đích của kênh, hay sửa một bit bất kỳ thì không, và lỗi phân biệt được với "sai khoá".
func TestSeal_BoundToItsPlace(t *testing.T) {
	t.Parallel()
	k := key(t, "a")
	sealed := k.Seal([]byte("mat-khau-hop-thu"), "kenh-1", "ban@vi-du.vn")
	if got, err := k.Open(sealed, "kenh-1", "ban@vi-du.vn"); err != nil || string(got) != "mat-khau-hop-thu" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	for name, bind := range map[string][]string{
		"kênh khác": {"kenh-2", "ban@vi-du.vn"}, "đích khác": {"kenh-1", "ke-xau@vi-du.vn"}, "thiếu một phần": {"kenh-1"}, "không có gì": nil,
		// Nối chuỗi trần thì hai cách chia này ra cùng một thứ.
		"cùng chữ, chia khác chỗ": {"kenh-1b", "an@vi-du.vn"},
	} {
		if got, err := k.Open(sealed, bind...); !errors.Is(err, secretbox.ErrTampered) || got != nil {
			t.Errorf("%s: %q, %v; muốn ErrTampered", name, got, err)
		}
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if got, err := k.Open(bad, "kenh-1", "ban@vi-du.vn"); err == nil {
			t.Fatalf("sửa byte %d mà vẫn mở được: %q", i, got)
		}
	}
	for n := range sealed {
		if _, err := k.Open(sealed[:n], "kenh-1", "ban@vi-du.vn"); err == nil {
			t.Fatalf("cắt còn %d byte mà vẫn mở được", n)
		}
	}
}

// TestOpen_WrongKey: dựng lại PostgreSQL trên máy khác mà quên mang khoá theo thì lỗi phải nói đúng điều đó, không phải "đã bị sửa".
func TestOpen_WrongKey(t *testing.T) {
	t.Parallel()
	sealed := key(t, "a").Seal([]byte("x"), "kenh")
	if _, err := key(t, "b").Open(sealed, "kenh"); !errors.Is(err, secretbox.ErrWrongKey) {
		t.Errorf("Open bằng khoá khác = %v, muốn ErrWrongKey", err)
	}
}

// TestSeal_NeverTheSame: khoá hai lần cùng một thứ ra hai kết quả khác nhau: nonce lặp lại thì AES-GCM mất cả bí mật lẫn khả năng thấy sửa.
func TestSeal_NeverTheSame(t *testing.T) {
	t.Parallel()
	k, seen := key(t, "a"), map[string]bool{}
	for range 1000 {
		seen[string(k.Seal([]byte("x"), "kenh"))] = true
	}
	if len(seen) != 1000 {
		t.Errorf("%d kết quả khác nhau trong 1000 lần", len(seen))
	}
}

// TestParseKey: đúng 32 byte dạng hex; mọi dạng khác bị từ chối mà không chép lại giá trị.
func TestParseKey(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "BI-MAT", strings.Repeat("a", 63), strings.Repeat("a", 66), strings.Repeat("g", 64)} {
		if _, err := secretbox.ParseKey(logging.Secret(bad)); err == nil || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("ParseKey(%q) = %v, muốn một lỗi không chép lại khoá", bad, err)
		}
	}
	a, b := secretbox.NewKey(), secretbox.NewKey()
	if _, err := secretbox.ParseKey(a); err != nil || a == b || len(a.Reveal()) != 64 {
		t.Errorf("NewKey: %v, hai khoá trùng nhau: %v", err, a == b)
	}
}

// TestKey_NeverPrinted_T11: khoá lỡ được in hay log thì không lộ byte nào.
func TestKey_NeverPrinted_T11(t *testing.T) {
	t.Parallel()
	k := key(t, "a")
	var buf bytes.Buffer
	// Bỏ giờ khỏi dòng log: chữ số của nó đổi mỗi lần chạy và có lúc chứa "170", làm bài đỏ dù khoá không lộ.
	noTime := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	slog.New(slog.NewJSONHandler(&buf, noTime)).Info("x", "k", k) //nolint:sloglint // cố ý log sai cách, để thử
	for _, out := range []string{fmt.Sprint(k), fmt.Sprintf("%+v", k), fmt.Sprintf("%#v", k), fmt.Sprintf("%x", k), buf.String()} {
		if strings.Contains(out, "aaaa") || strings.Contains(out, "170") { // 0xaa là 170
			t.Errorf("khoá lộ ra: %s", out)
		}
	}
}

// TestDerive: cùng khoá bản cài và cùng mục đích thì ra cùng 32 byte ở mọi tiến trình; khác mục đích hay khác khoá thì
// khác; khoá sai dạng là lỗi không chép lại giá trị.
func TestDerive(t *testing.T) {
	t.Parallel()
	a := logging.Secret(strings.Repeat("a", 64))
	first, err := secretbox.Derive(a, "siem-go cursor v1")
	if err != nil || len(first) != 32 {
		t.Fatalf("Derive = %d byte, %v", len(first), err)
	}
	for name, tt := range map[string]struct {
		key     logging.Secret
		purpose string
		same    bool
	}{
		"cùng khoá, cùng mục đích": {a, "siem-go cursor v1", true},
		"mục đích khác":            {a, "siem-go cursor v2", false},
		"khoá khác":                {logging.Secret(strings.Repeat("b", 64)), "siem-go cursor v1", false},
	} {
		got, err := secretbox.Derive(tt.key, tt.purpose)
		if err != nil || bytes.Equal(got, first) != tt.same {
			t.Errorf("%s: bằng nhau = %v, %v; muốn %v", name, bytes.Equal(got, first), err, tt.same)
		}
	}
	if _, err := secretbox.Derive("khoa-ngan", "x"); err == nil || strings.Contains(err.Error(), "khoa-ngan") {
		t.Errorf("khoá sai dạng = %v", err)
	}
}
