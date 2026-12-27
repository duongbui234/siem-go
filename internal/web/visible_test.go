package web

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// Seam: visibleWriter là io.Writer đứng giữa mẫu và bộ đệm của trang, nên bài thử nó bằng đúng giao diện đó.

// filtered ghi các mảnh chunks qua một visibleWriter rồi Close, và trả thứ tới đích.
func filtered(t testing.TB, chunks ...string) string {
	t.Helper()
	var out bytes.Buffer
	w := &visibleWriter{w: &out}
	for _, c := range chunks {
		n, err := w.Write([]byte(c))
		if n != len(c) || err != nil {
			t.Fatalf("Write(%q) = %d, %v; muốn %d, nil (io.Writer đếm byte nhận vào, không phải byte ghi ra)", c, n, err, len(c))
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return out.String()
}

// TestVisible_HiddenCharacters_T04: ký tự điều khiển, ký tự đảo chiều, ký tự độ rộng bằng không và byte UTF-8 hỏng
// thành dấu thấy được; chữ thường, tiếng Việt, xuống dòng và tab giữ nguyên.
func TestVisible_HiddenCharacters_T04(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ in, want string }{
		"chữ thường":           {"Dò mật khẩu <b>\n\tSSH</b>", "Dò mật khẩu <b>\n\tSSH</b>"},
		"đảo chiều":            {"a\u202Eb\u202Ac\u2066d", "a⟨U+202E⟩b⟨U+202A⟩c⟨U+2066⟩d"},
		"ESC, NUL, BEL, CR":    {"\x1b[31m\x00\a\r", "⟨U+001B⟩[31m⟨U+0000⟩⟨U+0007⟩⟨U+000D⟩"},
		"DEL và C1":            {"\x7f\u0085\u009b", "⟨U+007F⟩⟨U+0085⟩⟨U+009B⟩"},
		"độ rộng bằng không":   {"ro\u200bot\u200d\ufeff\u00ad", "ro⟨U+200B⟩ot⟨U+200D⟩⟨U+FEFF⟩⟨U+00AD⟩"},
		"ngắt dòng của JSON":   {"a\u2028b\u2029c", "a⟨U+2028⟩b⟨U+2029⟩c"},
		"chữ độn không thấy":   {"a\u3164b\u115fc\u034f", "a⟨U+3164⟩b⟨U+115F⟩c⟨U+034F⟩"},
		"bộ chọn biến thể":     {"x\ufe0f\U000e0101", "x⟨U+FE0F⟩⟨U+E0101⟩"},
		"chữ thẻ (tag)":        {"a\U000e0041", "a⟨U+E0041⟩"},
		"byte UTF-8 hỏng":      {"a\xffb\xc3", "a\uFFFDb\uFFFD"},
		"ký tự thay thế thật":  {"a\uFFFDb", "a\uFFFDb"},
		"khoảng trắng nhìn ra": {"a\u00a0b\u3000c", "a\u00a0b\u3000c"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := filtered(t, tt.in); got != tt.want {
				t.Errorf("%q → %q, muốn %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestVisible_SplitRune: một ký tự bị chia giữa hai lần Write vẫn được nhận ra. Mẫu trang không chia ký tự, nhưng
// io.Writer không được hứa gì dựa trên cách người gọi cắt mảnh.
func TestVisible_SplitRune(t *testing.T) {
	t.Parallel()
	const in = "a\u202Eb\u1ebfc\U0001F600d" // U+202E ba byte, ế ba byte, mặt cười bốn byte
	want := filtered(t, in)
	for i := range len(in) + 1 {
		if got := filtered(t, in[:i], in[i:]); got != want {
			t.Errorf("cắt ở byte %d: %q, muốn %q", i, got, want)
		}
	}
	chunks := make([]string, len(in))
	for i := range len(in) {
		chunks[i] = in[i : i+1]
	}
	if got := filtered(t, chunks...); got != want {
		t.Errorf("từng byte một: %q, muốn %q", got, want)
	}
}

// FuzzVisible: với đầu vào bất kỳ, đầu ra là UTF-8 đúng, không còn ký tự ẩn nào, và không phụ thuộc chỗ cắt mảnh.
// Đầu vào tới đây qua giá trị trong log, tức là byte do người lạ gửi.
func FuzzVisible(f *testing.F) {
	for _, seed := range []string{"", "plain", "a\u202eb", "\x1b\x00", "\xff\xc3\x28", "Dò ế 😀", "\u2028"} {
		f.Add(seed, 3)
	}
	f.Fuzz(func(t *testing.T, in string, cut int) {
		got := filtered(t, in)
		if !utf8.ValidString(got) {
			t.Fatalf("%q → %q: không phải UTF-8", in, got)
		}
		if i := strings.IndexFunc(got, hidden); i >= 0 {
			t.Fatalf("%q → %q: còn ký tự ẩn ở byte %d", in, got, i)
		}
		if len(in) > 0 {
			at := (cut%len(in) + len(in)) % len(in)
			if split := filtered(t, in[:at], in[at:]); split != got {
				t.Fatalf("%q cắt ở %d: %q, cả chuỗi: %q", in, at, split, got)
			}
		}
	})
}
