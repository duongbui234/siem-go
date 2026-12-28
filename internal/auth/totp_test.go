package auth

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Seam: các hàm thuần của totp.go. Cả giờ lẫn bước đã dùng đều là tham số, nên bài không cần đồng hồ giả.

// rfcSecret là khoá SHA-1 của phụ lục B trong RFC 6238.
var rfcSecret = []byte("12345678901234567890")

// TestTOTP_RFC6238Vectors: mã 8 số ở sáu mốc giờ đúng như phụ lục B của RFC 6238 (hàng SHA1), và mã 6 số mà siem-go
// dùng là sáu số cuối của nó.
func TestTOTP_RFC6238Vectors(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		unix int64
		code string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		if got := hotp(rfcSecret, totpStep(time.Unix(tt.unix, 0)), 8); got != tt.code {
			t.Errorf("mã 8 số lúc %d = %s, muốn %s", tt.unix, got, tt.code)
		}
		if got := TOTPCode(rfcSecret, time.Unix(tt.unix, 0)); got != tt.code[2:] {
			t.Errorf("mã 6 số lúc %d = %s, muốn %s", tt.unix, got, tt.code[2:])
		}
	}
}

// TestTOTP_Window: nhận mã của bước liền trước, hiện tại và liền sau; bước đã dùng hay cũ hơn nó thì không; lệch hai
// bước trở lên là không.
func TestTOTP_Window(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	step := int64(totpStep(now))                                                                  //nolint:gosec // G115: giờ cố định của bài
	code := func(offset int64) string { return hotp(rfcSecret, uint64(step+offset), totpDigits) } //nolint:gosec // G115: bước dương
	for name, tt := range map[string]struct {
		offset int64
		last   int64 // bước đã dùng gần nhất; -1 là chưa dùng bước nào
		want   error
	}{
		"bước hiện tại":           {0, -1, nil},
		"bước trước":              {-1, -1, nil},
		"bước sau":                {1, -1, nil},
		"đã dùng chính bước đó":   {0, step, ErrDenied},
		"đã dùng bước mới hơn":    {-1, step, ErrDenied},
		"bước sau bước vừa dùng":  {1, step, nil},
		"trước hai bước":          {-2, -1, ErrClockSkew},
		"trước mười bước":         {-10, -1, ErrClockSkew},
		"trước mười một bước":     {-11, -1, ErrDenied},
		"sau hai bước":            {2, -1, ErrDenied},
		"cũ mà đã dùng rồi":       {-3, step - 3, ErrDenied},
		"cũ hơn bước đã dùng":     {-3, step, ErrDenied},
		"cũ mà mới hơn bước dùng": {-3, step - 9, ErrClockSkew},
	} {
		got, err := matchTOTP(rfcSecret, code(tt.offset), now, tt.last)
		if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
			t.Errorf("%s: %v, muốn %v", name, err, tt.want)
			continue
		}
		if tt.want == nil && got != step+tt.offset {
			t.Errorf("%s: bước %d, muốn %d", name, got, step+tt.offset)
		}
	}
}

// TestTOTP_FutureCodeNotRevealed: mã của một bước tương lai, dù chỉ hai bước hay cả tiếng, chỉ ra ErrDenied trơn. Nói
// "lệch giờ" ở đó là cho người đoán biết một mã sẽ dùng được sau vài phút.
func TestTOTP_FutureCodeNotRevealed(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	step := totpStep(now)
	for ahead := uint64(2); ahead <= 120; ahead++ {
		_, err := matchTOTP(rfcSecret, hotp(rfcSecret, step+ahead, totpDigits), now, -1)
		if !errors.Is(err, ErrDenied) || errors.Is(err, ErrClockSkew) {
			// Mã 6 số trùng ngẫu nhiên với một bước trong cửa sổ thì bài này đỏ oan; với khoá và giờ cố định thì không.
			t.Fatalf("mã trước %d bước: %v, muốn ErrDenied không kèm lệch giờ", ahead, err)
		}
	}
}

// TestTOTP_WrongShape: chuỗi không phải sáu chữ số không bao giờ khớp.
func TestTOTP_WrongShape(t *testing.T) {
	t.Parallel()
	now := time.Unix(59, 0)
	for _, code := range []string{"", "28708", "2870820", "28708a", "94287082", " 287082"} {
		if _, err := matchTOTP(rfcSecret, code, now, -1); !errors.Is(err, ErrDenied) {
			t.Errorf("%q: %v, muốn ErrDenied", code, err)
		}
	}
}

// TestTOTP_OTPAuthURL: địa chỉ mà ứng dụng điện thoại đọc mang đúng khoá base32 không đệm, tên người và bộ tham số.
func TestTOTP_OTPAuthURL(t *testing.T) {
	t.Parallel()
	u, err := url.Parse(otpauthURL("truc-1", rfcSecret))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/siem-go:truc-1" {
		t.Errorf("địa chỉ = %s", u)
	}
	q := u.Query()
	// Khoá mẫu là "1234567890" hai lần, nên base32 của nó là mã của một nửa lặp lại.
	for key, want := range map[string]string{
		"secret": strings.Repeat("GEZDGNBVGY3TQOJQ", 2), "issuer": "siem-go", "algorithm": "SHA1", "digits": "6", "period": "30",
	} {
		if q.Get(key) != want {
			t.Errorf("%s = %q, muốn %q", key, q.Get(key), want)
		}
	}
}

// TestTOTP_RecoveryCodes: mười mã khác nhau, mỗi mã 10 ký tự base32; gõ chữ thường, thêm gạch hay khoảng trắng vẫn ra
// cùng băm; chuỗi khác dạng thì không phải mã khôi phục.
func TestTOTP_RecoveryCodes(t *testing.T) {
	t.Parallel()
	codes := newRecoveryCodes()
	if len(codes) != RecoveryCodes {
		t.Fatalf("%d mã, muốn %d", len(codes), RecoveryCodes)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		raw := c.Reveal()
		if len(raw) != 11 || raw[5] != '-' || seen[raw] {
			t.Errorf("mã %q: muốn 5 ký tự, gạch, 5 ký tự, không lặp", raw)
		}
		seen[raw] = true
		plain, ok := recoveryCode(raw)
		if !ok || len(plain) != recoveryLen {
			t.Fatalf("mã vừa sinh %q không đọc lại được: %q %v", raw, plain, ok)
		}
		typed, ok := recoveryCode(" " + strings.ToLower(raw) + " ")
		if !ok || typed != plain {
			t.Errorf("gõ chữ thường: %q %v, muốn %q", typed, ok, plain)
		}
		if spaced, ok := recoveryCode(plain[:5] + " " + plain[5:]); !ok || spaced != plain {
			t.Errorf("gõ có khoảng trắng: %q %v", spaced, ok)
		}
	}
	for _, bad := range []string{"", "123456", "ABCDEFGHI", "ABCDEFGHIJK", "ABCDE-FGH1J", "ABCDE-FGH8J", "ABCDEFGHI!"} {
		if got, ok := recoveryCode(bad); ok {
			t.Errorf("%q thành mã %q", bad, got)
		}
	}
}
