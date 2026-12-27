package auth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// goodPassword là mật khẩu đạt luật, dùng ở nhiều bài.
const goodPassword logging.Secret = "con mèo trèo cây cau 7" //nolint:gosec // G101: mật khẩu của bài thử

// TestPassword_Rules kiểm ba lý do từ chối và các mép độ dài.
func TestPassword_Rules(t *testing.T) {
	tests := []struct {
		name     string
		login    string
		password string
		ok       bool
	}{
		{"đạt", "truc-1", "mot cau rat dai", true},
		{"14 ký tự", "truc-1", "abcdefghijklmn", false},
		{"15 ký tự", "truc-1", "abcdefghijklmno", true},
		{"15 ký tự có dấu, nhiều byte hơn", "truc-1", "ậậậậậậậậậậabcde", true},
		{"128 ký tự", "truc-1", "abcde" + strings.Repeat("x", 123), true},
		{"129 ký tự", "truc-1", "abcde" + strings.Repeat("x", 124), false},
		{"chứa tên đăng nhập, khác hoa thường", "truc-1", "mat khau TRUC-1 day", false},
		{"bốn ký tự khác nhau", "truc-1", "abcdabcdabcdabcd", false},
		{"không phải UTF-8", "truc-1", "mat khau rat dai \xff\xfe", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckPassword(tt.login, logging.Secret(tt.password))
			if (err == nil) != tt.ok {
				t.Fatalf("CheckPassword = %v, muốn đạt = %v", err, tt.ok)
			}
			if err != nil && (!errors.Is(err, ErrBadPassword) || strings.Contains(err.Error(), tt.password)) {
				t.Errorf("lỗi phải bọc ErrBadPassword và không chép mật khẩu: %v", err)
			}
		})
	}
}

// TestPassword_Normalised kiểm rằng cùng một chữ gõ dạng ghép sẵn (NFC) và dạng tách rời (NFD) là một mật khẩu, cả
// lúc băm lẫn lúc kiểm, và khoảng trắng hai đầu không bị cắt.
func TestPassword_Normalised(t *testing.T) {
	const composed = "m\u1eadt kh\u1ea9u r\u1ea5t d\u00e0i"                         // "mật khẩu rất dài", ghép sẵn
	const decomposed = "ma\u0323\u0302t kha\u0302\u0309u ra\u0302\u0301t da\u0300i" // cùng chữ, dấu tách rời
	if composed == decomposed {
		t.Fatal("hai chuỗi thử phải khác byte")
	}
	for _, pair := range [][2]logging.Secret{{composed, decomposed}, {decomposed, composed}} {
		hash, err := HashPassword("truc-1", pair[0])
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := VerifyPassword(hash, pair[1]); !ok || err != nil {
			t.Errorf("dạng kia không khớp: %v, %v", ok, err)
		}
		if ok, err := VerifyPassword(hash, pair[1]+" "); ok || err != nil {
			t.Errorf("thêm khoảng trắng vẫn khớp: %v, %v", ok, err)
		}
	}
}

// TestPassword_HashAndVerify kiểm dạng chuỗi băm, muối mới mỗi lần, khớp và không khớp, và việc che khi in.
func TestPassword_HashAndVerify(t *testing.T) {
	first, err := HashPassword("truc-1", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashPassword("truc-1", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !strings.HasPrefix(string(first), "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("băm phải có muối mới và đúng tham số: %v", string(first) == string(second))
	}
	if ok, err := VerifyPassword(first, goodPassword); !ok || err != nil {
		t.Errorf("đúng mật khẩu: %v, %v", ok, err)
	}
	if ok, err := VerifyPassword(first, goodPassword+"x"); ok || err != nil {
		t.Errorf("sai mật khẩu: %v, %v", ok, err)
	}
	if printed := fmt.Sprintf("%v %s %#v", first, first, first); strings.Contains(printed, "argon2id") {
		t.Errorf("băm lọt ra khi in: %s", printed)
	}
}

// TestPassword_HugeParams_T50 kiểm rằng một dòng băm bị sửa để đòi nhiều RAM hay CPU, hay mang tham số làm argon2
// hoảng, bị từ chối trước khi băm.
func TestPassword_HugeParams_T50(t *testing.T) {
	// Dựng lúc chạy: chuỗi base64 gõ sẵn trông như một bí mật thật, và gitleaks không phân biệt được.
	salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte("s"), saltBytes))
	key := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte("k"), keyBytes))
	with := func(params string) PasswordHash {
		return PasswordHash("$argon2id$v=19$" + params + "$" + salt + "$" + key)
	}
	for name, hash := range map[string]PasswordHash{
		"RAM 4 TiB":      with("m=4294967295,t=2,p=1"),
		"RAM quá trần":   with("m=65537,t=2,p=1"),
		"11 vòng":        with("m=19456,t=11,p=1"),
		"0 vòng":         with("m=19456,t=0,p=1"),
		"0 luồng":        with("m=19456,t=2,p=0"),
		"255 luồng":      with("m=19456,t=2,p=255"),
		"số quá 32 bit":  with("m=99999999999,t=2,p=1"),
		"thiếu p":        with("m=19456,t=2"),
		"sai thuật toán": PasswordHash("$argon2i$v=19$m=19456,t=2,p=1$" + salt + "$" + key),
		"muối rỗng":      PasswordHash("$argon2id$v=19$m=19456,t=2,p=1$$" + key),
		"băm rỗng":       PasswordHash("$argon2id$v=19$m=19456,t=2,p=1$" + salt + "$"),
		"rỗng":           "",
		"chữ thường":     "mot mat khau luu tho",
	} {
		t.Run(name, func(t *testing.T) {
			if ok, err := VerifyPassword(hash, goodPassword); ok || !errors.Is(err, ErrBadHash) {
				t.Errorf("VerifyPassword = %v, %v; muốn ErrBadHash", ok, err)
			}
		})
	}
}

// FuzzParseHash đưa chuỗi tuỳ ý vào parseHash: không được hoảng, và thứ nó nhận phải nằm trong trần, tức đưa vào
// argon2 an toàn.
func FuzzParseHash(f *testing.F) {
	f.Add("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U")
	f.Add("$argon2id$v=19$m=65536,t=10,p=4$$")
	f.Add("$$$$$")
	f.Fuzz(func(t *testing.T, text string) {
		p, err := parseHash(PasswordHash(text))
		if err != nil {
			if !errors.Is(err, ErrBadHash) {
				t.Fatalf("lỗi không bọc ErrBadHash: %v", err)
			}
			return
		}
		if p.memory > maxArgonMemory || p.time < 1 || p.time > maxArgonTime || p.threads < 1 ||
			p.threads > maxArgonThreads || len(p.key) < minHashPart || len(p.key) > maxHashPart {
			t.Fatalf("nhận tham số ngoài trần: m=%d t=%d p=%d, băm %d byte", p.memory, p.time, p.threads, len(p.key))
		}
	})
}
