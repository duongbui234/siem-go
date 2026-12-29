package normalize

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// TestMaskSecrets_T39 khoá từng dạng bí mật và từng dòng thật trông giống bí mật mà không phải. want rỗng nghĩa là dòng
// phải giữ nguyên.
func TestMaskSecrets_T39(t *testing.T) {
	cases := []struct{ name, line, want string }{
		{"có cách hai bên", "password = s3cr3t", "password = ***"},
		{"mũi tên", "password => s3cr3t", "password => ***"},
		{"khoá=giá trị", "login user=an password=s3cr3t! ok", "login user=an password=*** ok"},
		{"khoá có tiền tố, chữ hoa", "DB_PASSWORD=abc123 MYSQL_PWD=xyz", "DB_PASSWORD=*** MYSQL_PWD=***"},
		{"hai chấm có cách", "new password: hunter2", "new password: ***"},
		{"trong câu truy vấn URL", "GET /login?user=an&password=abc&x=1", "GET /login?user=an&password=***&x=1"},
		{"chuỗi kết nối", "Server=db;Pwd=s3cret;Database=x", "Server=db;Pwd=***;Database=x"},
		{"có nháy đơn và dấu cách", "secret='hai chữ' next=1", "secret='***' next=1"},
		{"JSON chuỗi", `{"user":"an","password":"a b\"c","n":1}`, `{"user":"an","password":"***","n":1}`},
		{"JSON số", `{"password": 12345, "n":1}`, `{"password": "***", "n":1}`},
		{"JSON trong chuỗi JSON", `{"message":"body {\"token\":\"abc\"}"}`, `{"message":"body {\"token\":\"***\"}"}`},
		{"header Bearer", "Authorization: Bearer eyJhbGciOi.J9.sig", "Authorization: Bearer ***"},
		{"header Basic", "authorization=Basic dXNlcjpwYXNz end", "authorization=Basic *** end"},
		{"Bearer đứng một mình", "sent Bearer abcdefghijklmnop1234 to api", "sent Bearer *** to api"},
		{"mật khẩu trong URL", "connect postgres://an:s3cret@db:5432/x", "connect postgres://an:***@db:5432/x"},
		{"cờ dòng lệnh", "COMMAND=/usr/bin/tool --password s3cret --user an", "COMMAND=/usr/bin/tool --password *** --user an"},
		{"lệnh sudo", "an : TTY=pts/0 ; PWD=/home/an ; COMMAND=/bin/curl -H x-api-key:abc123", "an : TTY=pts/0 ; PWD=/home/an ; COMMAND=/bin/curl -H x-api-key:***"},
		{"trong ngoặc", "(token=abc)", "(token=***)"},
		{"nháy không đóng", `password="abc def`, `password="***`},

		{name: "sshd hỏng mật khẩu", line: "Failed password for root from 45.9.1.2 port 51234 ssh2"},
		{name: "sshd đăng nhập được", line: "Accepted password for deploy from 10.0.1.5 port 51514 ssh2"},
		{name: "PAM", line: "pam_unix(passwd:chauthtok): password changed for an"},
		{name: "PAM dịch vụ tên password", line: "pam_unix(password:auth): check pass"},
		{name: "tên chương trình passwd", line: "passwd: password updated successfully"},
		{name: "thư mục đang đứng của sudo", line: "TTY=pts/0 ; PWD=/root ; USER=root"},
		{name: "giá trị rỗng", line: `password= token="" secret=null key_password=-`},
		{name: "giá trị rỗng trước khoá khác", line: "user= password= ip=10.0.0.1"},
		{name: "đã che", line: "password=*** token=\"********\""},
		{name: "chuỗi JSON kết thúc ngay sau dấu bằng", line: `{"msg":"reset password=","ok":true}`},
		{name: "khoá JSON chứa dấu bằng", line: `{"token=" : "x"}`},
		{name: "số đếm token", line: `{"max_tokens": 100, "token_type": "Bearer", "password_expired": false}`},
		{name: "câu có chữ bearer", line: "he is the bearer of bad news"},
		{name: "địa chỉ URL không mật khẩu", line: "GET http://an@example.test:8080/path"},
		{name: "giờ và IPv6", line: "Dec  3 10:11:12 host app: peer 2001:db8::1 secret::class"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.line
			}
			got, changed := maskSecrets([]byte(tc.line))
			if string(got) != want {
				t.Fatalf("maskSecrets(%q)\n  = %q\nmuốn %q", tc.line, got, want)
			}
			if changed != (want != tc.line) {
				t.Errorf("báo có che = %v", changed)
			}
			if json.Valid([]byte(tc.line)) && !json.Valid(got) {
				t.Errorf("JSON hỏng sau khi che: %s", got)
			}
		})
	}
}

// TestMaskSecrets_NothingNoAlloc: dòng không có gì để che không được tốn một lần cấp phát nào, vì đó là gần như mọi dòng.
func TestMaskSecrets_NothingNoAlloc(t *testing.T) {
	line := []byte("<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2")
	if n := testing.AllocsPerRun(100, func() { maskSecrets(line) }); n != 0 {
		t.Errorf("cấp phát %v lần", n)
	}
}

// TestMaskSecrets_Linear_T09: dòng 256 KiB dựng riêng để hại không được tốn thời gian bình phương theo độ dài, vì một nguồn
// gửi nó liên tục sẽ làm đứng việc chuẩn hoá của mọi nguồn. Ngưỡng rộng: bản bình phương mất hàng chục giây.
func TestMaskSecrets_Linear_T09(t *testing.T) {
	for _, piece := range []string{
		"password=", `password="`, "PWD=/", "--token ", "--token '", "bearer ", "://a:b@", "authorization=bearer ",
		"a:", `"token":`, "-", " ", "password=***", `token="***"`, `{"secret":`,
	} {
		line := []byte(strings.Repeat(piece, 256<<10/len(piece)))
		start := time.Now()
		maskSecrets(line)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("dòng lặp %q mất %s", piece, took)
		}
	}
}

// FuzzMaskSecrets_T39: dòng log do người lạ viết. Che không được panic, không được làm hỏng UTF-8 hay JSON đang đúng, và
// chạy lại không đổi gì thêm.
func FuzzMaskSecrets_T39(f *testing.F) {
	for _, seed := range []string{
		`{"password":"x"}`, `password=`, `token="`, `Authorization: Bearer abc`, `a://b:c@d`, `--token x`,
		`{"m":"\"secret\": 1"}`, `pwd=/x PWD=/y`, "password:\\\"", `{"apikey":-1.5e3}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		original := bytes.Clone(line)
		got, _ := maskSecrets(line)
		if !bytes.Equal(line, original) {
			t.Fatal("sửa dòng đầu vào")
		}
		if utf8.Valid(line) && !utf8.Valid(got) {
			t.Fatalf("UTF-8 hỏng: %q → %q", line, got)
		}
		if json.Valid(line) && !json.Valid(got) {
			t.Fatalf("JSON hỏng: %q → %q", line, got)
		}
		if again, _ := maskSecrets(got); !bytes.Equal(again, got) {
			t.Fatalf("che lần hai còn đổi: %q → %q → %q", line, got, again)
		}
	})
}

// BenchmarkMaskSecrets đo giá mà mọi dòng log phải trả.
func BenchmarkMaskSecrets(b *testing.B) {
	line := []byte("<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2")
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		maskSecrets(line)
	}
}
