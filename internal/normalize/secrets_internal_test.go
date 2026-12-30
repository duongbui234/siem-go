package normalize

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"slices"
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
		// Đoạn chữ của XML còn đi qua bộ giải tham chiếu.
		"&#", "&#x", "&#1", "&amp;", "&#34;",
	} {
		line := []byte(strings.Repeat(piece, 256<<10/len(piece)))
		start := time.Now()
		maskSecrets(line)
		maskXML([]byte("<Event><Data>" + string(line) + "</Data></Event>"))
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

// TestMaskXML_KeepsReferences_TD100: che một đoạn chữ của XML chỉ được đổi đúng các byte của bí mật. Trước đây đoạn đó
// được giải năm thực thể có tên rồi mã hoá lại cả đoạn, nên "&#34;" thành "&amp;#34;" và kho mang chữ "&#34;" thay cho
// dấu nháy (TD-100); tệ hơn, "password=&#34;x&#34;" không bị che chút nào vì giá trị trông như rỗng.
func TestMaskXML_KeepsReferences_TD100(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"tham chiếu thập phân giữ nguyên", `&#34;tool.exe&#34; password=x`, `&#34;tool.exe&#34; password=***`},
		{"tham chiếu thập lục phân giữ nguyên", `&#x22;C:\a&#x22; --password &#x22;s3cret two&#x22; /q`, `&#x22;C:\a&#x22; --password &#x22;***&#x22; /q`},
		{"mật khẩu trong nháy viết bằng tham chiếu", `tool password=&#34;hunter2&#34;`, `tool password=&#34;***&#34;`},
		{"tên khoá viết bằng tham chiếu", `pass&#119;ord=abc123`, `pass&#119;ord=***`},
		{"số 0 đứng đầu dài tuỳ ý", `password=&#00000000000000000034;hunter2&#00000000000000000034;`, `password=&#00000000000000000034;***&#00000000000000000034;`},
		{
			"thứ không phải tham chiếu giữ nguyên", `a & b &nbsp; &#; &#x; &#xZZ; &#X22; & password=abc`,
			`a & b &nbsp; &#; &#x; &#xZZ; &#X22; & password=***`,
		},
		{"thực thể có tên và nháy viết thẳng", `&quot;x&quot; &apos;y&apos; "z" 'w' password=abc`, `&quot;x&quot; &apos;y&apos; "z" 'w' password=***`},
		{"mã cấm vẫn là một ký tự của giá trị", `password=&#0;abc`, `password=***`},
		{"mã quá lớn vẫn là một ký tự của giá trị", `password=&#99999999999999999999;abc`, `password=***`},
		{"& kết thúc một chữ như trong URL", `password=abc&#38;def`, `password=***&#38;def`},
		{"JSON số cần thêm nháy", `{&quot;password&quot;: 12345}`, `{&quot;password&quot;: &quot;***&quot;}`},
		{name: "không có gì để che", text: `&#34;tool.exe&#34; &amp; &#x3C;x`},
		{name: "đã che", text: `password=&#34;***&#34;`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const head, tail = `<Event><EventData><Data Name='CommandLine'>`, `</Data></EventData></Event>`
			want := tc.want
			if want == "" {
				want = tc.text
			}
			got, changed := maskXML([]byte(head + tc.text + tail))
			if string(got) != head+want+tail {
				t.Fatalf("maskXML(%q)\n  = %q\nmuốn %q", tc.text, got, head+want+tail)
			}
			if changed != (want != tc.text) {
				t.Errorf("báo có che = %v", changed)
			}
			if again, _ := maskXML(got); !bytes.Equal(again, got) {
				t.Errorf("che lần hai còn đổi: %q", again)
			}
		})
	}
}

// FuzzMaskXML_TD100: XML do người lạ viết. Che không được panic, không được sửa dòng vào, không được làm hỏng UTF-8 và
// chạy lại không đổi gì thêm. Không đòi "chỉ đổi giá trị" bằng một phép so riêng: bản thử đó sẽ là một bộ đọc XML thứ
// hai, còn bảng ca ở trên đã khoá từng dạng.
func FuzzMaskXML_TD100(f *testing.F) {
	for _, seed := range []string{
		`<Event><Data Name='CommandLine'>&#34;tool.exe&#34; password=x</Data></Event>`,
		`<Event><Data>&#x22;password&#x22;:&#x22;a b&#x22;</Data></Event>`,
		`<Event><Data>password=&#0;&#55296;&#99999999999;</Data></Event>`,
		`<Event><Data Name='NewPassword'>&#42;</Data></Event>`,
		`<Event>&#&#x&;password=&`,
		`<Event><Data>pwd&#61;abc token:&quot;x</Data>`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		original := bytes.Clone(line)
		got, changed := maskXML(line)
		if !bytes.Equal(line, original) {
			t.Fatal("sửa dòng đầu vào")
		}
		if !changed && !bytes.Equal(got, original) {
			t.Fatalf("báo không che mà dòng đổi: %q → %q", line, got)
		}
		if utf8.Valid(line) && !utf8.Valid(got) {
			t.Fatalf("UTF-8 hỏng: %q → %q", line, got)
		}
		if again, _ := maskXML(got); !bytes.Equal(again, got) {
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

// FuzzDecodeXML_TD100: bộ giải của bước che phải đọc đúng chữ mà parser đọc, vì chỗ hai bên lệch nhau là chỗ bí mật lọt:
// bước che thấy một giá trị, kho lại lưu một giá trị khác. Đối chiếu với encoding/xml trên mọi đoạn chữ mà encoding/xml
// nhận; đoạn nó từ chối thì sự kiện thành Base Event và không có cột nào để so.
func FuzzDecodeXML_TD100(f *testing.F) {
	for _, seed := range []string{
		`&#34;a&#x22;`, `&lt;&gt;&amp;&quot;&apos;`, `&#000000034;`, `&#55296;`, `&#x10FFFF;`, `a&amp;#34;b`, `đặng &#273;`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		// "<" mở thẻ, "\r" bị XML chuẩn hoá thành "\n", "]]>" bị cấm trong chữ: ba thứ đó không phải việc của bộ giải.
		if !utf8.ValidString(text) || strings.ContainsAny(text, "<\r") || strings.Contains(text, "]]>") {
			t.Skip()
		}
		var want string
		if err := xml.Unmarshal([]byte("<a>"+text+"</a>"), &want); err != nil {
			t.Skip()
		}
		plain, at := decodeXML([]byte(text))
		if string(plain) != want {
			t.Fatalf("decodeXML(%q) = %q, encoding/xml = %q", text, plain, want)
		}
		if len(at) != len(plain)+1 || at[len(plain)] != len(text) || !slices.IsSorted(at) {
			t.Fatalf("bảng vị trí sai cho %q: %v", text, at)
		}
	})
}
