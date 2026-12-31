package decl_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// jsonCase dựng một tệp parser đọc JSON có một ca 3002 nhận mọi dòng có trường k, với các dòng của set (đã thụt sáu dấu
// cách). Dùng JSON để giá trị có dấu cách đi vào nguyên, không phải qua regex.
func jsonCase(set string) string {
	return chainHead("[json]") + "cases:\n  - name: ca\n    when: {field: k, exists: true}\n    class: 3002\n    activity: 1\n    set:\n" + set
}

// zoned là đầu vào có múi giờ nguồn +07:00, khác UTC, để thấy giờ không ghi múi tính theo đâu.
func zoned(line string) parsers.Input {
	in := input(line)
	in.Location = time.FixedZone("nguon", 7*3600)
	return in
}

// TestDecl_PlainTimeForms khoá các dạng giờ của ADR-0064: "2006-01-02 15:04:05[.phần lẻ]" kèm múi viết nhiều kiểu. Không múi
// hay tên viết tắt thì as: time lấy múi của nguồn còn as: time_utc lấy UTC; dạng lạ là lỗi cú pháp của cả dòng.
func TestDecl_PlainTimeForms(t *testing.T) {
	t.Parallel()
	source := compile(t, jsonCase("      time: {from: at, as: time}\n"))
	utc := compile(t, jsonCase("      time: {from: at, as: time_utc}\n"))
	at := func(hour, minute, second, nanos int) time.Time {
		return time.Date(2026, 12, 30, hour, minute, second, nanos, time.UTC)
	}
	tests := []struct {
		name, text  string
		source, utc time.Time // giờ mong đợi theo as: time (nguồn +07) và as: time_utc; zero nghĩa là không đọc được
	}{
		{"không múi", "2026-12-30 10:00:00", at(3, 0, 0, 0), at(10, 0, 0, 0)},
		{"phần lẻ", "2026-12-30 10:00:00.123", at(3, 0, 0, 123e6), at(10, 0, 0, 123e6)},
		{"UTC", "2026-12-30 10:00:00.123 UTC", at(10, 0, 0, 123e6), at(10, 0, 0, 123e6)},
		{"GMT", "2026-12-30 10:00:00 GMT", at(10, 0, 0, 0), at(10, 0, 0, 0)},
		{"±hh", "2026-12-30 10:00:00.123 +07", at(3, 0, 0, 123e6), at(3, 0, 0, 123e6)},
		{"±hhmm", "2026-12-30 10:00:00 -0330", at(13, 30, 0, 0), at(13, 30, 0, 0)},
		{"±hh:mm", "2026-12-30 10:00:00 +05:45", at(4, 15, 0, 0), at(4, 15, 0, 0)},
		{"tên viết tắt bị bỏ qua", "2026-12-30 10:00:00 CEST", at(3, 0, 0, 0), at(10, 0, 0, 0)},
		{"tên hai chữ", "2026-12-30 10:00:00 ET", at(3, 0, 0, 0), at(10, 0, 0, 0)},
		{"tên năm chữ", "2026-12-30 10:00:00 ACWST", at(3, 0, 0, 0), at(10, 0, 0, 0)},
		{name: "tên sáu chữ", text: "2026-12-30 10:00:00 ABCDEF"},
		{name: "tên một chữ", text: "2026-12-30 10:00:00 Z"},
		{name: "tên chữ thường", text: "2026-12-30 10:00:00 cest"},
		{name: "múi quá 23 giờ", text: "2026-12-30 10:00:00 +24"},
		{name: "phút múi quá 59", text: "2026-12-30 10:00:00 +0760"},
		{name: "múi ba chữ số", text: "2026-12-30 10:00:00 +700"},
		{name: "chữ thừa sau múi", text: "2026-12-30 10:00:00 UTC x"},
		{name: "dấu cách thừa", text: "2026-12-30 10:00:00 "},
		{name: "ngày không có", text: "2026-02-30 10:00:00"},
		{name: "thiếu giây", text: "2026-12-30 10:00 +07:00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, c := range []struct {
				as      string
				program *decl.Program
				want    time.Time
			}{{"time", source, tt.source}, {"time_utc", utc, tt.utc}} {
				ev, err := c.program.Parse(t.Context(), zoned(`{"k":"x","at":"`+tt.text+`"}`))
				switch {
				case c.want.IsZero():
					if !errors.Is(err, parsers.ErrSyntax) {
						t.Errorf("as: %s, %q: err = %v, muốn lỗi cú pháp", c.as, tt.text, err)
					}
				case err != nil || ev.Time != c.want.UnixMilli():
					t.Errorf("as: %s, %q = %v (err %v), muốn %v", c.as, tt.text, time.UnixMilli(ev.Time).UTC(), err, c.want)
				}
			}
		})
	}
}

// TestDecl_Append khoá append (ADR-0064): nối sep và trường phụ sau giá trị chính khi trường phụ có chữ; as chỉ đổi giá
// trị chính; giá trị chính rỗng thì trường không được ghi; trường đã nối không nằm lại trong unmapped.
func TestDecl_Append(t *testing.T) {
	t.Parallel()
	const set = "      unmapped.url: {from: stem, as: lower, append: {from: query, sep: \"?\"}}\n"
	p := compile(t, jsonCase(set))
	tests := []struct {
		name, line string
		want       map[string]string
	}{
		{"có cả hai", `{"k":"x","stem":"/A","query":"Q=1"}`, map[string]string{"k": "x", "url": "/a?Q=1"}},
		{"trường phụ vắng", `{"k":"x","stem":"/A"}`, map[string]string{"k": "x", "url": "/a"}},
		{"trường phụ rỗng", `{"k":"x","stem":"/A","query":""}`, map[string]string{"k": "x", "url": "/a"}},
		{"giá trị chính vắng", `{"k":"x","query":"Q=1"}`, map[string]string{"k": "x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := p.Parse(t.Context(), input(tt.line))
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, ev.Unmapped); diff != "" {
				t.Errorf("unmapped sai (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestDecl_SHA256_Skips khoá as: sha256 (ADR-0064): lấy đúng 64 chữ hex, hay phần sau "SHA256=", ra chữ thường; không
// thấy thì bỏ trường mà không lỗi, phần còn lại của dòng đọc tiếp, và chuỗi gốc vẫn ở unmapped. Băm và đường dẫn của cùng
// một tệp không xoá nhau dù ghi theo thứ tự nào.
func TestDecl_SHA256_Skips(t *testing.T) {
	t.Parallel()
	const sum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	upper := strings.ToUpper(sum)
	p := compile(t, jsonCase("      process.file.hashes.sha256: {from: h, as: sha256}\n      process.file.path: {from: path}\n"+
		"      file.path: {from: path}\n      file.hashes.sha256: {from: h, as: sha256}\n"))
	tests := []struct {
		name, hashes, want string // want rỗng là không có băm
	}{
		{"64 chữ hex", upper, sum},
		{"Sysmon một thuật toán", "SHA256=" + upper, sum},
		{"Sysmon nhiều thuật toán", "MD5=0CC175B9C0F1B6A831C399E269772661,SHA256=" + upper + ",IMPHASH=00000000000000000000000000000000", sum},
		{"chỉ MD5", "MD5=0CC175B9C0F1B6A831C399E269772661", ""},
		{"63 chữ", sum[:63], ""},
		{"65 chữ", sum + "0", ""},
		{"65 chữ sau nhãn", "SHA256=" + sum + "0", ""},
		{"nhãn mà không có gì", "SHA256=", ""},
		{"không phải hex", strings.Repeat("g", 64), ""},
		{"chữ thường của nhãn", "sha256=" + sum, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := p.Parse(t.Context(), input(`{"k":"x","path":"/bin/sh","h":"`+tt.hashes+`"}`))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var hashes []ocsf.Fingerprint
			if tt.want != "" {
				hashes = []ocsf.Fingerprint{{Algorithm: "SHA-256", AlgorithmID: 3, Value: tt.want}}
			}
			file := &ocsf.File{Path: "/bin/sh", Hashes: hashes}
			if diff := cmp.Diff(file, ev.File); diff != "" {
				t.Errorf("file sai (-muốn +được):\n%s", diff)
			}
			if diff := cmp.Diff(file, ev.Process.File); diff != "" {
				t.Errorf("process.file sai (-muốn +được):\n%s", diff)
			}
			// Đọc bằng as: sha256 không tính là đã chép: cả chuỗi còn ở unmapped, kể cả phần thuật toán khác.
			if ev.Unmapped["h"] != tt.hashes {
				t.Errorf("unmapped.h = %q, muốn %q", ev.Unmapped["h"], tt.hashes)
			}
		})
	}
}

// TestCompile_RejectsFormats khoá các lỗi của những phép mới (ADR-0064) lộ ở lúc biên dịch, không phải lúc có log.
func TestCompile_RejectsFormats(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, set, want string
	}{
		{"đích băm không as", "      file.hashes.sha256: {from: h}\n", `field "file.hashes.sha256" wants as: sha256`},
		{"đích băm as khác", "      file.hashes.sha256: {from: h, as: lower}\n", "wants as: sha256"},
		{"băm hằng", "      file.hashes.sha256: {const: x}\n", "a file hash cannot be a constant"},
		{"sha256 cho địa chỉ", "      src_endpoint.ip: {from: h, as: sha256}\n", "wants as: ip"},
		{"time_utc cho chữ", "      user.name: {from: h, as: time_utc}\n", "wants as: lower, basename, url_decode, sha256 or nothing"},
		{"append cho số", "      status_id: {from: h, as: int, append: {from: h, sep: x}}\n", "append needs a text field"},
		{"append cho địa chỉ", "      src_endpoint.ip: {from: h, as: ip, append: {from: h, sep: x}}\n", "append needs a text field"},
		{"append thiếu sep", "      user.name: {from: h, append: {from: h}}\n", `missing key "sep"`},
		{"append thiếu from", "      user.name: {from: h, append: {sep: x}}\n", `missing key "from"`},
		{"append khoá lạ", "      user.name: {from: h, append: {from: h, sep: x, as: lower}}\n", `unknown key "as"`},
		{"append trường lạ", "      user.name: {from: h, append: {from: \"a b\", sep: x}}\n", `nothing provides "a b"`},
		{"append với map", "      user.name: {from: h, map: {a: b}, append: {from: h, sep: x}}\n", "map takes only from"},
		{"append với const", "      user.name: {const: x, append: {from: h, sep: x}}\n", "const takes no other key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := decl.Compile([]byte(jsonCase(tt.set)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Compile() = %v, muốn lỗi chứa %q", err, tt.want)
			}
		})
	}
}

// FuzzDeclFormats chạy hai bộ đọc mới trên giá trị bất kỳ từ log (byte do người lạ gửi): không panic, giờ đọc được thì
// dương, và băm ra luôn là 64 chữ hex thường.
func FuzzDeclFormats(f *testing.F) {
	for _, s := range []string{
		"", "2026-12-30 10:00:00", "2026-12-30 10:00:00.123 +07", "2026-12-30 10:00:00 +05:45", "2026-12-30 10:00:00 CEST",
		"2026-12-30 10:00:00 +", "1969-12-31 23:59:59 UTC", "0000-01-01 00:00:00", "SHA256=", "SHA256=9f86d081",
		"SHA1=a,SHA256=9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08,x",
	} {
		f.Add(s)
	}
	p, err := decl.Compile([]byte(chainHead("[kv]") + "cases:\n  - name: ca\n    when: {field: v, exists: true}\n    class: 3002\n" +
		"    activity: 1\n    set:\n      time: {from: v, as: time}\n"))
	if err != nil {
		f.Fatal(err)
	}
	hash, err := decl.Compile([]byte(jsonCase("      file.hashes.sha256: {from: k, as: sha256}\n")))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
		if ev, err := p.Parse(t.Context(), input(`v="`+quoted+`"`)); err == nil && ev.Time < 0 {
			t.Errorf("%q ra giờ âm %d", s, ev.Time)
		}
		ev, err := hash.Parse(t.Context(), input(`{"k":"`+quoted+`"}`))
		if err != nil || ev.File == nil {
			return // chuỗi không đóng khung được thành JSON, hay không có băm
		}
		v := ev.File.Hashes[0].Value
		if len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
			t.Errorf("%q ra băm %q", s, v)
		}
	})
}
