package decl_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// header là phần đầu hợp lệ của một tệp parser, chiếm năm dòng; các bài nối read và cases vào sau.
const header = "id: thu\nversion: 1.0.0\nauthor: siem-go\nlicense: MIT\nread: [syslog]\n"

// oneCase dựng một tệp parser một ca: điều kiện when và các dòng của set (đã thụt đúng sáu dấu cách).
func oneCase(when, set string) string {
	return header + "cases:\n  - name: ca\n    when: " + when + "\n    class: 3002\n    activity: 1\n    set:\n" + set
}

// classless dựng một tệp parser một ca lớp 0 với điều kiện when và các dòng của set (ADR-0065).
func classless(when, set string) string {
	return header + "cases:\n  - name: ca\n    when: " + when + "\n    class: 0\n    set:\n" + set
}

// compile biên dịch src và dừng bài nếu hỏng.
func compile(t testing.TB, src string) *decl.Program {
	t.Helper()
	p, err := decl.Compile([]byte(src))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

// input dựng đầu vào của một dòng với múi giờ và giờ nhận cố định, để RFC 3164 suy năm như nhau ở mọi máy.
func input(line string) parsers.Input {
	return parsers.Input{
		Payload:    []byte(line),
		Location:   time.UTC,
		ReceivedAt: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
	}
}

// TestCompile_Rejects khoá rằng mọi lỗi trong tệp lộ ở lúc biên dịch và chỉ đúng dòng: người viết parser không phải đợi
// có log mới biết mình gõ sai.
func TestCompile_Rejects(t *testing.T) {
	const msg = `{field: msg, regex: '^(?P<a>\S+)$'}`
	const ok = "      user.name: {from: a}\n"
	tests := []struct {
		name, src, want string
	}{
		{"empty file", "", "file is empty"},
		{"two documents", header + "cases: []\n---\nid: x\n", "exactly one YAML document"},
		{"not yaml", "id: [", "parse YAML"},
		{"alias", header + "cases: &c []\ncore: *c\n", "line 7: YAML aliases are not allowed"},
		{"unknown top key", header + "casez: []\n", `line 6: unknown key "casez"`},
		{"duplicate key", header + "id: lai\n", `line 6: key "id" appears twice`},
		{"missing id", "version: 1.0.0\n", `line 1: missing key "id"`},
		{"missing license", "id: thu\nversion: 1.0.0\nauthor: a\nread: [syslog]\n", `missing key "license"`},
		{"bad id", strings.Replace(oneCase(msg, ok), "id: thu", "id: Thu Log", 1), "line 1: id must be"},
		{"bad version", strings.Replace(oneCase(msg, ok), "1.0.0", "1", 1), "line 2: version must look like"},
		{"missing read", "id: thu\nversion: 1.0.0\nauthor: a\nlicense: MIT\ncases: []\n", `missing key "read"`},
		{"unknown reader", strings.Replace(oneCase(msg, ok), "[syslog]", "[xml]", 1), `unknown reader "xml"`},
		{"missing cases", header, `missing key "cases"`},
		{"no case", header + "cases: []\n", "line 6: cases must be a non-empty list"},
		{"unknown case key", oneCase(msg, ok) + "    stop: true\n", `line 13: unknown key "stop"`},
		{"missing class", header + "cases:\n  - name: ca\n    when: " + msg + "\n    activity: 1\n    set: {}\n", `missing key "class"`},
		{"class of a detection", strings.Replace(oneCase(msg, ok), "3002", "2004", 1), "line 9: class 2004"},
		{"activity too big", strings.Replace(oneCase(msg, ok), "activity: 1", "activity: 100", 1), "line 10: activity"},
		{"duplicate case", oneCase(msg, ok) + "  - name: ca\n    when: " + msg + "\n    class: 3002\n    activity: 1\n    set: {}\n", `case name "ca" appears twice`},
		{"condition without test", oneCase("{field: msg}", ok), "exactly one of regex"},
		{"two tests", oneCase("{field: msg, eq: a, prefix: a}", ok), "exactly one of regex"},
		{"condition on unknown field", oneCase("{field: user, eq: a}", ok), `unknown field "user"`},
		{"eq not text", oneCase("{field: msg, eq: [a]}", ok), "non-empty value"},
		{"in item not text", oneCase("{field: msg, in: [[a]]}", ok), "non-empty value"},
		{"in empty", oneCase("{field: msg, in: []}", ok), "non-empty list"},
		{"exists not boolean", oneCase("{field: msg, exists: maybe}", ok), "true or false"},
		{"bad regex", oneCase(`{field: msg, regex: '('}`, ok), "line 8: bad regular expression"},
		{"group shadows reader field", oneCase(`{field: msg, regex: '(?P<host>x)'}`, ok), `group name "host" is already taken`},
		{"unknown target", oneCase(msg, "      user.nmae: {from: a}\n"), `line 12: unknown field "user.nmae"`},
		{"system target", oneCase(msg, "      metadata.uid: {from: a}\n"), `unknown field "metadata.uid"`},
		{"system unmapped", oneCase(msg, "      unmapped.siem.source_id: {from: a}\n"), `unknown field "unmapped.siem.source_id"`},
		{"unknown group", oneCase(msg, "      user.name: {from: b}\n"), `line 12: nothing provides "b"`},
		{"group of another case", oneCase(msg, ok) + "  - name: hai\n    when: {field: msg, eq: x}\n    class: 3002\n    activity: 1\n    set:\n      user.name: {from: a}\n", `line 18: nothing provides "a"`},
		{"from and const", oneCase(msg, "      user.name: {from: a, const: x}\n"), "exactly one of from, const"},
		{"const with as", oneCase(msg, "      user.name: {const: x, as: lower}\n"), "const takes no other key"},
		{"ip without as", oneCase(msg, "      src_endpoint.ip: {from: a}\n"), "wants as: ip"},
		{"port as int", oneCase(msg, "      src_endpoint.port: {from: a, as: int}\n"), "wants as: port"},
		{"port const too big", oneCase(msg, "      src_endpoint.port: {const: 70000}\n"), "at most 65535"},
		{"port map too big", oneCase(msg, "      src_endpoint.port: {from: a, map: {x: 70000}}\n"), "at most 65535"},
		{"as is a list", oneCase(msg, "      user.name: {from: a, as: [lower]}\n"), "non-empty value"},
		{"bad const ip", oneCase(msg, "      src_endpoint.ip: {const: nope}\n"), "want an IP address"},
		{"const time", oneCase(msg, "      time: {const: x}\n"), "time cannot be a constant"},
		{"map with as", oneCase(msg, "      status_id: {from: a, as: int, map: {x: 1}}\n"), "map takes only from"},
		{"keep_empty on number", oneCase(msg, "      status_id: {from: a, as: int, keep_empty: true}\n"), "keep_empty"},
		{"split without take", oneCase(msg, "      user.name: {from: a, split: {by: x}}\n"), `missing key "take"`},
		{"core unknown", oneCase(msg, ok) + "core: [user.nmae]\n", `line 13: unknown field "user.nmae"`},
		{"mask not a list", strings.Replace(oneCase(msg, ok), "cases:", "mask: a\ncases:", 1), "line 6: mask must be a non-empty list"},
		{"mask without group", strings.Replace(oneCase(msg, ok), "cases:", "mask: ['card=\\d+']\ncases:", 1), "needs a group"},
		{"mask bad regex", strings.Replace(oneCase(msg, ok), "cases:", "mask: ['(']\ncases:", 1), "line 6: bad regular expression"},
		{"too many masks", strings.Replace(oneCase(msg, ok), "cases:", "mask: ["+strings.Repeat("'(a)', ", 21)+"]\ncases:", 1), "at most 20 mask"},
		{"drop false", header + "cases:\n  - name: ca\n    when: " + msg + "\n    drop: false\n", "line 9: drop must be true"},
		{"drop with class", oneCase(msg, ok) + "    drop: true\n", `cannot have "class"`},
		{"drop with sample", header + "cases:\n  - name: ca\n    when: " + msg + "\n    drop: true\n    sample: {one_in: 2}\n", `cannot have "sample"`},
		{"drop without when", header + "cases:\n  - name: ca\n    drop: true\n", `missing key "when"`},
		{"sample without one_in", oneCase(msg, ok) + "    sample: {}\n", `missing key "one_in"`},
		{"sample keeps all", oneCase(msg, ok) + "    sample: {one_in: 1}\n", "one_in must be between 2"},
		{"sample too rare", oneCase(msg, ok) + "    sample: {one_in: 1000001}\n", "one_in must be between 2"},
		{"sample unknown key", oneCase(msg, ok) + "    sample: {keep: 2}\n", `unknown key "keep"`},
		{"class 0 with empty set", header + "cases:\n  - name: ca\n    when: " + msg + "\n    class: 0\n    set: {}\n", `line 10: case "ca" has class 0 (read, but no class yet), so set can only give "time"`},
		{"class 0 with another target", classless(msg, "      user.name: {from: a}\n"), `set can only give "time"`},
		{"class 0 with time and another target", classless(msg, "      time: {from: a, as: time}\n      user.name: {from: a}\n"), `set can only give "time"`},
		{"class 0 time const", classless(msg, "      time: {const: x}\n"), `unknown key "const"`},
		{"class 0 time split", classless(msg, "      time: {from: a, as: time, split: {by: x, take: 1}}\n"), `unknown key "split"`},
		{"class 0 time map", classless(msg, "      time: {from: a, map: {x: 1}}\n"), `unknown key "map"`},
		{"class 0 time without as", classless(msg, "      time: {from: a}\n"), `field "time" wants as: time`},
		{"class 0 time without from", classless(msg, "      time: {as: time}\n"), "exactly one of from, const"},
		{"class 0 time from nothing", classless(msg, "      time: {from: b, as: time}\n"), `nothing provides "b"`},
		{"class 0 with activity", header + "cases:\n  - name: ca\n    when: " + msg + "\n    class: 0\n    activity: 1\n", `cannot have "activity"`},
		{"class 0 with sample", header + "cases:\n  - name: ca\n    when: " + msg + "\n    class: 0\n    sample: {one_in: 2}\n", `cannot have "sample"`},
		{"class 0 without when", header + "cases:\n  - name: ca\n    class: 0\n", `missing key "when"`},
		{"class not a number", strings.Replace(oneCase(msg, ok), "3002", "base", 1), "line 9: want a number"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decl.Compile([]byte(tt.src))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Compile error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

// TestCompile_Limits khoá ba trần của một tệp ở đúng biên: nhận đúng bằng trần, từ chối khi quá một đơn vị.
func TestCompile_Limits(t *testing.T) {
	// cases dựng tệp n ca.
	cases := func(n int) string {
		var b strings.Builder
		b.WriteString(header + "cases:\n")
		for i := range n {
			fmt.Fprintf(&b, "  - {name: c%d, when: {field: msg, eq: x}, class: 3002, activity: 1, set: {}}\n", i)
		}
		return b.String()
	}
	// sized đệm một tệp hợp lệ bằng comment cho dài đúng n byte.
	sized := func(n int) string {
		src := cases(1) + "#"
		return src + strings.Repeat("x", n-len(src))
	}
	// regexes dựng mỗi ca một regex là n chữ thường; regex như vậy biên dịch ra n+2 lệnh.
	regexes := func(sizes ...int) string {
		var b strings.Builder
		b.WriteString(header + "cases:\n")
		for i, n := range sizes {
			fmt.Fprintf(&b, "  - {name: c%d, when: {field: msg, regex: '%s'}, class: 3002, activity: 1, set: {}}\n",
				i, strings.Repeat("a", n))
		}
		return b.String()
	}
	// readers thay danh sách bộ đọc bằng n bộ.
	readers := func(n int) string {
		return strings.Replace(cases(1), "[syslog]", "["+strings.TrimSuffix(strings.Repeat("syslog,", n), ",")+"]", 1)
	}
	tests := []struct {
		name, src, want string // want rỗng: biên dịch được
	}{
		{"file at limit", sized(64 << 10), ""},
		{"file over limit", sized(64<<10 + 1), "larger than 65536 bytes"},
		{"cases at limit", cases(200), ""},
		{"cases over limit", cases(201), "at most 200 cases"},
		{"regex size at limit", regexes(4998), ""},
		{"regex size over limit", regexes(4999), "more than 5000 instructions"},
		{"regex sizes add up over cases", regexes(2500, 2500), "more than 5000 instructions"},
		{"three readers are within the cap", strings.Replace(cases(1), "[syslog]", "[syslog, kv, {kv: {from: msg_2}}]", 1), ""},
		{"four readers", readers(4), "at most 3 readers"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decl.Compile([]byte(tt.src))
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("Compile: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Compile error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

// matched dựng sự kiện mong đợi của một ca 3002 hoạt động 1 rồi để fill ghi thêm trường.
func matched(fill func(*ocsf.Event)) ocsf.Event {
	ev := ocsf.Event{ClassUID: 3002, CategoryUID: 3, ActivityID: 1, TypeUID: 300201}
	if fill != nil {
		fill(&ev)
	}
	return ev
}

// TestProgram_Operations khoá từng thao tác của tệp parser trên một dòng cụ thể.
func TestProgram_Operations(t *testing.T) {
	const words = `{field: msg, regex: '^(?P<a>\S*) ?(?P<b>\S*)$'}`
	tests := []struct {
		name, when, set, line string
		want                  ocsf.Event
	}{
		{
			name: "capture and unmapped",
			when: words, set: "      user.name: {from: a}\n      unmapped.second: {from: b}\n",
			line: "an binh",
			want: matched(func(ev *ocsf.Event) {
				ev.User, ev.Unmapped = &ocsf.User{Name: "an"}, map[string]string{"second": "binh"}
			}),
		},
		{
			name: "empty value writes nothing",
			when: words, set: "      user.name: {from: a}\n      unmapped.second: {from: b}\n",
			line: "an",
			want: matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{Name: "an"} }),
		},
		{
			name: "keep_empty keeps the field",
			when: words, set: "      user.name: {from: b, keep_empty: true}\n",
			line: "an",
			want: matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{} }),
		},
		{
			name: "ip unmaps a 4-in-6 address and port is a number",
			when: words, set: "      src_endpoint.ip: {from: a, as: ip}\n      src_endpoint.port: {from: b, as: port}\n",
			line: "::ffff:10.0.0.1 65535",
			want: matched(func(ev *ocsf.Event) { ev.SrcEndpoint = &ocsf.Endpoint{IP: "10.0.0.1", Port: 65535} }),
		},
		{
			name: "int, time and device",
			when: words, set: "      status_id: {from: a, as: int}\n      time: {from: b, as: time}\n      device.hostname: {from: a}\n",
			line: "99 1970-01-01T00:00:01Z",
			want: matched(func(ev *ocsf.Event) {
				ev.StatusID, ev.Time, ev.Device = 99, 1000, &ocsf.Device{Hostname: "99"}
			}),
		},
		{
			name: "map hit and miss",
			when: words, set: "      status_id: {from: a, map: {ok: 1}}\n      severity_id: {from: b, map: {ok: 1}}\n",
			line: "ok khac",
			want: matched(func(ev *ocsf.Event) { ev.StatusID = 1 }),
		},
		{
			name: "lower and basename",
			when: words, set: "      user.name: {from: a, as: lower}\n      service.name: {from: b, as: basename}\n",
			line: `ADMIN C:\Windows\cmd.exe`,
			want: matched(func(ev *ocsf.Event) {
				ev.User, ev.Service = &ocsf.User{Name: "admin"}, &ocsf.Service{Name: "cmd.exe"}
			}),
		},
		{
			name: "url_decode, and a broken escape stays as sent",
			when: words, set: "      user.name: {from: a, as: url_decode}\n      service.name: {from: b, as: url_decode}\n",
			line: "a%2Fb 100%zz",
			want: matched(func(ev *ocsf.Event) {
				ev.User, ev.Service = &ocsf.User{Name: "a/b"}, &ocsf.Service{Name: "100%zz"}
			}),
		},
		{
			name: "split takes a part, and nothing past the end",
			when: words, set: "      user.name: {from: a, split: {by: '/', take: 1}}\n      service.name: {from: a, split: {by: '/', take: 5}}\n",
			line: "x/y/z",
			want: matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{Name: "y"} }),
		},
		{
			name: "constants of every kind",
			when: words,
			set: "      severity_id: {const: 4}\n      dst_endpoint.ip: {const: 10.0.0.2}\n      dst_endpoint.port: {const: 22}\n" +
				"      metadata.product.name: {const: Thu}\n      auth_protocol: {const: password}\n      src_endpoint.hostname: {const: may}\n",
			line: "x",
			want: matched(func(ev *ocsf.Event) {
				ev.SeverityID, ev.AuthProtocol = 4, "password"
				ev.SrcEndpoint = &ocsf.Endpoint{Hostname: "may"}
				ev.DstEndpoint = &ocsf.Endpoint{IP: "10.0.0.2", Port: 22}
				ev.Metadata.Product = &ocsf.Product{Name: "Thu"}
			}),
		},
		{
			name: "eq", when: "{field: msg, eq: chao}", set: "      user.name: {from: msg}\n", line: "chao",
			want: matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{Name: "chao"} }),
		},
		{
			name: "in", when: "{field: app, in: [su, sudo]}", set: "      service.name: {from: app}\n",
			line: "<86>1 2026-12-30T09:00:00Z web-01 sudo - - - x",
			want: matched(func(ev *ocsf.Event) { ev.Time, ev.Service = 1798621200000, &ocsf.Service{Name: "sudo"} }),
		},
		{
			name: "prefix", when: "{field: host, prefix: web-}", set: "      dst_endpoint.hostname: {from: host}\n",
			line: "<86>1 - web-01 sudo - - - x",
			want: matched(func(ev *ocsf.Event) { ev.DstEndpoint = &ocsf.Endpoint{Hostname: "web-01"} }),
		},
		{
			name: "exists false matches a bare message", when: "{field: host, exists: false}",
			set: "      user.name: {from: msg}\n", line: "tran",
			want: matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{Name: "tran"} }),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := compile(t, oneCase(tt.when, tt.set)).Parse(t.Context(), input(tt.line))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("event (-want +got):\n%s", diff)
			}
		})
	}
}

// TestProgram_Failures khoá các đường hỏng: dòng không hiểu vẫn giữ được máy và giờ (INV-04), ca đã khớp mà đổi kiểu
// hỏng thì không thử ca sau, và thông điệp lỗi không chép giá trị trong log (T-17).
func TestProgram_Failures(t *testing.T) {
	const src = header + `cases:
  - name: dia-chi
    when: {field: msg, regex: '^from (?P<ip>\S+)$'}
    class: 3002
    activity: 1
    set:
      src_endpoint.ip: {from: ip, as: ip}
  - name: con-lai
    when: {field: msg, prefix: from}
    class: 3002
    activity: 1
    set:
      user.name: {const: ca-sau}
`
	p := compile(t, src)
	partial := func(app string) ocsf.Event {
		return ocsf.Event{
			Time: 1798621200000, Device: &ocsf.Device{Hostname: "web-01"}, Unmapped: map[string]string{"app_name": app},
		}
	}
	tests := []struct {
		name, line string
		want       ocsf.Event
	}{
		{"no case matches", "<86>1 2026-12-30T09:00:00Z web-01 sudo - - - khac", partial("sudo")},
		{"conversion fails", "<86>1 2026-12-30T09:00:00Z web-01 sshd - - - from bi-mat-123", partial("sshd")},
		{"broken header", "<86>1 khong-phai-gio web-01 sshd - - - from 10.0.0.1", ocsf.Event{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.Parse(t.Context(), input(tt.line))
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("Parse error = %v, want ErrSyntax", err)
			}
			if strings.Contains(err.Error(), "bi-mat") {
				t.Errorf("error %q carries a value from the line", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("event (-want +got):\n%s", diff)
			}
		})
	}
	if _, err := new(decl.Program).Parse(t.Context(), input("x")); err == nil {
		t.Error("a zero Program parsed a line")
	}
}

// TestProgram_Describes khoá các giá trị Normalizer đọc từ một chương trình.
func TestProgram_Describes(t *testing.T) {
	p := compile(t, oneCase("{field: msg, eq: x}", "      user.name: {from: msg}\n")+"core: [user.name]\n")
	if p.Name() != "thu" || p.Version() != "1.0.0" || p.Format() != parsers.Text {
		t.Errorf("Name, Version, Format = %q, %q, %d", p.Name(), p.Version(), p.Format())
	}
	if diff := cmp.Diff([]string{"user.name"}, p.Core()); diff != "" {
		t.Errorf("Core (-want +got):\n%s", diff)
	}
}

// TestProgram_Concurrent chạy một Program từ nhiều goroutine với hai dòng khác nhau: khung ô lấy lại từ pool không được
// mang giá trị của dòng này sang dòng kia. Chạy với -race để bắt ghi chung.
func TestProgram_Concurrent(t *testing.T) {
	p := compile(t, oneCase(`{field: msg, regex: '^(?P<a>\S+)(?: (?P<b>\S+))?$'}`,
		"      user.name: {from: a}\n      unmapped.second: {from: b}\n"))
	lines := []struct {
		line string
		want ocsf.Event
	}{
		{"an binh", matched(func(ev *ocsf.Event) {
			ev.User, ev.Unmapped = &ocsf.User{Name: "an"}, map[string]string{"second": "binh"}
		})},
		{"chi", matched(func(ev *ocsf.Event) { ev.User = &ocsf.User{Name: "chi"} })},
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 500 {
				l := lines[(g+i)%len(lines)]
				got, err := p.Parse(t.Context(), input(l.line))
				if err != nil {
					t.Errorf("Parse(%q): %v", l.line, err)
					return
				}
				if diff := cmp.Diff(l.want, got); diff != "" {
					t.Errorf("Parse(%q) (-want +got):\n%s", l.line, diff)
					return
				}
			}
		})
	}
	wg.Wait()
}

// FuzzDeclCompile khoá rằng tệp parser bất kỳ chỉ cho ra lỗi hoặc một chương trình chạy được, không bao giờ panic: tệp
// do người dùng tải lên được biên dịch ngay trong tiến trình normalizer.
func FuzzDeclCompile(f *testing.F) {
	sshd, err := content.Parsers.ReadFile("parsers/sshd.yaml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sshd)
	f.Add([]byte(oneCase("{field: msg, exists: true}", "      time: {from: msg, as: time}\n")))
	f.Add([]byte(oneCase(`{field: msg, regex: '(?P<a>.)*'}`, "      user.name: {from: a, split: {by: x, take: 4294967295}}\n")))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte("? [a]\n: b\n"))
	lines := []string{"", "x", "<86>1 2026-12-30T09:00:00Z h a - - - Failed password for x from 1.2.3.4 port 5 ssh2"}
	f.Fuzz(func(t *testing.T, src []byte) {
		p, err := decl.Compile(src)
		if err != nil {
			return
		}
		for _, line := range lines {
			_, _ = p.Parse(t.Context(), input(line))
		}
	})
}

// TestProgram_DropAndSample: ca drop không ra sự kiện; ca sample giữ đúng những dòng có số chia hết cho one_in, và số 0
// (cổng kiểm, test) luôn được giữ. Ca đứng sau không được thử khi ca drop đã khớp.
func TestProgram_DropAndSample(t *testing.T) {
	p := compile(t, header+`cases:
  - name: health
    when: {field: msg, prefix: "health"}
    drop: true
  - name: noisy
    when: {field: msg, prefix: "noisy"}
    class: 3002
    activity: 1
    sample: {one_in: 3}
    set: {}
  - name: rest
    when: {field: msg, exists: true}
    class: 3002
    activity: 2
    set: {}
`)
	for _, tc := range []struct {
		line     string
		sample   uint32
		activity uint32
		err      error
	}{
		{line: "health ok", sample: 0, err: parsers.ErrDropped},
		{line: "noisy one", sample: 0, activity: 1},
		{line: "noisy one", sample: 9, activity: 1},
		{line: "noisy one", sample: 10, err: parsers.ErrSampled},
		{line: "other", sample: 10, activity: 2},
	} {
		in := input(tc.line)
		in.Sample = tc.sample
		ev, err := p.Parse(t.Context(), in)
		if !errors.Is(err, tc.err) || ev.ActivityID != tc.activity {
			t.Errorf("Parse(%q, sample %d) = activity %d, %v; muốn %d, %v", tc.line, tc.sample, ev.ActivityID, err, tc.activity, tc.err)
		}
	}
	if got := p.Branches(); !slices.Equal(got, []string{`case "health"`, `case "noisy"`, `case "rest"`}) {
		t.Errorf("Branches = %q", got)
	}
}

// TestProgram_ClasslessCase (ADR-0050, TD-39): dòng khớp ca lớp 0 thành Base Event không có lỗi, giữ đúng phần header
// đã đọc; dòng không khớp ca nào vẫn là ErrSyntax với cùng phần header. Chỉ lỗi phân biệt "chưa có lớp" với "không đọc
// được".
func TestProgram_ClasslessCase(t *testing.T) {
	p := compile(t, header+`cases:
  - name: dut
    when: {field: msg, prefix: "Connection closed by "}
    class: 0
`)
	read, readErr := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[7]: Connection closed by 10.0.1.5 port 5"))
	if readErr != nil {
		t.Fatalf("dòng khớp ca lớp 0: %v", readErr)
	}
	strange, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[7]: Connection was closed by 10.0.1.5"))
	if !errors.Is(err, parsers.ErrSyntax) {
		t.Fatalf("dòng lạ: %v, muốn ErrSyntax", err)
	}
	if diff := cmp.Diff(strange, read); diff != "" {
		t.Errorf("Base Event của hai dòng khác nhau (-dòng lạ +chưa có lớp):\n%s", diff)
	}
	if read.ClassUID != 0 || read.Time == 0 || read.Device == nil || read.Device.Hostname != "web-01" || read.Unmapped["app_name"] != "sshd" {
		t.Errorf("Base Event mất giờ, máy hay ứng dụng: %+v", read)
	}
	if got := p.Branches(); !slices.Equal(got, []string{`case "dut"`}) {
		t.Errorf("Branches = %q", got)
	}
	var visited []string
	if _, err := p.Trace(t.Context(), input("Connection closed by x"), func(b string) { visited = append(visited, b) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(visited, []string{`case "dut"`}) || len(p.Fields()) != 0 {
		t.Errorf("Trace = %q, Fields = %q", visited, p.Fields())
	}
}

// TestProgram_Mask_T39: nhóm thứ nhất của mỗi chỗ khớp thành "***", regex sau thấy kết quả của regex trước, dòng đầu vào
// không bị sửa, và quá nhiều chỗ khớp thì che hết phần còn lại chứ không để lọt.
func TestProgram_Mask_T39(t *testing.T) {
	p := compile(t, header+`mask:
  - 'card=(\d+)'
  - 'user=(\S+) (?:card|pin)='
cases:
  - name: ca
    when: {field: msg, exists: true}
    class: 3002
    activity: 1
    set: {}
`)
	for _, tc := range []struct{ line, want string }{
		{line: "pay card=4111111111111111 ok", want: "pay card=*** ok"},
		{line: "user=an card=42 then card=43", want: "user=*** card=*** then card=***"},
		{line: "nothing here", want: "nothing here"},
		{line: strings.Repeat("card=1 ", 66) + "tail", want: strings.Repeat("card=*** ", 64) + "***"},
	} {
		line := []byte(tc.line)
		got, changed := p.Mask(line)
		if string(got) != tc.want || changed != (tc.want != tc.line) {
			t.Errorf("Mask(%.60q) = %.80q %v, muốn %.80q", tc.line, got, changed, tc.want)
		}
		if string(line) != tc.line {
			t.Errorf("Mask sửa dòng đầu vào %.60q", tc.line)
		}
	}
	if got := p.Branches(); !slices.Equal(got, []string{"mask 1", "mask 2", `case "ca"`}) {
		t.Errorf("Branches = %q", got)
	}
}

// shippedSource đọc một tệp parser đi kèm.
func shippedSource(t testing.TB, id string) string {
	t.Helper()
	src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// TestProgram_Include: ca lấy bằng include chạy y như ở parser gốc, đứng đúng chỗ đã viết, và danh sách trường khai gồm cả
// trường của chúng.
func TestProgram_Include(t *testing.T) {
	p := compile(t, header+`cases:
  - include: sshd
  - name: rieng
    when: {field: msg, regex: '^hello (?P<a>\S+)$'}
    class: 3002
    activity: 1
    set:
      user.name: {from: a}
      unmapped.rieng: {from: a}
`)
	want := []string{
		`case "xac-thuc"`, `case "hong-ten-co-dau-cach"`, `case "sai-ten-nguoi-dung"`, `case "ket-noi"`, `case "truoc-xac-thuc"`,
		`case "phien"`, `case "kem-xac-thuc"`, `case "may-chu"`, `case "rieng"`,
	}
	var got []string
	for _, b := range p.Branches() {
		if strings.HasPrefix(b, "case ") && !strings.Contains(b, ":") {
			got = append(got, b)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("thứ tự ca %q, muốn %q", got, want)
	}
	ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: Failed password for root from 45.9.1.2 port 22 ssh2"))
	if err != nil || ev.User == nil || ev.User.Name != "root" || ev.SrcEndpoint == nil || ev.SrcEndpoint.IP != "45.9.1.2" {
		t.Errorf("ca của sshd: %+v, %v", ev, err)
	}
	for _, field := range []string{"src_endpoint.ip", "unmapped.rieng"} {
		if !slices.Contains(p.Fields(), field) {
			t.Errorf("Fields thiếu %s: %q", field, p.Fields())
		}
	}
}

// TestCompile_IncludeAndActivityRejects: include chỉ lấy parser đi kèm và chỉ một tầng; hành động từ trường chỉ có nghĩa
// ở lớp HTTP. Sai thì lộ lúc biên dịch, kèm số dòng.
func TestCompile_IncludeAndActivityRejects(t *testing.T) {
	const web = "cases:\n  - name: ca\n    when: {field: msg, regex: '^(?P<m>\\S+)$'}\n    class: %d\n    activity: %s\n    set:\n      unmapped.m: {from: m}\n"
	tests := []struct{ name, src, want string }{
		{"parser lạ", header + "cases:\n  - include: khong-co\n", "no shipped parser"},
		{"đường dẫn", header + "cases:\n  - include: ../sshd\n", "no shipped parser"},
		{"hai tầng", header + "cases:\n  - include: linux-auth\n", "cannot include another one"},
		{"khoá thừa", header + "cases:\n  - include: sshd\n    name: x\n", `unknown key "name"`},
		{"trùng tên ca", header + "cases:\n  - include: sshd\n  - include: sshd\n", "appears twice"},
		{"lớp khác", header + fmt.Sprintf(web, 3002, "{from: m, as: http_method}"), "for class 4002"},
		{"as lạ", header + fmt.Sprintf(web, 4002, "{from: m, as: int}"), "for class 4002"},
		{"trường lạ", header + fmt.Sprintf(web, 4002, "{from: k, as: http_method}"), `nothing provides "k"`},
	}
	for _, tt := range tests {
		if _, err := decl.Compile([]byte(tt.src)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, muốn %q", tt.name, err, tt.want)
		}
	}
}

// TestProgram_AccessLog: hành động theo phương thức HTTP, giờ kiểu access log, và mã trả lời quá 16 bit làm cả dòng thành
// Base Event chứ không thành một dòng mà kho từ chối.
func TestProgram_AccessLog(t *testing.T) {
	p := compile(t, shippedSource(t, "nginx"))
	for _, tt := range []struct {
		method   string
		activity uint32
	}{{"GET", 3}, {"POST", 6}, {"DELETE", 2}, {"PROPFIND", 99}} {
		ev, err := p.Parse(t.Context(), input(`45.9.1.2 - - [30/Dec/2026:10:00:00 +0700] "`+tt.method+` /a HTTP/1.1" 200 1`))
		if err != nil || ev.ActivityID != tt.activity || ev.TypeUID != 400200+uint64(tt.activity) {
			t.Errorf("%s: activity %d type %d, %v", tt.method, ev.ActivityID, ev.TypeUID, err)
		}
		if want := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC).UnixMilli(); ev.Time != want {
			t.Errorf("%s: time %d, muốn %d", tt.method, ev.Time, want)
		}
	}
	// Tên đăng nhập có dấu cách, hay chép cả một đoạn giả dạng dòng log, không che được yêu cầu thật.
	for _, user := range []string{"a b", `x [30/Dec/2026:10:00:00 +0700] \x22GET /gia HTTP/1.1\x22 200 1`} {
		ev, err := p.Parse(t.Context(), input(`45.9.1.2 - `+user+` [30/Dec/2026:10:00:00 +0700] "GET /that HTTP/1.1" 401 1`))
		if err != nil || ev.HTTPRequest == nil || ev.HTTPRequest.URL.URLString != "/that" || ev.User == nil || ev.User.Name != user {
			t.Errorf("tên %q: %+v %+v, %v", user, ev.HTTPRequest, ev.User, err)
		}
	}
	big := compile(t, oneCase(`{field: msg, regex: '^(?P<a>\d+)$'}`, "      http_response.code: {from: a, as: int}\n"))
	if _, err := big.Parse(t.Context(), input("70000")); !errors.Is(err, parsers.ErrSyntax) {
		t.Errorf("mã 70000: %v, muốn ErrSyntax", err)
	}
}

// TestProgram_SudoSpoof_T80: thư mục, biến môi trường và tham số lệnh do người chạy sudo đặt. Không thứ nào được làm sự
// kiện ghi người chạy thay hay lệnh khác với thật.
func TestProgram_SudoSpoof_T80(t *testing.T) {
	p := compile(t, shippedSource(t, "linux-auth"))
	const head = "<85>Dec 30 10:00:00 web-01 sudo:   eve : TTY=pts/0 ; "
	for _, line := range []string{
		head + "PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/true ; USER=root ; COMMAND=/bin/bash",
		head + "PWD=/tmp ; USER=root ; ENV=A=x ; COMMAND=/bin/true ; COMMAND=/bin/bash",
		"<85>Dec 30 10:00:00 web-01 sudo:   eve : lý do lạ ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
	} {
		ev, err := p.Parse(t.Context(), input(line))
		switch {
		case errors.Is(err, parsers.ErrSyntax): // không đọc được thì vào kho nguyên văn, không sai gì
		case err != nil:
			t.Errorf("%q: %v", line, err)
		case ev.Unmapped["sudo_run_as"] != "root" && ev.Unmapped["sudo_run_as"] != "" || ev.Process != nil && !strings.Contains(ev.Process.CmdLine, "/bin/bash"):
			t.Errorf("%q bị giả: run_as %q, process %+v", line, ev.Unmapped["sudo_run_as"], ev.Process)
		}
	}
	// Lệnh bình thường có " ; " trong tham số thì vẫn đọc đủ: chỉ hai " ; USER=" mới là mơ hồ.
	ev, err := p.Parse(t.Context(), input(head+"PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c id ; whoami"))
	if err != nil || ev.Process == nil || ev.Unmapped["sudo_run_as"] != "root" || ev.Process.CmdLine != "/bin/sh -c id ; whoami" {
		t.Errorf("lệnh có dấu chấm phẩy: %+v, %v", ev, err)
	}
}

// TestProgram_BareTimestampLine khoá ranh giới "có header hay không" của parser chỉ đọc syslog. Dòng log ứng dụng mở đầu
// bằng giờ ISO, không có <PRI>, từng bị đoán là rsyslog rồi báo hỏng trước khi tới ca nào. Ba đường còn lại phải giữ nguyên:
// rsyslog đúng dạng vẫn là header, và header hỏng có <PRI> vẫn là lỗi, vì đoán phần còn lại là đoán sai máy và giờ.
func TestProgram_BareTimestampLine(t *testing.T) {
	p := compile(t, oneCase(`{field: msg, regex: '(?P<a>boot|2026-12-30T\S+ 12 boot)$'}`,
		"      user.name: {from: a}\n      device.hostname: {from: host}\n"))
	tests := []struct{ name, line, user, host string }{
		{"giờ ISO trần không phải header", "2026-12-30T02:41:15.123456Z 12 boot", "2026-12-30T02:41:15.123456Z 12 boot", ""},
		{"rsyslog đúng dạng", "2026-12-30T02:41:15Z db01 app: boot", "boot", "db01"},
		{"có PRI", "<14>Dec 30 02:41:15 db01 app: boot", "boot", "db01"},
	}
	for _, tt := range tests {
		ev, err := p.Parse(t.Context(), input(tt.line))
		host := ""
		if ev.Device != nil {
			host = ev.Device.Hostname
		}
		if err != nil || ev.User == nil || ev.User.Name != tt.user || host != tt.host {
			t.Errorf("%s: user %+v, host %q, %v", tt.name, ev.User, host, err)
		}
	}
	if _, err := p.Parse(t.Context(), input("<14>Dec 30 02:41:15 db01 boot")); !errors.Is(err, parsers.ErrSyntax) {
		t.Errorf("header hỏng có <PRI>: %v, muốn ErrSyntax", err)
	}
	// Không ca nào khớp thì vẫn là lỗi, như trước.
	if _, err := p.Parse(t.Context(), input("2026-12-30T02:41:15Z 12 khac")); !errors.Is(err, parsers.ErrSyntax) {
		t.Errorf("không ca nào khớp: %v, muốn ErrSyntax", err)
	}
}
