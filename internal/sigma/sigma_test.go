package sigma_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// Các luật trong tệp này viết tay cho test, không chép từ SigmaHQ.

// ruleID là mã của mọi luật thử.
const ruleID = "11111111-2222-3333-4444-555555555555"

// Ba loại log hay dùng trong các ca.
const (
	processCreation = "{product: windows, category: process_creation}"
	networkConn     = "{product: windows, category: network_connection}"
	webServer       = "{category: webserver}"
)

// sigmaRule dựng một tệp luật Sigma từ khối logsource và khối detection (thụt hai dấu cách mỗi dòng).
func sigmaRule(logsource, detection string) []byte {
	return []byte("title: thử\nid: " + ruleID + "\nauthor: nguoi-viet\nlevel: high\nlogsource: " + logsource +
		"\ndetection:\n  " + strings.ReplaceAll(strings.TrimSpace(detection), "\n", "\n  ") + "\n")
}

// builtin trả bảng nguồn log đi kèm.
func builtin(tb testing.TB) sigma.Sources {
	tb.Helper()
	s, err := sigma.Builtin()
	if err != nil {
		tb.Fatalf("Builtin() error = %v", err)
	}
	return s
}

// checkTranslated đòi tệp luật vừa dịch qua được bộ đọc tệp luật của siem-go và mang đúng câu đã dịch: một bản dịch mà
// siemctl không nạp được thì vô dụng.
func checkTranslated(tb testing.TB, r sigma.Rule) {
	tb.Helper()
	parsed, err := detect.Parse("rule.yaml", r.YAML)
	if err != nil {
		tb.Fatalf("detect.Parse() error = %v\n%s", err, r.YAML)
	}
	if parsed.Query != r.Query || parsed.ID != r.ID || !parsed.Realtime {
		tb.Fatalf("rule file does not carry the translation: id %q realtime %v\n query %s\n  want %s",
			parsed.ID, parsed.Realtime, parsed.Query, r.Query)
	}
}

// mustTranslate dịch luật và đòi thành công.
func mustTranslate(tb testing.TB, logsource, detection string) sigma.Rule {
	tb.Helper()
	r, err := sigma.Translate(sigmaRule(logsource, detection), builtin(tb))
	if err != nil {
		tb.Fatalf("Translate() error = %v", err)
	}
	checkTranslated(tb, r)
	return r
}

// matchRow chạy câu của luật trên một dòng.
func matchRow(tb testing.TB, q string, row *query.Row) bool {
	tb.Helper()
	p, err := query.Compile(q)
	if err != nil {
		tb.Fatalf("Compile(%s) error = %v", q, err)
	}
	return p.MatchRow(row)
}

// xmlEvent dựng một sự kiện Windows một dòng như Fluent Bit gửi. data là các cặp tên, giá trị của EventData.
func xmlEvent(channel, provider, id, computer string, data ...string) string {
	var b bytes.Buffer
	// text viết một chữ đã thoát theo XML.
	text := func(s string) { _ = xml.EscapeText(&b, []byte(s)) }
	b.WriteString(`<Event><System><Provider Name='`)
	text(provider)
	b.WriteString(`'/><EventID>` + id + `</EventID><Channel>`)
	text(channel)
	b.WriteString(`</Channel><Computer>`)
	text(computer)
	b.WriteString(`</Computer><TimeCreated SystemTime='2026-12-30T10:00:00Z'/></System><EventData>`)
	for i := 0; i+1 < len(data); i += 2 {
		b.WriteString(`<Data Name='` + data[i] + `'>`)
		text(data[i+1])
		b.WriteString(`</Data>`)
	}
	b.WriteString(`</EventData></Event>`)
	return b.String()
}

// sysmonEvent dựng một sự kiện Sysmon.
func sysmonEvent(id string, data ...string) string {
	return xmlEvent("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", id, "may-1", data...)
}

// securityEvent dựng một sự kiện của kênh Security.
func securityEvent(id string, data ...string) string {
	return xmlEvent("Security", "Microsoft-Windows-Security-Auditing", id, "may-1", data...)
}

// rowOf đưa một dòng qua parser windows thật và trả dòng như trong kho.
func rowOf(tb testing.TB, line string) *query.Row {
	tb.Helper()
	rows, err := rulesample.Run(detect.RawSample{Parser: "windows", Line: line})
	if err != nil {
		tb.Fatalf("Run() error = %v", err)
	}
	return rows[0] // một sự kiện Windows là đúng một dòng kho
}

// process dựng sự kiện Sysmon tạo tiến trình với dòng lệnh cmd và các trường khác.
func process(cmd string, data ...string) string {
	return sysmonEvent("1", append([]string{"CommandLine", cmd}, data...)...)
}

// utf16le mã hoá s thành UTF-16 byte thấp trước, để tự tính chuỗi base64 mà PowerShell -enc nhận.
func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// b64 mã hoá base64 chuẩn.
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// TestSigma_Modifiers cho mỗi phép của bảng ở LLD 13 mục 3.3 ít nhất một sự kiện khớp và một sự kiện không khớp, đi đúng
// đường của sản phẩm: parser windows, dạng dòng của kho, rồi MatchRow.
func TestSigma_Modifiers(t *testing.T) {
	t.Parallel()
	const image = `C:\Windows\System32\certutil.exe`
	tests := []struct {
		name      string
		logsource string
		detection string
		match     []string // mỗi dòng phải khớp
		noMatch   []string // mỗi dòng phải không khớp
	}{
		{
			"bằng, không phân biệt hoa thường", processCreation, `
sel: {User: 'NT AUTHORITY\SYSTEM'}
condition: sel`,
			[]string{process("x", "User", `nt authority\system`)},
			[]string{process("x", "User", `CORP\bob`), process("x")},
		},
		{
			"danh sách giá trị trơn", processCreation, `
sel: {User: [alice, bob]}
condition: sel`,
			[]string{process("x", "User", "alice"), process("x", "User", "bob")},
			[]string{process("x", "User", "carol")},
		},
		{
			"contains", processCreation, `
sel: {CommandLine|contains: urlcache}
condition: sel`,
			[]string{process("certutil -URLCache -f")},
			[]string{process("certutil -decode")},
		},
		{
			"startswith", processCreation, `
sel: {CommandLine|startswith: 'certutil '}
condition: sel`,
			[]string{process("certutil -decode")},
			[]string{process("x certutil -decode")},
		},
		{
			"endswith, cả Sysmon lẫn 4688", processCreation, `
sel: {Image|endswith: '\certutil.exe'}
condition: sel`,
			[]string{process("x", "Image", image), securityEvent("4688", "NewProcessName", image, "CommandLine", "x")},
			[]string{
				process("x", "Image", `C:\certutil.exe.bak`),
				// Đường dẫn đúng nhưng không phải sự kiện tạo tiến trình.
				sysmonEvent("11", "Image", image),
			},
		},
		{
			"ParentImage hai tên", processCreation, `
sel: {ParentImage|endswith: '\explorer.exe'}
condition: sel`,
			[]string{
				process("x", "ParentImage", `C:\Windows\explorer.exe`),
				securityEvent("4688", "ParentProcessName", `C:\Windows\explorer.exe`),
			},
			[]string{process("x", "ParentImage", `C:\Windows\cmd.exe`)},
		},
		{
			"contains|all", processCreation, `
sel: {CommandLine|contains|all: [urlcache, split]}
condition: sel`,
			[]string{process("certutil -urlcache -split")},
			[]string{process("certutil -urlcache")},
		},
		{
			"* ở giữa", processCreation, `
sel: {CommandLine: 'cmd*/c'}
condition: sel`,
			[]string{process("cmd  /c"), process("CMD /x /c"), process("cmd /x\n/c")},
			[]string{process("xcmd /c"), process("cmd /c x")},
		},
		{
			"?", processCreation, `
sel: {CommandLine|contains: 'a?c'}
condition: sel`,
			[]string{process("xx abc"), process("a c")},
			[]string{process("ac"), process("abbc")},
		},
		{
			"* ở hai đầu", processCreation, `
sel: {Image: '*\temp\\*'}
condition: sel`,
			[]string{process("x", "Image", `C:\Temp\a.exe`)},
			[]string{process("x", "Image", `C:\Tempo\a.exe`)},
		},
		{
			"* đã thoát là chữ", processCreation, `
sel: {CommandLine|contains: 'a\*b'}
condition: sel`,
			[]string{process("x a*b y")},
			[]string{process("x axxb y")},
		},
		{
			`"\" đôi trước "*" là chữ "\" rồi đại diện`, processCreation, `
sel: {CommandLine|startswith: 'x\\*y'}
condition: sel`,
			[]string{process(`x\123y`)},
			[]string{process(`x*y`)},
		},
		{
			"windash", processCreation, `
sel: {CommandLine|contains|windash: ' -urlcache '}
condition: sel`,
			[]string{process("c -urlcache x"), process("c /urlcache x"), process("c –urlcache x"), process("c ―urlcache x")},
			[]string{process("c xurlcache x"), process("c urlcache x")},
		},
		{
			"windash không đổi dấu gạch giữa chữ", processCreation, `
sel: {CommandLine|contains|windash: 'x-enc '}
condition: sel`,
			[]string{process("x-enc y")},
			[]string{process("x/enc y")},
		},
		{
			"base64", processCreation, `
sel: {CommandLine|base64|contains: 'http://x'}
condition: sel`,
			[]string{process("p " + b64([]byte("http://x")))},
			[]string{process("p http://x")},
		},
		{
			"base64offset ở ba vị trí", processCreation, `
sel: {CommandLine|base64offset|contains: Invoke-Thing}
condition: sel`,
			[]string{
				process(b64([]byte("Invoke-Thing;"))), process(b64([]byte("a Invoke-Thing b"))),
				process(b64([]byte("ab;Invoke-Thing"))),
			},
			[]string{process("Invoke-Thing"), process(b64([]byte("Invoke-Other")))},
		},
		{
			"utf16le|base64offset", processCreation, `
sel: {CommandLine|utf16le|base64offset|contains: Net.WebClient}
condition: sel`,
			[]string{
				process("-enc " + b64(utf16le("(New-Object Net.WebClient)"))),
				process("-enc " + b64(utf16le("x Net.WebClient"))),
			},
			[]string{process("Net.WebClient"), process(b64([]byte("Net.WebClient")))},
		},
		{
			"wide|base64", processCreation, `
sel: {CommandLine|wide|base64|contains: abc}
condition: sel`,
			[]string{process("p " + b64(utf16le("abc")))},
			[]string{process("p " + b64([]byte("abc")))},
		},
		{
			"re", processCreation, `
sel: {CommandLine|re: '\\\d{4}\.tmp$'}
condition: sel`,
			[]string{process(`x C:\1234.tmp`)},
			[]string{process(`x C:\abcd.tmp`), process("x 1234.tmp")},
		},
		{
			"re có ngoặc kép", processCreation, `
sel: {CommandLine|re: 'a\"b"c'}
condition: sel`,
			[]string{process(`a"b"c`)},
			[]string{process(`a\"b"c`), process("abc")},
		},
		{
			"re|i|s", processCreation, `
sel: {CommandLine|re|i|s: 'foo.bar'}
condition: sel`,
			[]string{process("FOO\nBAR")},
			[]string{process("foobar")},
		},
		{
			"cidr", networkConn, `
sel: {DestinationIp|cidr: 10.0.0.0/8}
condition: sel`,
			[]string{sysmonEvent("3", "DestinationIp", "10.9.8.7")},
			[]string{sysmonEvent("3", "DestinationIp", "192.168.1.1"), sysmonEvent("3")},
		},
		{
			"cổng là số", networkConn, `
sel: {DestinationPort: [4444, 1337]}
condition: sel`,
			[]string{sysmonEvent("3", "DestinationPort", "4444")},
			[]string{sysmonEvent("3", "DestinationPort", "443")},
		},
		{
			"exists true", processCreation, `
sel: {ParentImage|exists: true}
condition: sel`,
			[]string{process("x", "ParentImage", "a"), securityEvent("4688", "ParentProcessName", "a")},
			[]string{process("x")},
		},
		{
			"exists false", processCreation, `
sel: {ParentImage|exists: false}
condition: sel`,
			[]string{process("x")},
			[]string{process("x", "ParentImage", "a"), securityEvent("4688", "ParentProcessName", "a")},
		},
		{
			"null", processCreation, `
sel: {OriginalFileName: null}
condition: sel`,
			[]string{process("x")},
			[]string{process("x", "OriginalFileName", "a.exe")},
		},
		{
			"chuỗi rỗng là thiếu", processCreation, `
sel: {Image: ''}
condition: sel`,
			[]string{process("x")},
			[]string{process("x", "Image", "a")},
		},
		{
			`"-" của Windows là thiếu`, processCreation, `
sel: {OriginalFileName: '-'}
condition: sel`,
			[]string{process("x"), process("x", "OriginalFileName", "-")},
			[]string{process("x", "OriginalFileName", "a.exe")},
		},
		{
			"gte", processCreation, `
sel: {TerminalSessionId|gte: 2}
condition: sel`,
			[]string{process("x", "TerminalSessionId", "2")},
			[]string{process("x", "TerminalSessionId", "1"), process("x")},
		},
		{
			"lt", processCreation, `
sel: {TerminalSessionId|lt: 2}
condition: sel`,
			[]string{process("x", "TerminalSessionId", "1")},
			[]string{process("x", "TerminalSessionId", "2")},
		},
		{
			"neq", processCreation, `
sel: {User|neq: [alice, bob]}
condition: sel`,
			[]string{process("x", "User", "carol"), process("x")},
			[]string{process("x", "User", "BOB")},
		},
		{
			"từ khoá", processCreation, `
keywords: [mimikatz, sekurlsa]
condition: keywords`,
			[]string{process("run Mimikatz now"), process("sekurlsa::x")},
			[]string{process("notepad")},
		},
		{
			"từ khoá |all", processCreation, `
keywords: {'|all': [alpha, beta]}
condition: keywords`,
			[]string{process("beta and alpha")},
			[]string{process("alpha only")},
		},
		{
			"and not", processCreation, `
sel: {CommandLine|contains: urlcache}
filter: {ParentImage|endswith: '\ccmexec.exe'}
condition: sel and not filter`,
			[]string{process("urlcache"), process("urlcache", "ParentImage", `C:\a.exe`)},
			[]string{
				process("urlcache", "ParentImage", `C:\x\ccmexec.exe`),
				securityEvent("4688", "CommandLine", "urlcache", "ParentProcessName", `C:\x\ccmexec.exe`),
			},
		},
		{
			"1 of và ngoặc", processCreation, `
sel_a: {CommandLine|contains: aaa}
sel_b: {CommandLine|contains: bbb}
other: {CommandLine|contains: ccc}
condition: (1 of sel_*) and other`,
			[]string{process("aaa ccc"), process("bbb ccc")},
			[]string{process("aaa"), process("ccc")},
		},
		{
			"all of", processCreation, `
sel_a: {CommandLine|contains: aaa}
sel_b: {CommandLine|contains: bbb}
condition: all of sel_*`,
			[]string{process("aaa bbb")},
			[]string{process("aaa")},
		},
		{
			"them bỏ tên mở bằng _", processCreation, `
_helper: {CommandLine|contains: zzz}
sel: {CommandLine|contains: aaa}
condition: all of them`,
			[]string{process("aaa")},
			[]string{process("zzz")},
		},
		{
			"or buộc lỏng hơn and", processCreation, `
a: {CommandLine|contains: aaa}
b: {CommandLine|contains: bbb}
c: {CommandLine|contains: ccc}
condition: a or b and c`,
			[]string{process("aaa"), process("bbb ccc")},
			[]string{process("bbb"), process("ccc")},
		},
		{
			"danh sách đối tượng là OR", processCreation, `
sel:
  - {CommandLine|contains: aaa, User: alice}
  - {CommandLine|contains: bbb}
condition: sel`,
			[]string{process("aaa", "User", "alice"), process("bbb")},
			[]string{process("aaa", "User", "bob")},
		},
		{
			"danh sách condition là OR", processCreation, `
a: {CommandLine|contains: aaa}
b: {CommandLine|contains: bbb}
condition: [a, b]`,
			[]string{process("aaa"), process("bbb")},
			[]string{process("ccc")},
		},
		{
			"kênh Security: trường chuyển vào cột vẫn tìm được", "{product: windows, service: security}", `
sel: {EventID: [4625, 4656], TargetUserName: bob}
condition: sel`,
			[]string{securityEvent("4625", "TargetUserName", "bob"), securityEvent("4656", "TargetUserName", "bob")},
			[]string{
				securityEvent("4625", "TargetUserName", "alice"),
				// Ở 4688, user.name là SubjectUserName: không được lẫn sang TargetUserName.
				securityEvent("4688", "SubjectUserName", "bob"),
			},
		},
		{
			"kênh Security: 1102 không còn Channel", "{product: windows, service: security}", `
sel: {EventID: 1102}
condition: sel`,
			[]string{xmlEvent("Security", "Microsoft-Windows-Eventlog", "1102", "may-1")},
			[]string{xmlEvent("System", "Microsoft-Windows-Eventlog", "104", "may-1"), securityEvent("4624")},
		},
		{
			"kênh PowerShell", "{product: windows, category: ps_script}", `
sel: {ScriptBlockText|contains: DownloadString}
condition: sel`,
			[]string{xmlEvent("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", "4104", "may-1",
				"ScriptBlockText", "(x).downloadstring(1)")},
			[]string{securityEvent("4104", "ScriptBlockText", "(x).downloadstring(1)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := mustTranslate(t, tt.logsource, tt.detection)
			for _, line := range tt.match {
				if !matchRow(t, r.Query, rowOf(t, line)) {
					t.Errorf("want match\n query %s\n line  %s", r.Query, line)
				}
			}
			for _, line := range tt.noMatch {
				if matchRow(t, r.Query, rowOf(t, line)) {
					t.Errorf("want no match\n query %s\n line  %s", r.Query, line)
				}
			}
		})
	}
}

// TestSigma_DefenderFieldNames giữ cho luật của Defender khớp được sự kiện thật. XML của Defender đặt tên trường có dấu
// cách và bộ đọc đổi thành "_" (Threat_Name), còn luật Sigma viết liền (ThreatName): dịch thẳng tên của luật thì câu vẫn
// hợp lệ nhưng không bao giờ khớp. Ca phủ định đứng cạnh vì NOT trên trường đọc sai tên lại khớp mọi thứ.
func TestSigma_DefenderFieldNames(t *testing.T) {
	t.Parallel()
	const channel = "Microsoft-Windows-Windows Defender/Operational"
	event := xmlEvent(channel, "Microsoft-Windows-Windows Defender", "1116", "may-1",
		"Threat Name", "Virus:DOS/EICAR_Test_File", "Source Name", "AMSI",
		"Process Name", `C:\Temp\RedSun.exe`, "New Value", `HKLM\x\Exclusions\Paths = 0x0`)
	tests := []struct {
		detection string
		want      bool
	}{
		{"sel: {ThreatName|endswith: EICAR_Test_File}\ncondition: sel", true},
		{"sel: {SourceName: AMSI}\ncondition: sel", true},
		{"sel: {ProcessName|endswith: '\\RedSun.exe'}\ncondition: sel", true},
		{"sel: {NewValue|contains: '\\Exclusions\\'}\ncondition: sel", true},
		{"sel: {EventID: 1116}\nfilter: {ProcessName|endswith: '\\RedSun.exe'}\ncondition: sel and not filter", false},
		{"sel: {OldValue|contains: Exclusions}\ncondition: sel", false},
	}
	row := rowOf(t, event)
	for _, tt := range tests {
		r := mustTranslate(t, "{product: windows, service: windefend}", tt.detection)
		if got := matchRow(t, r.Query, row); got != tt.want {
			t.Errorf("match = %v, want %v\n query %s", got, tt.want, r.Query)
		}
	}
}

// TestSigma_DNS kiểm mục dns trên sự kiện thật qua parser Sysmon: trường query của Sigma đi vào cột tên miền
// (query.hostname, ADR-0057), và lớp 4003 giữ luật khỏi khớp chữ đó ở sự kiện khác.
func TestSigma_DNS(t *testing.T) {
	t.Parallel()
	r := mustTranslate(t, "{category: dns}", "sel: {query|endswith: .Evil.example}\nfilter: {query|startswith: cdn.}\ncondition: sel and not filter")
	const want = `class_uid=4003 AND query.hostname ENDSWITH ".Evil.example" AND NOT query.hostname STARTSWITH "cdn."`
	if r.Query != want {
		t.Errorf("Query\n got %s\nwant %s", r.Query, want)
	}
	tests := []struct {
		line string
		want bool
	}{
		{sysmonEvent("22", "QueryName", "a.EVIL.example", "Image", `C:\x.exe`), true},
		{sysmonEvent("22", "QueryName", "cdn.evil.example"), false},
		{sysmonEvent("22", "QueryName", "evil.example.org"), false},
		{sysmonEvent("1", "CommandLine", "nslookup a.evil.example"), false},
	}
	for _, tt := range tests {
		if got := matchRow(t, r.Query, rowOf(t, tt.line)); got != tt.want {
			t.Errorf("match = %v, want %v\n line %s", got, tt.want, tt.line)
		}
	}
}

// TestSigma_Webserver kiểm các trường của máy chủ web trên dòng access log thật qua parser apache, gồm cs-uri-stem chỉ so
// phần đường dẫn đứng trước "?" và từ khoá giữ nguyên dấu nháy (dòng này không phải XML).
func TestSigma_Webserver(t *testing.T) {
	t.Parallel()
	// line dựng một dòng access log với đường dẫn và mã trả lời đã cho.
	line := func(url, code string) string {
		return `203.0.113.9 - - [30/Dec/2026:10:00:00 +0700] "GET ` + url + ` HTTP/1.1" ` + code + ` 10 "-" "curl/8.0"`
	}
	tests := []struct {
		name, detection string
		match, noMatch  []string
	}{
		{
			"cs-uri-stem|endswith bỏ tham số", "sel: {cs-uri-stem|endswith: .jsp}\ncondition: sel",
			[]string{line("/a.jsp", "200"), line("/a.jsp?x=1", "200")},
			[]string{line("/a.jspx", "200"), line("/a?f=b.jsp.bak", "200")},
		},
		{
			"cs-uri-stem bằng", "sel: {cs-uri-stem: /x/y}\ncondition: sel",
			[]string{line("/x/y", "200"), line("/x/y?z=1", "200")},
			[]string{line("/x/yy", "200"), line("/a/x/y", "200")},
		},
		{
			"cs-uri-query tìm trên cả URL", "sel: {cs-uri-query|contains: '/owa/auth'}\ncondition: sel",
			[]string{line("/owa/auth/x?y=1", "200")},
			[]string{line("/owa/x", "200")},
		},
		{
			"sc-status và c-ip", "sel: {sc-status: [500, 502], c-ip|cidr: 203.0.113.0/24}\ncondition: sel",
			[]string{line("/", "500")},
			[]string{line("/", "200")},
		},
		{
			"từ khoá có dấu nháy", "keywords: [\"'--\", '<script>']\ncondition: keywords",
			[]string{line("/q?a='--", "200"), line("/q?a=<script>", "200")},
			[]string{line("/q?a=1", "200")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := mustTranslate(t, webServer, tt.detection)
			// row đưa dòng qua parser apache.
			row := func(l string) *query.Row {
				t.Helper()
				got, err := rulesample.Run(detect.RawSample{Parser: "apache", Line: l})
				if err != nil {
					t.Fatalf("Run(%q) error = %v", l, err)
				}
				return got[0] // một dòng access log là đúng một dòng kho
			}
			for _, l := range tt.match {
				if !matchRow(t, r.Query, row(l)) {
					t.Errorf("want match\n query %s\n line  %s", r.Query, l)
				}
			}
			for _, l := range tt.noMatch {
				if matchRow(t, r.Query, row(l)) {
					t.Errorf("want no match\n query %s\n line  %s", r.Query, l)
				}
			}
		})
	}
}

// TestSigma_RuleFile kiểm trọn một luật: câu dịch ra đúng từng chữ (cũng là ví dụ trong bài học), và tệp luật giữ ghi
// công, mức, kỹ thuật, ghi chú báo nhầm.
func TestSigma_RuleFile(t *testing.T) {
	t.Parallel()
	doc := []byte(`title: Tải tệp bằng certutil
id: ` + strings.ToUpper(ruleID) + `
author: Người Viết, Người Sửa
level: informational
tags: [attack.command-and-control, attack.t1105, attack.T1105, attack.t1059.001]
falsepositives:
  - Unknown
  - "Phần mềm quản lý\nmáy của công ty"
logsource: {product: windows, category: process_creation}
detection:
  tool: {Image|endswith: '\certutil.exe'}
  args: {CommandLine|contains|windash: ' -urlcache '}
  filter: {ParentImage|endswith: '\ccmexec.exe'}
  condition: tool and args and not filter
`)
	r, err := sigma.Translate(doc, builtin(t))
	if err != nil {
		t.Fatalf("Translate() error = %v", err)
	}
	checkTranslated(t, r)
	const want = `class_uid=1007 AND unmapped.EventID IN (1, 4688)` +
		` AND (unmapped.Image ENDSWITH "\\certutil.exe" OR unmapped.NewProcessName ENDSWITH "\\certutil.exe")` +
		` AND process.cmd_line =~ " [-/–—―]urlcache "` +
		` AND NOT (unmapped.ParentImage ENDSWITH "\\ccmexec.exe" OR unmapped.ParentProcessName ENDSWITH "\\ccmexec.exe")`
	if r.Query != want {
		t.Errorf("Query\n got %s\nwant %s", r.Query, want)
	}
	parsed, err := detect.Parse("rule.yaml", r.YAML)
	if err != nil {
		t.Fatalf("detect.Parse() error = %v", err)
	}
	if parsed.ID != "sigma-"+ruleID || parsed.Name != "Tải tệp bằng certutil" || parsed.Author != "Người Viết, Người Sửa" ||
		parsed.License != "DRL-1.1" || parsed.Mode != detect.ModeDraft || r.Level != "info" {
		t.Errorf("rule file = %+v, level %q", parsed, r.Level)
	}
	if strings.Join(parsed.Technique, ",") != "T1105,T1059.001" {
		t.Errorf("Technique = %v", parsed.Technique)
	}
	if parsed.IgnoreWhen != "Phần mềm quản lý máy của công ty" {
		t.Errorf("IgnoreWhen = %q", parsed.IgnoreWhen)
	}
	again, err := sigma.Translate(doc, builtin(t))
	if err != nil || !bytes.Equal(again.YAML, r.YAML) {
		t.Errorf("a second translation differs (error = %v):\n%s", err, again.YAML)
	}
}

// TestSigma_CasedUnderNot kiểm phép phân biệt hoa thường: ngoài NOT thì dịch và ghi chú vì khớp rộng hơn; dưới số lẻ lần
// NOT thì không dịch, vì bộ lọc trừ ăn rộng là bỏ sót.
func TestSigma_CasedUnderNot(t *testing.T) {
	t.Parallel()
	const sel = "sel: {CommandLine|contains: x}\n"
	tests := []struct {
		name, detection string
		translated      bool
		noted           bool
	}{
		{"cased ngoài not", sel + "f: {CommandLine|contains|cased: AbC}\ncondition: sel and f", true, true},
		{"cased dưới not", sel + "f: {CommandLine|contains|cased: AbC}\ncondition: sel and not f", false, false},
		{"cased dưới hai not", sel + "f: {CommandLine|contains|cased: AbC}\ncondition: sel and not (not f)", true, true},
		{"cased không chữ cái", sel + "f: {CommandLine|contains|cased: '123'}\ncondition: sel and not f", true, false},
		{"re không i dưới not", sel + "f: {CommandLine|re: 'AbC'}\ncondition: sel and not f", false, false},
		{"re không i, chỉ lớp chữ hoa", sel + "f: {CommandLine|re: '^[A-Z]{8}$'}\ncondition: sel and not f", false, false},
		{"re|i dưới not", sel + "f: {CommandLine|re|i: 'AbC'}\ncondition: sel and not f", true, false},
		{"re có (?i) dưới not", sel + "f: {CommandLine|re: '(?i)abc'}\ncondition: sel and not f", true, false},
		{"re không chữ cái dưới not", sel + "f: {CommandLine|re: '\\d+\\.\\d+'}\ncondition: sel and not f", true, false},
		{"re lớp đủ hai dạng dưới not", sel + "f: {CommandLine|re: '^[a-zA-Z0-9]+$'}\ncondition: sel and not f", true, false},
		{"neq là một phủ định", sel + "f: {CommandLine|cased|neq: AbC}\ncondition: sel and f", false, false},
		{"neq dưới not là khẳng định", sel + "f: {CommandLine|cased|neq: AbC}\ncondition: sel and not f", true, true},
		{"1 of dưới not", sel + "f1: {CommandLine|cased: AbC}\ncondition: sel and not 1 of f*", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := sigma.Translate(sigmaRule(processCreation, tt.detection), builtin(t))
			if !tt.translated {
				var skip *sigma.Skip
				if !errors.As(err, &skip) || skip.Reason != sigma.ReasonCaseSensitiveNegated {
					t.Fatalf("Translate() error = %v, want %s", err, sigma.ReasonCaseSensitiveNegated)
				}
				return
			}
			if err != nil {
				t.Fatalf("Translate() error = %v", err)
			}
			if noted := strings.Contains(strings.Join(r.Notes, "\n"), "phân biệt hoa thường"); noted != tt.noted {
				t.Errorf("Notes = %q, want a case note: %v", r.Notes, tt.noted)
			}
		})
	}
}

// TestSigma_Skips kiểm mỗi lý do không dịch có ít nhất một luật đi tới nó. Một trường lạ phải bị từ chối, không được
// dịch đoán thành unmapped.
func TestSigma_Skips(t *testing.T) {
	t.Parallel()
	const sel = "sel: {CommandLine|contains: x}\ncondition: sel"
	// many dựng một selection có n giá trị contains dài size.
	many := func(n, size int) string {
		values := make([]string, n)
		for i := range values {
			values[i] = strconv.Itoa(i) + strings.Repeat("a", size)
		}
		return "sel: {CommandLine|contains: [" + strings.Join(values, ", ") + "]}\ncondition: sel"
	}
	// numbers viết n giá trị số ngắn: đủ nhiều phép so để quá trần nút mà câu vẫn dưới 8 KiB.
	numbers := func(n int) string {
		values := make([]string, n)
		for i := range values {
			values[i] = strconv.Itoa(i)
		}
		return strings.Join(values, ", ")
	}
	// head là phần đầu tệp luật cho các ca phải đổi khoá tầng ngoài.
	head := "title: thử\nid: " + ruleID + "\nlogsource: " + processCreation + "\n"
	tests := []struct {
		name string
		doc  []byte
		want sigma.Reason
	}{
		{"loại log lạ", sigmaRule("{product: linux, category: process_creation}", sel), sigma.ReasonUnknownLogsource},
		{"loại bản ghi DNS chưa tìm được", sigmaRule("{category: dns}", "sel: {record_type: TXT}\ncondition: sel"), sigma.ReasonUnsearchableField},
		{"auditd chưa có parser", sigmaRule("{product: linux, service: auditd}", "sel: {type: EXECVE}\ncondition: sel"), sigma.ReasonUnknownLogsource},
		{"trường lạ", sigmaRule(processCreation, "sel: {TargetObject: x}\ncondition: sel"), sigma.ReasonUnknownField},
		{"tên trường có dấu chấm", sigmaRule("{product: windows, service: system}", "sel: {a.b: x}\ncondition: sel"), sigma.ReasonUnknownField},
		{"trường không tìm được", sigmaRule(processCreation, "sel: {ProcessId: 4}\ncondition: sel"), sigma.ReasonUnsearchableField},
		{"cs-method", sigmaRule(webServer, "sel: {cs-method: POST}\ncondition: sel"), sigma.ReasonUnsearchableField},
		{"fieldref", sigmaRule(processCreation, "sel: {Image|fieldref: ParentImage}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"expand", sigmaRule(processCreation, "sel: {User|expand: '%admins%'}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"phép thời gian", sigmaRule(processCreation, "sel: {UtcTime|hour: 3}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"hai phép so đầu", sigmaRule(processCreation, "sel: {Image|contains|endswith: a}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"i không có re", sigmaRule(processCreation, "sel: {Image|i: a}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"re với contains", sigmaRule(processCreation, "sel: {Image|re|contains: a}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"utf16 không base64", sigmaRule(processCreation, "sel: {Image|wide: a}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"windash trước base64", sigmaRule(processCreation, "sel: {Image|windash|base64: a}\ncondition: sel"), sigma.ReasonUnsupportedModifier},
		{"phép gộp", sigmaRule(processCreation, "sel: {Image: a}\ncondition: sel | count() > 5"), sigma.ReasonUnsupportedCondition},
		{"2 of", sigmaRule(processCreation, "sel: {Image: a}\ncondition: 2 of sel*"), sigma.ReasonUnsupportedCondition},
		{"tương quan", []byte("title: t\nid: " + ruleID + "\ncorrelation: {type: event_count}\n"), sigma.ReasonCorrelation},
		{"nhiều tài liệu", append(sigmaRule(processCreation, sel), "---\na: 1\n"...), sigma.ReasonMultipleDocuments},
		{"condition gọi tên không có", sigmaRule(processCreation, "sel: {Image: a}\ncondition: other"), sigma.ReasonBadRule},
		{"thiếu )", sigmaRule(processCreation, "sel: {Image: a}\ncondition: (sel"), sigma.ReasonBadRule},
		{"không có condition", sigmaRule(processCreation, "sel: {Image: a}"), sigma.ReasonBadRule},
		{"selection rỗng", sigmaRule(processCreation, "sel: {}\ncondition: sel"), sigma.ReasonBadRule},
		{"id không phải UUID", []byte("title: t\nid: abc\nlogsource: " + processCreation + "\ndetection: {sel: {Image: a}, condition: sel}\n"), sigma.ReasonMissingID},
		{"author quá dài", []byte(head + "author: " + strings.Repeat("ạ", 201) + "\ndetection: {sel: {Image: a}, condition: sel}\n"), sigma.ReasonAttributionTooLong},
		{"cased dưới not", sigmaRule(processCreation, "a: {Image: a}\nf: {Image|cased: B}\ncondition: a and not f"), sigma.ReasonCaseSensitiveNegated},
		{"mọi từ khoá đều bị XML viết khác", sigmaRule(processCreation, "keywords: ['<a>']\ncondition: keywords"), sigma.ReasonUnsearchableKeyword},
		{"bỏ từ khoá AND dưới not", sigmaRule(processCreation, "a: {Image: a}\nk: {'|all': ['<a>', bbb]}\ncondition: a and not k"), sigma.ReasonUnsearchableKeyword},
		{"cidr trên trường chữ", sigmaRule(processCreation, "sel: {CommandLine|cidr: 10.0.0.0/8}\ncondition: sel"), sigma.ReasonBadValue},
		{"cidr hỏng", sigmaRule(networkConn, "sel: {SourceIp|cidr: nhà}\ncondition: sel"), sigma.ReasonBadValue},
		{"gt với chữ", sigmaRule(processCreation, "sel: {LogonId|gt: abc}\ncondition: sel"), sigma.ReasonBadValue},
		{"mã hoá kèm đại diện", sigmaRule(processCreation, "sel: {CommandLine|base64: 'a*b'}\ncondition: sel"), sigma.ReasonBadValue},
		{"lookahead", sigmaRule(processCreation, "sel: {CommandLine|re: '(?=a)b'}\ncondition: sel"), sigma.ReasonRegexUnsupported},
		{`"\" cuối mẫu`, sigmaRule(processCreation, "sel: {CommandLine|re: 'a\\'}\ncondition: sel"), sigma.ReasonRegexUnsupported},
		{"mẫu dài", sigmaRule(processCreation, "sel: {CommandLine|re: "+strings.Repeat("a", 1025)+"}\ncondition: sel"), sigma.ReasonRegexTooLarge},
		{"mẫu nở lớn", sigmaRule(processCreation, "sel: {CommandLine|re: '(abcdefgh){300}'}\ncondition: sel"), sigma.ReasonRegexTooLarge},
		{"câu quá 8 KiB", sigmaRule(processCreation, many(100, 100)), sigma.ReasonQueryTooLong},
		{"quá 256 nút", sigmaRule(webServer, "sel: {cs-username|contains: ["+numbers(270)+"]}\ncondition: sel"), sigma.ReasonQueryTooComplex},
		{"không bao giờ khớp", sigmaRule(webServer, "sel: {sc-status: abc}\ncondition: sel"), sigma.ReasonNeverMatches},
		{"khớp mọi thứ", sigmaRule(webServer, "sel: {sc-status: abc}\ncondition: not sel"), sigma.ReasonMatchesEverything},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := sigma.Translate(tt.doc, builtin(t))
			var skip *sigma.Skip
			if !errors.As(err, &skip) || skip.Reason != tt.want {
				t.Fatalf("Translate() = %q, error = %v, want reason %s", r.Query, err, tt.want)
			}
		})
	}
}

// TestSigma_NotARule kiểm đầu vào không phải luật Sigma ra lỗi thường, không phải *Skip: báo cáo dịch không được tính nó
// vào số luật.
func TestSigma_NotARule(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		doc  []byte
	}{
		{"rỗng", nil},
		{"không phải đối tượng", []byte("- a\n")},
		{"YAML hỏng", []byte("a: [")},
		{"bí danh", []byte("a: &x [1]\nb: *x\n")},
		{"khoá lặp", []byte("detection: {sel: {a: 1}, sel: {a: 2}}\n")},
		{"quá 64 KiB", bytes.Repeat([]byte("a"), 64<<10+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := sigma.Translate(tt.doc, builtin(t))
			var skip *sigma.Skip
			if err == nil || errors.As(err, &skip) {
				t.Fatalf("Translate() error = %v, want a plain error", err)
			}
		})
	}
}

// TestSigma_ExpansionBounded kiểm một condition nhắc một selection lớn hàng trăm lần bị chặn ở ngân sách điều kiện, thay
// vì dựng hàng trăm nghìn nút.
func TestSigma_ExpansionBounded(t *testing.T) {
	t.Parallel()
	values := strings.TrimSuffix(strings.Repeat("a, ", 2000), ", ")
	detection := "sel: {CommandLine|contains: [" + values + "]}\ncondition: " + strings.TrimSuffix(strings.Repeat("sel or ", 500), " or ")
	_, err := sigma.Translate(sigmaRule(processCreation, detection), builtin(t))
	var skip *sigma.Skip
	if !errors.As(err, &skip) || skip.Reason != sigma.ReasonQueryTooComplex {
		t.Fatalf("Translate() error = %v, want %s", err, sigma.ReasonQueryTooComplex)
	}
}

// FuzzSigmaParse đưa byte bất kỳ vào bộ dịch: không panic; dịch được thì tệp luật phải nạp được; không bao giờ ra một câu
// mà chính query từ chối.
func FuzzSigmaParse(f *testing.F) {
	for _, detection := range []string{
		"sel: {CommandLine|contains|windash: ' -a '}\nflt: {Image|endswith: '\\x.exe'}\ncondition: sel and not flt",
		"a: {Image|re|i: 'a.*\"b'}\nb: [{User: [x, y]}, word]\ncondition: all of them or 1 of a*",
		"sel: {CommandLine|utf16le|base64offset|contains: ab}\ncondition: (sel)",
		"sel: {Image: ['', '-', '*', '?', 'a\\*b\\\\', null, 5, true]}\ncondition: sel",
		"sel: {TerminalSessionId|gte: 1, User|neq: a, Image|exists: false}\ncondition: not sel",
		"keywords: {'|all': ['a', '<b>']}\ncondition: keywords",
	} {
		f.Add(sigmaRule(processCreation, detection))
	}
	f.Add(sigmaRule(networkConn, "sel: {DestinationIp|cidr: '::1/128', DestinationPort|lt: 5}\ncondition: sel"))
	f.Add(sigmaRule("{product: windows, service: security}", "sel: {TargetUserName|contains: a, Computer: b}\ncondition: sel"))
	f.Add(sigmaRule(webServer, "sel: {cs-uri-stem|endswith: .jsp, sc-status: abc}\ncondition: sel"))
	f.Add([]byte("a: &x [*x]"))
	sources := builtin(f)
	f.Fuzz(func(t *testing.T, doc []byte) {
		r, err := sigma.Translate(doc, sources)
		if err != nil {
			var skip *sigma.Skip
			if errors.As(err, &skip) && skip.Reason == sigma.ReasonQueryRejected {
				t.Fatalf("the translator wrote a query that query rejects: %v\n%s", err, doc)
			}
			return
		}
		checkTranslated(t, r)
	})
}

// sigmaEscape viết s thành một giá trị Sigma mang đúng nghĩa chữ của s: thoát "\", "*", "?".
func sigmaEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(s)
}

// quoteModes là các đường một giá trị đi vào câu: chuỗi thường ở bốn phép, và chuỗi sau =~ ở ba đường sinh regex.
var quoteModes = []string{"", "|contains", "|startswith", "|endswith", "middle", "|contains|windash", "|re|i"}

// FuzzSigmaQuote dịch một giá trị bất kỳ rồi đòi luật khớp đúng sự kiện mang giá trị đó, và không khớp khi đổi một ký tự
// chữ của nó. Đây là chỗ hai cách trích chuỗi (chuỗi thường và chuỗi sau =~) lệch nhau mà câu vẫn biên dịch được.
func FuzzSigmaQuote(f *testing.F) {
	for _, v := range []string{`a`, `C:\x\*.exe`, `"q" \"r`, `a\\b?c`, `-enc /x –y`, `(.*)[$^]|{}+`, "tab\there", `\`, `"`, "ạ̀-b"} {
		for mode := range quoteModes {
			f.Add(v, uint8(mode))
		}
	}
	sources := builtin(f)
	f.Fuzz(func(t *testing.T, value string, mode uint8) {
		// XML không chở được ký tự điều khiển, "-" nghĩa là thiếu, và U+FFFD đứng thay byte hỏng.
		if value == "" || value == "-" || len(value) > 200 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
			return
		}
		m := quoteModes[int(mode)%len(quoteModes)]
		key, sigmaValue, cmd := "CommandLine"+m, sigmaEscape(value), value
		switch m {
		case "|contains", "|contains|windash":
			cmd = "zz " + value + " zz"
		case "|startswith":
			cmd = value + " zz"
		case "|endswith":
			cmd = "zz " + value
		case "middle":
			key, sigmaValue, cmd = "CommandLine", sigmaEscape(value)+"*zz*"+sigmaEscape(value), value+" zz "+value
		case "|re|i":
			sigmaValue, cmd = regexp.QuoteMeta(value), "zz "+value+" zz"
		}
		detection := map[string]any{"sel": map[string]any{key: sigmaValue}, "condition": "sel"}
		doc, err := yaml.Marshal(map[string]any{
			"title": "t", "id": ruleID, "detection": detection,
			"logsource": map[string]string{"product": "windows", "category": "process_creation"},
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		// YAML không giữ nguyên được mọi chuỗi (vài ký tự xuống dòng của Unicode): những chuỗi đó không thử.
		var back struct {
			Detection struct{ Sel map[string]string }
		}
		if yaml.Unmarshal(doc, &back) != nil || back.Detection.Sel[key] != sigmaValue {
			return
		}
		r, err := sigma.Translate(doc, sources)
		if err != nil {
			var skip *sigma.Skip
			if errors.As(err, &skip) && skip.Reason != sigma.ReasonQueryRejected {
				return // giá trị nở quá một trần
			}
			t.Fatalf("Translate(%q, %s) error = %v", value, m, err)
		}
		// row dựng thẳng một dòng tạo tiến trình với dòng lệnh c, không qua XML.
		row := func(c string) *query.Row {
			unmapped, err := json.Marshal(map[string]string{"EventID": "1"})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			out := &query.Row{}
			out.Values[query.FieldClassUID] = "1007"
			out.Values[query.FieldProcessCmdLine] = c
			out.Values[query.FieldUnmapped] = string(unmapped)
			return out
		}
		if !matchRow(t, r.Query, row(cmd)) {
			t.Fatalf("value %q mode %q does not match its own text %q\n query %s", value, m, cmd, r.Query)
		}
		// Một bộ tham chiếu viết bằng strings nói câu phải trả lời gì trên những chuỗi gần giống: ký tự đặc biệt hiểu nhầm
		// thành cú pháp thì câu khớp nhiều hơn tham chiếu.
		oracle, ok := quoteOracle(m, value)
		if !ok {
			return
		}
		for _, c := range nearby(cmd) {
			if got, want := matchRow(t, r.Query, row(c)), oracle(c); got != want {
				t.Fatalf("value %q mode %q on %q: match = %v, want %v\n query %s", value, m, c, got, want, r.Query)
			}
		}
	})
}

// lowerASCII hạ A–Z, đúng quy tắc gập hoa thường của ngôn ngữ truy vấn.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// nearby trả những chuỗi gần giống s: chính nó, bỏ một đầu, thêm một đầu, đổi hoa thường, và đổi từng ký tự đầu tiên
// thuộc mỗi loại mà một cách trích sai sẽ hiểu là cú pháp.
func nearby(s string) []string {
	out := []string{
		s, "", "¤¤¤", "q" + s, s + "q", strings.ToUpper(s), lowerASCII(s), strings.ReplaceAll(s, `\`, ""),
		strings.ReplaceAll(s, `\`, `\\`),
	}
	if len(s) > 1 {
		out = append(out, s[1:], s[:len(s)-1])
	}
	for _, c := range `.*?+[](){}|^$\"a1 ` {
		if before, after, found := strings.Cut(s, string(c)); found {
			out = append(out, before+"q"+after, before+after)
		}
	}
	return slices.DeleteFunc(out, func(v string) bool { return !utf8.ValidString(v) })
}

// quoteOracle trả câu trả lời đúng của một chế độ trên một dòng lệnh, viết bằng các hàm chuỗi. ok = false khi tham chiếu
// đơn giản này không nói được: windash đổi dấu gạch, (?i) gập cả chữ ngoài ASCII, và "=" so hai số theo giá trị.
func quoteOracle(mode, value string) (func(string) bool, bool) {
	v := lowerASCII(value)
	number := regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	switch mode {
	case "":
		return func(c string) bool { return lowerASCII(c) == v }, !number.MatchString(value)
	case "|contains":
		return func(c string) bool { return strings.Contains(lowerASCII(c), v) }, true
	case "|contains|windash":
		return func(c string) bool { return strings.Contains(lowerASCII(c), v) }, !strings.ContainsAny(value, "-/")
	case "|startswith":
		return func(c string) bool { return strings.HasPrefix(lowerASCII(c), v) }, true
	case "|endswith":
		return func(c string) bool { return strings.HasSuffix(lowerASCII(c), v) }, true
	case "middle":
		return func(c string) bool {
			c = lowerASCII(c)
			return len(c) >= 2*len(v) && strings.HasPrefix(c, v) && strings.HasSuffix(c, v) &&
				strings.Contains(c[len(v):len(c)-len(v)], "zz")
		}, true
	}
	return func(c string) bool { return strings.Contains(lowerASCII(c), v) },
		strings.IndexFunc(value, func(r rune) bool { return r >= utf8.RuneSelf }) < 0
}
