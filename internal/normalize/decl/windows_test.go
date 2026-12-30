package decl_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// winEvent dựng một sự kiện Windows. data viết theo cặp tên, giá trị (đã thoát XML).
func winEvent(channel, provider, id string, data ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(data); i += 2 {
		b.WriteString("<Data Name='" + data[i] + "'>" + data[i+1] + "</Data>")
	}
	return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='" + provider +
		"'/><EventID>" + id + "</EventID><TimeCreated SystemTime='2026-12-30T03:00:00.1234567Z'/><Channel>" + channel +
		"</Channel><Computer>WIN-01</Computer></System><EventData>" + b.String() + "</EventData></Event>"
}

// auditing là bên phát của các sự kiện Security.
const auditing = "Microsoft-Windows-Security-Auditing"

// TestWinEvent_XML: trường của một đăng nhập Windows vào đúng chỗ OCSF, phần còn lại vào unmapped theo tên Windows, "-"
// được coi là không có, và chữ do người ngoài đặt (tên có ký tự XML) vẫn nguyên.
func TestWinEvent_XML(t *testing.T) {
	p := compile(t, shippedSource(t, "windows-security"))
	ev, err := p.Parse(t.Context(), input(winEvent("Security", auditing, "4625",
		"TargetUserName", "a&lt;b &amp; c", "IpAddress", "::ffff:45.9.1.2", "IpPort", "0", "WorkstationName", "-",
		"LogonType", "10", "SubStatus", "0xc000006a", "FailureReason", "-", "Empty", "")))
	if err != nil {
		t.Fatal(err)
	}
	want := ocsf.Event{
		ClassUID: 3002, CategoryUID: 3, ActivityID: 1, TypeUID: 300201, SeverityID: 2, StatusID: 2, Time: 1798599600123,
		User:        &ocsf.User{Name: "a<b & c"},
		SrcEndpoint: &ocsf.Endpoint{IP: "45.9.1.2"},
		DstEndpoint: &ocsf.Endpoint{Hostname: "WIN-01"},
		Metadata:    ocsf.Metadata{Product: &ocsf.Product{Name: "Windows"}},
		Unmapped: map[string]string{
			"EventID": "4625", "Channel": "Security", "Provider_Name": auditing, "LogonType": "10", "SubStatus": "0xc000006a",
		},
	}
	if diff := cmp.Diff(want, ev); diff != "" {
		t.Errorf("4625 sai (-muốn +được):\n%s", diff)
	}

	// Khung làm việc dùng lại: sự kiện sau thiếu trường nào thì trường đó rỗng, không lấy của sự kiện trước.
	for range 3 {
		next, err := p.Parse(t.Context(), input(winEvent("Security", auditing, "4625", "IpAddress", "-")))
		if err != nil || next.User == nil || next.User.Name != "" || next.SrcEndpoint != nil {
			t.Fatalf("sự kiện sau mang giá trị của sự kiện trước: %+v, %v", next, err)
		}
	}
}

// TestWinEvent_ForgedAndUnknown (T-81, ADR-0050): sự kiện mang mã đăng nhập mà sai kênh hay sai bên phát không thành đăng
// nhập. Loại sự kiện chưa có ca của kênh Security là "đọc được, chưa có lớp", không lỗi; kênh mà parser không nhận thì
// vẫn ErrSyntax. Cả hai là Base Event mà mọi trường vẫn tìm được. XML hỏng thì không đọc được gì.
func TestWinEvent_ForgedAndUnknown(t *testing.T) {
	p := compile(t, shippedSource(t, "windows-security"))
	for _, tt := range []struct {
		line string
		err  error
	}{
		// Tài khoản thường ghi được sự kiện như thế này vào kênh Application.
		{winEvent("Application", auditing, "4624", "TargetUserName", "admin", "IpAddress", "45.9.1.2"), parsers.ErrSyntax},
		{winEvent("System", "Service Control Manager", "7045", "ServiceName", "x"), parsers.ErrSyntax},
		{winEvent("Security", "Ung-dung-la", "4624", "TargetUserName", "admin"), nil},
		{winEvent("Security", auditing, "4672", "SubjectUserName", "an", "PrivilegeList", "SeDebugPrivilege"), nil},
	} {
		ev, err := p.Parse(t.Context(), input(tt.line))
		if !errors.Is(err, tt.err) || ev.ClassUID != 0 || ev.User != nil {
			t.Errorf("%.80s…: %+v, %v; muốn Base Event, lỗi %v", tt.line, ev, err, tt.err)
		}
		if ev.Device == nil || ev.Device.Hostname != "WIN-01" || ev.Time != 1798599600123 || ev.Unmapped["EventID"] == "" {
			t.Errorf("Base Event mất giờ, máy hay trường: %+v", ev)
		}
	}
	ev, err := p.Parse(t.Context(), input("<Event><System><EventID>4624"))
	if !errors.Is(err, parsers.ErrSyntax) || ev.ClassUID != 0 {
		t.Errorf("XML bị cắt: %+v, %v", ev, err)
	}
}

// TestWinEvent_Process: tiến trình chạy và tiến trình cha vào đúng chỗ, số hiệu dạng 0x được đọc, và một ký tự điều khiển
// trong dòng lệnh (người chạy lệnh đặt được) không làm mất sự kiện.
func TestWinEvent_Process(t *testing.T) {
	p := compile(t, shippedSource(t, "windows-security"))
	ev, err := p.Parse(t.Context(), input(winEvent("Security", auditing, "4688",
		"SubjectUserName", "an", "NewProcessId", "0x1a4c", "NewProcessName", `C:\Windows\System32\cmd.exe`,
		"ProcessId", "0x0d20", "CommandLine", "cmd /c echo \x07&#1;x", "ParentProcessName", `C:\Windows\explorer.exe`)))
	if err != nil {
		t.Fatal(err)
	}
	want := &ocsf.Process{
		Name: "cmd.exe", PID: 6732, File: &ocsf.File{Path: `C:\Windows\System32\cmd.exe`}, CmdLine: "cmd /c echo \uFFFD\uFFFDx",
		ParentProcess: &ocsf.Process{Name: "explorer.exe", PID: 3360, File: &ocsf.File{Path: `C:\Windows\explorer.exe`}},
	}
	if diff := cmp.Diff(want, ev.Process); diff != "" {
		t.Errorf("process sai (-muốn +được):\n%s", diff)
	}
	if ev.ClassUID != 1007 || ev.User == nil || ev.User.Name != "an" {
		t.Errorf("sự kiện: %+v", ev)
	}
}

// TestCompile_Windows: parser windows_event đọc trường theo tên, không đọc host/app/msg của syslog theo nghĩa riêng, và
// không trộn được với parser syslog qua include.
func TestCompile_Windows(t *testing.T) {
	const head = "id: thu\nversion: 1.0.0\nauthor: a\nlicense: MIT\nread: [windows_event]\ncases:\n"
	// Parser người dùng tự viết: điều kiện regex trên một trường bất kỳ, nhóm regex thành trường ghi được.
	p := compile(t, head+`  - name: ca
    when: {field: CommandLine, regex: '-enc (?P<payload>\S+)'}
    class: 1007
    activity: 1
    set:
      process.cmd_line: {from: CommandLine}
      unmapped.encoded: {from: payload}
`)
	ev, err := p.Parse(t.Context(), input(winEvent("Security", auditing, "4688", "CommandLine", "ps -enc SQBF")))
	if err != nil || ev.Unmapped["encoded"] != "SQBF" || ev.Process.CmdLine != "ps -enc SQBF" {
		t.Fatalf("%+v, %v", ev, err)
	}

	for name, tc := range map[string]struct{ src, want string }{
		"include syslog": {head + "  - include: sshd\n", "parser \"sshd\" reads syslog, this file reads windows_event"},
		"tên trường lạ":  {head + "  - name: c\n    when: {field: 'a b', eq: x}\n    class: 3002\n    activity: 1\n    set: {}\n", "a condition reads event_key"},
		"hai bộ đọc": {
			strings.Replace(head, "[windows_event]", "[syslog, windows_event]", 1) + "  - include: sshd\n",
			"only [syslog] or [windows_event]",
		},
		"nhóm trùng event_key": {
			head + "  - name: c\n    when: {field: X, regex: '(?P<event_key>a)'}\n    class: 3002\n    activity: 1\n    set: {}\n",
			"already taken",
		},
	} {
		if _, err := decl.Compile([]byte(tc.src)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: lỗi = %v, muốn chứa %q", name, err, tc.want)
		}
	}
}

// TestWinEvent_XML_Sysmon: năm loại sự kiện Sysmon ra đúng lớp, nhóm và hành động (kể cả lớp của phần mở rộng, mà nhóm
// không phải là mã lớp chia 1000), và loại chưa có ca vẫn tìm được.
func TestWinEvent_XML_Sysmon(t *testing.T) {
	p := compile(t, shippedSource(t, "sysmon"))
	const channel, provider = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"
	for _, tt := range []struct {
		id              string
		data            []string
		class, category uint32
		typeUID         uint64
	}{
		{"1", []string{"Image", `C:\a.exe`, "ParentImage", `C:\b.exe`}, 1007, 1, 100701},
		{"3", []string{"DestinationIp", "45.9.1.2", "DestinationPort", "443"}, 4001, 4, 400101},
		{"11", []string{"TargetFilename", `C:\t\x.ps1`}, 1001, 1, 100101},
		{"13", []string{"TargetObject", `HKLM\x\Run\a`, "Details", "a.exe"}, 201002, 1, 20100202},
		{"22", []string{"QueryName", "a.example"}, 4003, 4, 400306},
	} {
		ev, err := p.Parse(t.Context(), input(winEvent(channel, provider, tt.id, tt.data...)))
		if err != nil || ev.ClassUID != tt.class || ev.CategoryUID != tt.category || ev.TypeUID != tt.typeUID {
			t.Errorf("Sysmon %s: class %d category %d type %d, %v", tt.id, ev.ClassUID, ev.CategoryUID, ev.TypeUID, err)
		}
	}
	ev, err := p.Parse(t.Context(), input(winEvent(channel, provider, "5", "Image", `C:\a.exe`)))
	if err != nil || ev.ClassUID != 0 || ev.Unmapped["Image"] != `C:\a.exe` || ev.Unmapped["EventID"] != "5" {
		t.Errorf("Sysmon 5 chưa có lớp: %+v, %v", ev, err)
	}
	// Parser gộp đọc được cả hai kênh, và ca "chưa có lớp" của kênh này không che ca của kênh kia.
	both := compile(t, shippedSource(t, "windows"))
	for _, tt := range []struct {
		line  string
		class uint32
	}{
		{winEvent(channel, provider, "1", "Image", `C:\a.exe`), 1007},
		{winEvent(channel, provider, "5", "Image", `C:\a.exe`), 0},
		{winEvent("Security", auditing, "4625", "TargetUserName", "an"), 3002},
		{winEvent("Security", auditing, "4672", "SubjectUserName", "an"), 0},
	} {
		if ev, err := both.Parse(t.Context(), input(tt.line)); err != nil || ev.ClassUID != tt.class {
			t.Errorf("parser windows: class %d, %v; muốn %d: %.80s…", ev.ClassUID, err, tt.class, tt.line)
		}
	}
}
