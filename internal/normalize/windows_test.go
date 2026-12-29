package normalize_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
)

// windowsProcess là một sự kiện 4688 với dòng lệnh đã thoát XML, và phần EventData thêm.
func windowsProcess(cmdline, more string) string {
	return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>" +
		"<EventID>4688</EventID><TimeCreated SystemTime='2026-12-30T03:00:00.000Z'/><Channel>Security</Channel><Computer>WIN-01</Computer></System>" +
		"<EventData><Data Name='SubjectUserName'>an</Data><Data Name='NewProcessName'>C:\\tools\\tool.exe</Data>" +
		"<Data Name='CommandLine'>" + cmdline + "</Data>" + more + "<Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data></EventData></Event>"
}

// TestProcess_WindowsXML_T39_T81 đi từ sự kiện XML thô tới bản ghi vào kho: cột lọc nhanh được điền, bí mật trong đoạn
// chữ của XML bị che, và không cách viết dòng lệnh nào làm chỗ che ăn qua thẻ khiến sự kiện thành không đọc được.
func TestProcess_WindowsXML_T39_T81(t *testing.T) {
	t.Parallel()
	src, err := content.Parsers.ReadFile("parsers/windows-security.yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	// Nguồn giả web01 khai parser sshd, nên chương trình cần thử được đặt vào tên đó.
	n := newNormalizer(t, normalize.WithParser(renamed{Program: program, name: "sshd"}))

	for _, tt := range []struct {
		name, cmdline, more string
		hidden              []string // chuỗi không được còn ở raw_data, ocsf_json hay unmapped_json
		cmd                 string   // process_cmd_line muốn thấy
	}{
		{name: "không có bí mật", cmdline: "tool.exe a &amp; b &lt;x", cmd: "tool.exe a & b <x"},
		{name: "nháy không đóng", cmdline: `tool.exe password="s3cret-one`, hidden: []string{"s3cret-one"}, cmd: `tool.exe password="***`},
		{name: "nháy viết thành thực thể", cmdline: "tool.exe --password &quot;s3cret two&quot; /q", hidden: []string{"s3cret two"}, cmd: `tool.exe --password "***" /q`},
		{name: "khoá trước thẻ đóng", cmdline: "tool.exe token=", cmd: "tool.exe token="},
		{name: "nháy mở ngay trước thẻ đóng", cmdline: "tool.exe password='", cmd: "tool.exe password='"},
		{
			name: "trường tên là mật khẩu", cmdline: "tool.exe", more: "<Data Name='NewPassword'>s3cret-three</Data>",
			hidden: []string{"s3cret-three"}, cmd: "tool.exe",
		},
	} {
		res := process(t, n, record(t, envelope(t, "web01", 7, []byte(windowsProcess(tt.cmdline, tt.more)))))
		ev := res.Event
		if ev == nil {
			t.Fatalf("%s: %+v", tt.name, res)
		}
		c := ev.GetColumns()
		if ev.GetClassUid() != 1007 || ev.GetParseError() != "" || c.GetProcessCmdLine() != tt.cmd ||
			c.GetProcessName() != "tool.exe" || c.GetUserName() != "an" || c.GetDeviceHostname() != "WIN-01" {
			t.Errorf("%s: class %d error %q cmd %q name %q user %q host %q", tt.name, ev.GetClassUid(), ev.GetParseError(),
				c.GetProcessCmdLine(), c.GetProcessName(), c.GetUserName(), c.GetDeviceHostname())
		}
		all := string(ev.GetRawData()) + string(ev.GetOcsfJson()) + ev.GetUnmappedJson()
		for _, secret := range tt.hidden {
			if strings.Contains(all, secret) {
				t.Errorf("%s: %q còn trong sự kiện", tt.name, secret)
			}
		}
	}
}
