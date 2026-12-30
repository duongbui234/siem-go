package loggen

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"
)

// Sysmon (System Monitor) là công cụ miễn phí của Microsoft ghi lại hoạt động
// chi tiết trên Windows: tạo tiến trình (Event ID 1), kết nối mạng (ID 3), tạo
// file (ID 11), truy cập bộ nhớ LSASS (ID 10, dấu hiệu đánh cắp mật khẩu),
// câu hỏi DNS (ID 22)... Đây là "camera an ninh" của máy trạm, nguồn log quan
// trọng nhất để phát hiện mã độc trên Windows.
//
// Trên máy thật Sysmon ghi vào Windows Event Log (dạng XML), agent đọc ra rồi
// gửi đi. loggen sinh đúng XML đó (windows.go), thứ parser "windows" đi kèm đọc.
type Sysmon struct{}

// Kind trả loại nguồn của bộ sinh.
func (Sysmon) Kind() Kind { return KindSysmon }

// sysmonProc là một tiến trình "bình thường" có thể thấy trên máy văn phòng.
type sysmonProc struct {
	image, cmd, parent string
}

var sysmonNormalProcs = []sysmonProc{
	{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `"chrome.exe" --type=renderer`, `C:\Program Files\Google\Chrome\Application\chrome.exe`},
	{`C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`, `"OUTLOOK.EXE"`, `C:\Windows\explorer.exe`},
	{`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, `"WINWORD.EXE" /n "C:\Users\%s\Documents\bao-cao.docx"`, `C:\Windows\explorer.exe`},
	{`C:\Windows\System32\svchost.exe`, `C:\Windows\system32\svchost.exe -k netsvcs -p`, `C:\Windows\System32\services.exe`},
	{`C:\Windows\System32\notepad.exe`, `"notepad.exe"`, `C:\Windows\explorer.exe`},
	{`C:\Users\%s\AppData\Local\Programs\Microsoft VS Code\Code.exe`, `"Code.exe"`, `C:\Windows\explorer.exe`},
}

// Những tên máy trạm hay hỏi. Tên cuối có một nhãn dài như của CDN: hợp lệ, và đủ hiếm để không chạm ngưỡng của luật
// đếm tên miền dài.
var sysmonNormalNames = []string{
	"www.google.com", "outlook.office365.com", "github.com", "login.microsoftonline.com", "update.microsoft.com",
	"teams.microsoft.com", "d2f8kq1m7xwz3a9b5c6n4p0r8s2t1u7v.cloudfront.net",
}

// sysmonNormalAccess là những tiến trình hệ thống mở lsass.exe trong ngày thường, cùng quyền chúng xin.
var sysmonNormalAccess = []struct{ image, granted string }{
	{`C:\Windows\System32\svchost.exe`, "0x1000"},
	{`C:\Windows\System32\csrss.exe`, "0x1fffff"},
	{`C:\Windows\System32\wininit.exe`, "0x1fffff"},
	{`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe`, "0x1410"},
}

// lsassPath là đường dẫn của tiến trình giữ mật khẩu và vé Kerberos trên Windows.
const lsassPath = `C:\Windows\System32\lsass.exe`

var winUsers = []string{"duong", "linh", "minh", "trang", "hoa"}

// winDomain là tên miền Windows của mạng giả: tài khoản hiện ra dạng CORP\linh.
const winDomain = "CORP"

// winHost trả tên một máy trạm Windows, viết hoa theo thói quen, ví dụ WS-014.
func winHost(rng *rand.Rand) string {
	return fmt.Sprintf("WS-%03d", 1+rng.IntN(40))
}

// sysmonProcess trả các trường của một sự kiện tạo tiến trình (mã 1). Hashes là giá trị băm giả, vì Sysmon thật luôn
// ghi nó.
func sysmonProcess(rng *rand.Rand, image, cmd, parent, user string) []winField {
	return []winField{
		{"ProcessId", strconv.Itoa(1000 + rng.IntN(30000))},
		{"Image", image},
		{"CommandLine", cmd},
		{"User", winDomain + `\` + user}, // CORP\linh
		{"ParentImage", parent},
		{"Hashes", "SHA256=" + fakeHex(rng, 64)},
	}
}

// Next sinh một bản ghi thường (không thuộc kịch bản) tại thời điểm t: phần lớn là tiến trình mới, còn lại là kết nối
// ra, câu hỏi DNS và truy cập lsass của chính Windows.
func (Sysmon) Next(t time.Time, rng *rand.Rand) Record {
	host := winHost(rng)         // nếu rút 13 ⇒ "WS-014"
	user := oneOf(rng, winUsers) // giả sử chọn "linh"

	switch n := rng.IntN(100); { // giả sử n = 25 ⇒ nhánh đầu
	case n < 60:
		p := oneOf(rng, sysmonNormalProcs) // giả sử chọn notepad
		return sysmonRecord(t, host, 1, sysmonProcess(rng, withUser(p.image, user), withUser(p.cmd, user), p.parent, user)...)
	case n < 85:
		return sysmonRecord(t, host, 3,
			winField{"Image", `C:\Program Files\Google\Chrome\Application\chrome.exe`},
			winField{"User", winDomain + `\` + user},
			winField{"Protocol", "tcp"},
			winField{"Initiated", "true"},
			winField{"SourceIp", internalIP(rng)},
			winField{"SourcePort", strconv.Itoa(ephemeralPort(rng))},
			winField{"DestinationIp", externalIP(rng)},
			winField{"DestinationPort", strconv.Itoa(oneOf(rng, []int{443, 443, 443, 80}))},
			winField{"DestinationHostname", oneOf(rng, []string{"www.google.com", "outlook.office365.com", "github.com", "-"})},
		)
	case n < 95:
		return sysmonRecord(t, host, 22,
			winField{"Image", `C:\Program Files\Google\Chrome\Application\chrome.exe`},
			winField{"User", winDomain + `\` + user},
			winField{"QueryName", oneOf(rng, sysmonNormalNames)},
			winField{"QueryStatus", "0"},
		)
	default:
		a := oneOf(rng, sysmonNormalAccess)
		return sysmonRecord(t, host, 10,
			winField{"SourceImage", a.image},
			winField{"TargetImage", lsassPath},
			winField{"GrantedAccess", a.granted},
		)
	}
}

// withUser thay %s trong đường dẫn bằng tên user (nếu có).
func withUser(s, user string) string {
	// "C:/Users/%s" ⇒ "C:/Users/linh"; "notepad.exe" không có %s ⇒ giữ nguyên
	return strings.ReplaceAll(s, "%s", user)
}

// fakeHex trả n chữ số thập lục phân ngẫu nhiên, cho giá trị băm giả.
func fakeHex(rng *rand.Rand, n int) string {
	const hex = "0123456789ABCDEF"
	b := make([]byte, n)
	for i := range b {
		b[i] = hex[rng.IntN(16)]
	}
	return string(b)
}
