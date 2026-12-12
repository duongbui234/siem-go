package loggen

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// Sysmon (System Monitor) là công cụ miễn phí của Microsoft ghi lại hoạt động
// chi tiết trên Windows: tạo tiến trình (Event ID 1), kết nối mạng (ID 3), tạo
// file (ID 11), truy cập bộ nhớ LSASS (ID 10, dấu hiệu đánh cắp mật khẩu)...
// Đây là "camera an ninh" của máy trạm, nguồn log quan trọng nhất để phát hiện
// mã độc trên Windows.
//
// Trên máy thật Sysmon ghi vào Windows Event Log (dạng XML). Một agent như
// NXLog hoặc Winlogbeat đọc ra rồi gửi đi dạng JSON. Ta mô phỏng JSON kiểu
// NXLog, nằm trong phần MSG của syslog.
type Sysmon struct{}

// Kind trả loại nguồn của bộ sinh.
func (Sysmon) Kind() Kind { return KindSysmon }

// sysmonEvent là hình dạng JSON gửi đi.
//
// `json:"EventTime"` là STRUCT TAG: metadata đọc lúc chạy bằng reflection,
// cho encoding/json biết tên khoá JSON. Giống decorator `@Expose({ name })`
// của class-transformer trong Nest. `omitempty`: bỏ khoá nếu giá trị là zero
// value ("" hoặc 0), nên event ID 1 không có các trường mạng, ID 3 không có
// CommandLine.
type sysmonEvent struct {
	EventTime  string `json:"EventTime"`
	Hostname   string `json:"Hostname"`
	SourceName string `json:"SourceName"`
	EventID    int    `json:"EventID"`
	UtcTime    string `json:"UtcTime"`
	ProcessID  int    `json:"ProcessId"`
	Image      string `json:"Image"`
	User       string `json:"User"`

	// Event ID 1: Process Create
	CommandLine       string `json:"CommandLine,omitempty"`
	ParentImage       string `json:"ParentImage,omitempty"`
	ParentCommandLine string `json:"ParentCommandLine,omitempty"`
	Hashes            string `json:"Hashes,omitempty"`

	// Event ID 3: Network Connection
	Protocol            string `json:"Protocol,omitempty"`
	SourceIP            string `json:"SourceIp,omitempty"`
	SourcePort          int    `json:"SourcePort,omitempty"`
	DestinationIP       string `json:"DestinationIp,omitempty"`
	DestinationPort     int    `json:"DestinationPort,omitempty"`
	DestinationHostname string `json:"DestinationHostname,omitempty"`
}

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

var winUsers = []string{"duong", "linh", "minh", "trang", "hoa"}

// winHost: hostname Windows viết hoa theo thói quen, ví dụ ACME-WS-014.
func winHost(tenant string, rng *rand.Rand) string {
	return fmt.Sprintf("%s-WS-%03d", strings.ToUpper(tenant), 1+rng.IntN(40))
}

// Next sinh một bản ghi thường (không thuộc kịch bản) tại thời điểm t.
func (Sysmon) Next(t time.Time, tenant string, rng *rand.Rand) Record {
	host := winHost(tenant, rng) // tenant = "acme", nếu rút 13 ⇒ "ACME-WS-014"
	user := oneOf(rng, winUsers) // giả sử chọn "linh"

	ev := sysmonEvent{
		Hostname:   host,
		SourceName: "Microsoft-Windows-Sysmon",
		ProcessID:  1000 + rng.IntN(30000),
		User:       strings.ToUpper(tenant) + `\` + user, // ACME\linh
	}

	if rng.IntN(100) < 70 { // giả sử rút 25 ⇒ chạy nhánh Process Create
		p := oneOf(rng, sysmonNormalProcs) // giả sử chọn notepad
		ev.EventID = 1
		ev.Image = withUser(p.image, user)       // C:\Windows\System32\notepad.exe
		ev.CommandLine = withUser(p.cmd, user)   // "notepad.exe" (gồm cả dấu nháy)
		ev.ParentImage = p.parent                // C:\Windows\explorer.exe
		ev.Hashes = "SHA256=" + fakeHex(rng, 64) // SHA256= rồi đến 64 ký tự hex
	} else {
		ev.EventID = 3
		ev.Image = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		ev.Protocol = "tcp"
		ev.SourceIP = internalIP(rng)
		ev.SourcePort = ephemeralPort(rng)
		ev.DestinationIP = externalIP(rng)
		ev.DestinationPort = oneOf(rng, []int{443, 443, 443, 80})
		ev.DestinationHostname = oneOf(rng, []string{"www.google.com", "outlook.office365.com", "github.com", ""})
	}

	return sysmonRecord(t, tenant, host, ev)
}

// sysmonRecord điền thời gian rồi đóng gói event thành Record. Dùng chung với
// kịch bản tấn công để hai bên có cùng định dạng.
func sysmonRecord(t time.Time, tenant, host string, ev sysmonEvent) Record {
	// Ví dụ t = 2026-11-25T09:15:02.123+07:00.
	ev.EventTime = t.Format("2006-01-02 15:04:05")         // "2026-11-25 09:15:02"
	ev.UtcTime = t.UTC().Format("2006-01-02 15:04:05.000") // "2026-11-25 02:15:02.123"

	// json.Marshal trả ([]byte, error). Lỗi chỉ xảy ra với kiểu không mã hoá
	// được (channel, func...). sysmonEvent chỉ có string và int nên không bao
	// giờ lỗi. Gặp lỗi tức là có người sửa struct sai ⇒ panic (lỗi lập trình).
	b, err := json.Marshal(ev) // b chứa JSON, ví dụ có "EventID":1 và "UtcTime":"2026-11-25 02:15:02.123"
	if err != nil {            // mã hoá thành công ⇒ err = nil, bỏ qua nhánh này
		panic(fmt.Sprintf("loggen: mã hoá sysmonEvent: %v", err))
	}

	return Record{
		Time:     t,
		Tenant:   tenant,
		Host:     host,
		App:      "Microsoft-Windows-Sysmon",
		Facility: FacilityUser,
		Severity: SeverityInfo,
		Kind:     KindSysmon,
		Message:  string(b), // JSON không chứa '\n' thô: Marshal escape thành "\n"
	}
}

// withUser thay %s trong đường dẫn bằng tên user (nếu có).
func withUser(s, user string) string {
	if strings.Contains(s, "%s") { // "C:/Users/%s" ⇒ có, "notepad.exe" ⇒ không
		return fmt.Sprintf(s, user) // user = "linh" ⇒ "C:/Users/linh"
	}
	return s // "notepad.exe"
}

func fakeHex(rng *rand.Rand, n int) string {
	const hex = "0123456789ABCDEF"
	b := make([]byte, n)
	for i := range b {
		b[i] = hex[rng.IntN(16)]
	}
	return string(b)
}
