package loggen

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"time"
)

// Firewall mô phỏng log của tường lửa ở định dạng CEF (Common Event Format),
// định dạng do ArcSight đặt ra và được rất nhiều thiết bị bảo mật hỗ trợ:
//
//	CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
//	CEF:0|SiemGo|vFW|1.0|100|traffic allowed|1|rt=1764036902123 src=10.0.1.5 spt=51514 dst=52.95.1.2 dpt=443 proto=TCP act=allow
//
// Gồm 7 trường header ngăn bởi '|', rồi phần Extension dạng key=value ngăn bởi
// khoảng trắng. Các khoá (src, dst, spt, dpt, act, rt...) là từ điển chuẩn của CEF.
//
// Ta dùng vendor giả "SiemGo|vFW" thay vì tên hãng thật (FortiGate, Palo Alto...).
type Firewall struct{}

// Kind trả loại nguồn của bộ sinh.
func (Firewall) Kind() Kind { return KindFirewall }

// Next sinh một bản ghi thường (không thuộc kịch bản) tại thời điểm t.
func (Firewall) Next(t time.Time, rng *rand.Rand) Record {
	var c cefEvent // `var` không gán giá trị ⇒ zero value: mọi field rỗng/0
	c.time = t

	if rng.IntN(100) < 75 { // giả sử rút 20 ⇒ chạy nhánh allow
		// Đi ra: máy nội bộ truy cập Internet, cho phép.
		c.sigID, c.name, c.severity, c.action = "100", "traffic allowed", 1, "allow"
		c.src, c.spt = internalIP(rng), ephemeralPort(rng)                            // ví dụ "10.0.1.5", 51514
		c.dst, c.dpt = externalIP(rng), oneOf(rng, []int{443, 443, 443, 80, 53, 123}) // ví dụ "14.161.22.7", 443
	} else {
		// Đi vào: Internet chạm vào cổng không mở, bị chặn. Tiếng ồn nền.
		c.sigID, c.name, c.severity, c.action = "200", "traffic denied", 3, "deny"
		c.src, c.spt = externalIP(rng), ephemeralPort(rng)
		c.dst, c.dpt = "10.0.0."+strconv.Itoa(1+rng.IntN(20)), oneOf(rng, []int{23, 445, 3389, 8080, 1433})
	}
	c.proto = "TCP"
	if c.dpt == 53 || c.dpt == 123 { // 443 ⇒ bỏ qua, c.proto vẫn là "TCP"
		c.proto = "UDP"
	}

	return firewallRecord(hostName("fw", 1), c)
}

// cefEvent chứa các trường của một dòng CEF firewall. Tên field viết thường ⇒
// chỉ dùng được trong package loggen.
type cefEvent struct {
	time                time.Time
	sigID, name, action string
	severity            int
	src, dst, proto     string
	spt, dpt            int
}

// firewallRecord đóng một sự kiện CEF của máy host thành Record. Dùng chung cho traffic thường và
// kịch bản quét cổng, để hai loại cùng định dạng.
func firewallRecord(host string, c cefEvent) Record {
	// strings.Builder là cách nối chuỗi hiệu quả (giống mảng rồi join trong JS):
	// nối bằng `+` trong vòng lặp sẽ tạo nhiều chuỗi trung gian.
	var b strings.Builder
	b.WriteString("CEF:0|SiemGo|vFW|1.0|")  // tiền tố cố định
	b.WriteString(cefHeader(c.sigID))       // đuôi "1.0|100"
	b.WriteByte('|')                        // đuôi "1.0|100|"
	b.WriteString(cefHeader(c.name))        // đuôi "100|traffic allowed"
	b.WriteByte('|')                        // đuôi "100|traffic allowed|"
	b.WriteString(strconv.Itoa(c.severity)) // đuôi "traffic allowed|1"
	b.WriteByte('|')                        // đuôi "traffic allowed|1|"

	// Cùng ví dụ allow ở trên. Giả sử c.time là 1234 mili giây sau epoch.
	b.WriteString("rt=" + strconv.FormatInt(c.time.UnixMilli(), 10)) // đuôi "|rt=1234"
	b.WriteString(" src=" + cefExt(c.src))                           // đuôi "rt=1234 src=10.0.1.5"
	b.WriteString(" spt=" + strconv.Itoa(c.spt))                     // đuôi "src=10.0.1.5 spt=51514"
	b.WriteString(" dst=" + cefExt(c.dst))                           // đuôi "spt=51514 dst=14.161.22.7"
	b.WriteString(" dpt=" + strconv.Itoa(c.dpt))                     // đuôi "dst=14.161.22.7 dpt=443"
	b.WriteString(" proto=" + cefExt(c.proto))                       // đuôi "dpt=443 proto=TCP"
	b.WriteString(" act=" + cefExt(c.action))                        // đuôi "proto=TCP act=allow"

	sev := SeverityInfo
	if c.action == "deny" { // "allow" ⇒ bỏ qua, sev vẫn là SeverityInfo
		sev = SeverityWarning
	}
	return Record{
		Time:     c.time,
		Host:     host,
		App:      "vfw",
		Facility: FacilityLocal0,
		Severity: sev,
		Kind:     KindFirewall,
		Message:  b.String(),
	}
}

// Quy tắc escape của CEF (bản đặc tả ArcSight CEF):
//   - Trong header: '\' và '|' phải escape bằng '\'.
//   - Trong extension: '\' và '=' phải escape; xuống dòng ghi thành "\n".
//
// strings.NewReplacer thay nhiều cặp trong MỘT lần duyệt chuỗi gốc, không chạy
// lại trên kết quả. Nhờ vậy '\|' vừa sinh ra không bị escape lần hai. Nếu tự viết
// bằng nhiều lần strings.ReplaceAll nối tiếp thì phải escape '\' TRƯỚC, sai thứ
// tự là hỏng. Đây là lỗi kinh điển khi viết escape bằng tay.
var (
	cefHeaderEscaper = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	cefExtEscaper    = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`)
)

func cefHeader(s string) string { return cefHeaderEscaper.Replace(s) }
func cefExt(s string) string    { return cefExtEscaper.Replace(s) }
