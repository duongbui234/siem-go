// Package loggen sinh log giả nhưng giống thật cho siem-go: log của sshd,
// nginx, Sysmon (Windows) và firewall định dạng CEF, kèm các kịch bản tấn công
// (brute force SSH, quét cổng, tấn công web, PowerShell mã hoá).
//
// Vì sao cần bộ sinh log riêng: SIEM thật nhận log từ hàng nghìn máy. Ở local
// ta không có hàng nghìn máy, nên ta "đóng vai" chúng. Quan trọng hơn: ta biết
// chính xác lúc nào có tấn công (trường Scenario), nên về sau có thể
// kiểm chứng detector có bắt đúng hay không. Đây gọi là "ground truth".
//
// So với TS/Nest: một package Go ≈ một thư mục module trong Nest. Mọi file
// .go trong cùng thư mục khai cùng `package loggen` và thấy nhau như một file
// duy nhất, không cần import lẫn nhau.
package loggen

import "time"

// Kind cho biết bản ghi đến từ loại nguồn nào.
//
// `type Kind string` tạo một KIỂU MỚI dựa trên string, giống
// `type Kind = 'sshd' | 'nginx'` trong TS nhưng chặt hơn: không gán nhầm một
// string bất kỳ vào chỗ cần Kind mà không ép kiểu rõ ràng `Kind("x")`.
// Go không có union type; nhóm hằng số bên dưới là cách làm "enum" quen thuộc.
type Kind string

// Các loại nguồn mà loggen sinh được.
const (
	KindSSHD     Kind = "sshd"
	KindNginx    Kind = "nginx"
	KindSysmon   Kind = "sysmon"
	KindFirewall Kind = "firewall"
	// KindWindows là kênh Security của Windows và KindLinuxAuth là dòng sudo trong auth.log. Chỉ các kịch bản tấn công
	// sinh hai loại này; DefaultSources không có bộ sinh nhiễu nền nào cho chúng.
	KindWindows   Kind = "windows"
	KindLinuxAuth Kind = "linux-auth"
)

// Parser trả tên parser đi kèm siem-go đọc được dạng log của k, để người khai nguồn (hay bài thử) chọn đúng; rỗng khi
// chưa parser đi kèm nào đọc nó (tường lửa dạng CEF, ticket 39). Chỉ là tên: loggen không import phần chuẩn hoá. Cả hai
// loại sự kiện Windows dùng parser "windows", vì một máy gửi Security và Sysmon qua một kết nối.
func (k Kind) Parser() string {
	switch k {
	case KindSSHD:
		return "sshd"
	case KindNginx:
		return "nginx"
	case KindSysmon, KindWindows:
		return "windows"
	case KindLinuxAuth:
		return "linux-auth"
	case KindFirewall:
		return ""
	}
	return ""
}

// windowsXML báo bản ghi loại k là một phần tử XML trọn vẹn của Windows. Nó đi nguyên như thế, không có header syslog:
// bộ đọc windows_event đòi cả dòng là một <Event>, và agent thật (Fluent Bit) cũng gửi đúng như vậy.
func (k Kind) windowsXML() bool { return k == KindSysmon || k == KindWindows }

// Facility và Severity là hai thành phần của PRI trong syslog (RFC 5424 §6.2.1).
// PRI = Facility*8 + Severity, được ghi ở đầu mỗi dòng syslog dạng <PRI>.
// Ví dụ sshd ghi vào authpriv (10) mức info (6) ⇒ PRI = 10*8+6 = 86 ⇒ "<86>".
type Facility int

// Các facility syslog mà loggen dùng.
const (
	FacilityUser     Facility = 1  // log ứng dụng người dùng; NXLog trên Windows mặc định dùng cái này
	FacilityDaemon   Facility = 3  // dịch vụ hệ thống
	FacilityAuth     Facility = 4  // xác thực (cũ)
	FacilityAuthPriv Facility = 10 // xác thực có thông tin nhạy cảm; sshd dùng cái này
	FacilityLocal0   Facility = 16 // local0..local7: tự do dùng; thiết bị mạng hay dùng
	FacilityLocal7   Facility = 23
)

// Severity là mức nghiêm trọng syslog: số càng nhỏ càng nghiêm trọng. `iota` là bộ đếm tự tăng trong một
// khối const: Emergency=0, Alert=1, ... Debug=7. TS không có iota; giống
// `enum Severity { Emergency, Alert, ... }`.
type Severity int

// Tám mức nghiêm trọng của RFC 5424, từ 0 tới 7.
const (
	SeverityEmergency Severity = iota // hệ thống không dùng được
	SeverityAlert                     // phải xử lý ngay
	SeverityCritical
	SeverityError
	SeverityWarning
	SeverityNotice
	SeverityInfo
	SeverityDebug
)

// Record là MỘT dòng log trước khi được mã hoá thành bytes (xem encode.go).
//
// Tách "dữ liệu" khỏi "định dạng truyền" là thiết kế có chủ đích: cùng một
// Record có thể gửi đi dạng RFC 5424, RFC 3164 hay chỉ phần message thô. Đây
// đúng là điều xảy ra ngoài đời: cùng một dòng log sshd, rsyslog có thể chuyển
// tiếp bằng nhiều định dạng khác nhau tuỳ cấu hình.
//
// Struct Go ≈ interface/class chỉ có field trong TS. Không có constructor bắt
// buộc: `Record{}` là hợp lệ, mọi field nhận "zero value" (string rỗng, 0,
// time.Time{} là năm 1). Field viết HOA chữ đầu là public (export) ra ngoài
// package, viết thường là private. Go không có từ khoá public/private.
type Record struct {
	Time     time.Time
	Host     string // máy sinh log, ví dụ "bastion-01"
	App      string // chương trình, ví dụ "sshd", "nginx"
	PID      int    // process id; 0 nghĩa là không có
	Facility Facility
	Severity Severity
	Kind     Kind

	// Scenario là tên kịch bản tấn công sinh ra bản ghi này, rỗng nếu là
	// traffic bình thường. KHÔNG bao giờ được mã hoá vào log gửi đi (như thế là
	// "lộ đáp án" cho detector); chỉ dùng để đối chiếu khi kiểm thử.
	Scenario string

	// SrcIP là IP của kẻ tấn công khi nó là bên mở kết nối, để tệp đáp án nói được luật phải
	// chỉ ra IP nào. Rỗng ở bản ghi thường và ở kịch bản PowerShell (ở đó kẻ tấn công là đích).
	// Như Scenario, trường này không được mã hoá thêm vào log gửi đi: IP chỉ nằm trong Message.
	SrcIP string

	// User là tài khoản mà bản ghi tấn công nói tới (người chạy lệnh, hay tài khoản vừa được tạo), cho tệp đáp án; rỗng ở
	// bản ghi thường và ở bản ghi không cần nó. Cũng không được mã hoá thêm vào log.
	User string

	// Message là nội dung log đúng như ứng dụng viết ra: dòng sshd, dòng access
	// log của nginx, XML của Windows và Sysmon, chuỗi CEF của firewall.
	// Bất biến: không chứa '\n' (xem TestSources_KhongCoXuongDong).
	Message string
}

// Priority trả về giá trị PRI của syslog.
//
// `func (r Record) Priority()` là một METHOD gắn vào kiểu Record. `r` đóng vai
// `this` trong TS, nhưng được đặt tên tường minh. Receiver ở đây là giá trị
// (không phải con trỏ `*Record`) nên method nhận một BẢN SAO của r: đọc thoải
// mái, có sửa r cũng không ảnh hưởng bản gốc.
func (r Record) Priority() int {
	return int(r.Facility)*8 + int(r.Severity) // authpriv (10), info (6) ⇒ 10*8 + 6 = 86
}
