// Package ocsf là kiểu sự kiện OCSF 1.10.0 mà Normalizer dựng và ghi vào ocsf_json
// (06-1 mục 5, ADR-0002). Chỉ có những đối tượng mà parser Phase 1 dùng tới; thêm lớp mới
// thì thêm trường ở đây, không đổi tên trường đã có (ocsf_json là hợp đồng với kho).
package ocsf

// Version là phiên bản OCSF đã chọn (ADR-0002), ghi vào metadata.version và cột ocsf_version.
const Version = "1.10.0"

// Lớp, nhóm và giá trị liệt kê đang dùng (OCSF 1.10.0).
const (
	ClassBase           = 0    // Base Event: bản ghi không map được vào lớp nào
	ClassAuthentication = 3002 // Authentication
	CategoryIAM         = 3    // Identity & Access Management

	ClassProcessActivity  = 1007 // Process Activity: một lệnh được chạy
	ClassEventLogActivity = 1008 // Event Log Activity: nhật ký bị xoá
	ClassUserManagement   = 3007 // User Management: tài khoản được tạo (thay Account Change đã bỏ từ 1.9)

	ClassFileActivity    = 1001 // File System Activity
	ClassNetworkActivity = 4001 // Network Activity
	ClassDNSActivity     = 4003 // DNS Activity
	// ClassRegistryValue là Registry Value Activity của phần mở rộng Windows: mã lớp = 2×100000 + nhóm 1 × 1000 + 2.
	ClassRegistryValue = 201002
	ClassHTTPActivity  = 4002 // HTTP Activity: một yêu cầu tới máy chủ web

	ActivityLogon  = 1 // Authentication: Logon
	ActivityLogoff = 2 // Authentication: Logoff

	StatusSuccess = 1
	StatusFailure = 2

	SeverityInformational = 1
	SeverityLow           = 2

	// Detection Finding: lớp của tín hiệu do luật sinh ra.
	ClassDetectionFinding = 2004
	CategoryFindings      = 2
	ActivityCreate        = 1
	ActivityUpdate        = 2
	StatusNew             = 1
	StatusSuppressed      = 3 // tín hiệu bị ngoại lệ chặn

	// API Activity: lớp của mọi việc trong nhật ký kiểm toán không phải đăng nhập hay đăng xuất.
	ClassAPIActivity    = 6003
	CategoryApplication = 6
	ActivityOther       = 99 // không phải tạo, đọc, sửa hay xoá; tên việc nằm ở api.operation
)

// TypeUID tính type_uid = class_uid × 100 + activity_id (06-1 mục 5.1).
func TypeUID(classUID, activityID uint32) uint64 {
	return uint64(classUID)*100 + uint64(activityID)
}

// Event là một sự kiện OCSF. Thứ tự trường là thứ tự khoá trong ocsf_json; encoding/json
// ghi theo thứ tự này nên cùng sự kiện luôn ra cùng byte (golden test so được).
//
// Parser chỉ điền phần OCSF và Unmapped. Metadata.UID và Siem do Normalizer
// ghi đè từ envelope sau khi parser trả về (T-19). Sự kiện OCSF đầy đủ còn có raw_data và unmapped:
// hai phần đó đi và nằm ở trường riêng (NormalizedEvent.raw_data, unmapped_json), Normalizer bỏ
// Unmapped trước khi ghi ocsf_json, và chquery.JoinOCSF ghép lại lúc đọc (LLD 02 mục 3.10).
type Event struct {
	ClassUID     uint32    `json:"class_uid"`
	CategoryUID  uint32    `json:"category_uid"`
	ActivityID   uint32    `json:"activity_id"`
	TypeUID      uint64    `json:"type_uid"`
	SeverityID   uint32    `json:"severity_id"`
	StatusID     uint32    `json:"status_id,omitempty"`
	Time         int64     `json:"time"` // mili giây epoch
	AuthProtocol string    `json:"auth_protocol,omitempty"`
	User         *User     `json:"user,omitempty"`
	SrcEndpoint  *Endpoint `json:"src_endpoint,omitempty"`
	DstEndpoint  *Endpoint `json:"dst_endpoint,omitempty"`
	Device       *Device   `json:"device,omitempty"`
	Service      *Service  `json:"service,omitempty"`
	API          *API      `json:"api,omitempty"` // chỉ API Activity điền
	// LogName là tên nhật ký của Event Log Activity, khác Metadata.LogName (kênh nhận của siem-go).
	LogName string `json:"log_name,omitempty"`
	// Process là tiến trình được chạy (Process Activity). HTTPRequest và HTTPResponse là của HTTP Activity.
	Process *Process `json:"process,omitempty"`
	// Actor là bên làm việc đó ở các lớp mạng, tệp, DNS và registry: tiến trình nào đã mở kết nối, ghi tệp.
	Actor          *Actor          `json:"actor,omitempty"`
	File           *File           `json:"file,omitempty"`            // File System Activity
	RegValue       *RegValue       `json:"reg_value,omitempty"`       // Registry Value Activity
	Query          *DNSQuery       `json:"query,omitempty"`           // DNS Activity
	ConnectionInfo *ConnectionInfo `json:"connection_info,omitempty"` // Network Activity
	HTTPRequest    *HTTPRequest    `json:"http_request,omitempty"`
	HTTPResponse   *HTTPResponse   `json:"http_response,omitempty"`
	// Bốn trường dưới là của Detection Finding; dòng kiểm toán gộp cũng dùng Count.
	FindingInfo *FindingInfo      `json:"finding_info,omitempty"`
	Count       int64             `json:"count,omitempty"`
	StartTime   int64             `json:"start_time,omitempty"` // mili giây epoch
	EndTime     int64             `json:"end_time,omitempty"`   // mili giây epoch
	Metadata    Metadata          `json:"metadata"`
	Unmapped    map[string]string `json:"unmapped,omitempty"` // encoding/json sắp khoá map, nên vẫn tất định
	Siem        *Siem             `json:"siem,omitempty"`
}

// FindingInfo là đối tượng finding_info: mã và tên của phát hiện.
type FindingInfo struct {
	UID   string `json:"uid"`
	Title string `json:"title"`
}

// User là đối tượng user của OCSF.
type User struct {
	Name string `json:"name"`
}

// Endpoint là src_endpoint, dst_endpoint của OCSF.
type Endpoint struct {
	IP       string `json:"ip,omitempty"`
	Port     uint32 `json:"port,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// Location và AutonomousSystem chỉ Normalizer ghi, từ GeoIP theo IP (LLD 11d mục 3.3); parser không ghi được.
	Location         *Location         `json:"location,omitempty"`
	AutonomousSystem *AutonomousSystem `json:"autonomous_system,omitempty"`
}

// Location là đối tượng location của OCSF, phần GeoIP cho được. Lat và Long là con trỏ vì 0 là giá trị thật.
type Location struct {
	City    string   `json:"city,omitempty"`
	Country string   `json:"country,omitempty"` // ISO 3166-1 alpha-2
	Lat     *float32 `json:"lat,omitempty"`
	Long    *float32 `json:"long,omitempty"`
}

// AutonomousSystem là đối tượng autonomous_system của OCSF: mạng (nhà mạng) sở hữu địa chỉ.
type AutonomousSystem struct {
	Number uint32 `json:"number,omitempty"`
	Name   string `json:"name,omitempty"`
}

// Device là máy sinh ra bản ghi, dùng cho Base Event khi chỉ đọc được header syslog.
type Device struct {
	Hostname string `json:"hostname"`
}

// Service là dịch vụ ghi log (APP-NAME của syslog).
type Service struct {
	Name string `json:"name"`
}

// API là đối tượng api của OCSF: việc đã được gọi.
type API struct {
	Operation string `json:"operation"`
}

// Process là đối tượng process của OCSF.
type Process struct {
	Name          string   `json:"name,omitempty"`
	PID           uint32   `json:"pid,omitempty"`
	File          *File    `json:"file,omitempty"` // tệp chạy
	CmdLine       string   `json:"cmd_line,omitempty"`
	ParentProcess *Process `json:"parent_process,omitempty"`
}

// File là đối tượng file của OCSF. Hashes chỉ có phần tử SHA-256 (ADR-0064); thuật toán khác thì thêm khi có nơi cần.
type File struct {
	Name   string        `json:"name,omitempty"`
	Path   string        `json:"path,omitempty"`
	Hashes []Fingerprint `json:"hashes,omitempty"`
}

// Fingerprint là đối tượng fingerprint của OCSF: một giá trị băm kèm thuật toán.
type Fingerprint struct {
	Algorithm   string `json:"algorithm"`
	AlgorithmID uint32 `json:"algorithm_id"`
	Value       string `json:"value"`
}

// AlgorithmSHA256 là algorithm_id của SHA-256 trong OCSF.
const AlgorithmSHA256 uint32 = 3

// SHA256 trả phần tử fingerprint SHA-256 mang value, là 64 chữ hex thường do người gọi đã kiểm. Gói normalize/decl dùng
// nó khi ghi file.hashes.sha256 và process.file.hashes.sha256, để mọi nơi ghi cùng một cặp algorithm, algorithm_id.
func SHA256(value string) []Fingerprint {
	return []Fingerprint{{Algorithm: "SHA-256", AlgorithmID: AlgorithmSHA256, Value: value}}
}

// Actor là đối tượng actor của OCSF.
type Actor struct {
	Process *Process `json:"process,omitempty"`
}

// RegValue là đối tượng reg_value của phần mở rộng Windows: một giá trị registry.
type RegValue struct {
	Path string `json:"path,omitempty"`
	Name string `json:"name,omitempty"`
	Data string `json:"data,omitempty"`
}

// DNSQuery là đối tượng query của DNS Activity.
type DNSQuery struct {
	Hostname string `json:"hostname,omitempty"`
}

// ConnectionInfo là đối tượng connection_info của OCSF. DirectionID: 1 vào, 2 ra.
type ConnectionInfo struct {
	ProtocolName string `json:"protocol_name,omitempty"`
	DirectionID  uint32 `json:"direction_id,omitempty"`
}

// HTTPRequest là đối tượng http_request của OCSF: yêu cầu như máy chủ web ghi lại.
type HTTPRequest struct {
	Method    string `json:"http_method,omitempty"`
	URL       *URL   `json:"url,omitempty"`
	Version   string `json:"version,omitempty"`
	Referrer  string `json:"referrer,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// URL là đối tượng url của OCSF. Access log chỉ ghi đường dẫn và tham số của yêu cầu, nên chỉ có url_string.
type URL struct {
	URLString string `json:"url_string,omitempty"`
}

// HTTPResponse là đối tượng http_response của OCSF.
type HTTPResponse struct {
	Code       uint32 `json:"code,omitempty"`
	BodyLength uint64 `json:"body_length,omitempty"` // số byte của thân trả lời; 64 bit vì tệp tải về có thể quá 4 GiB
}

// Metadata là đối tượng metadata của OCSF.
type Metadata struct {
	Version string `json:"version"`
	UID     string `json:"uid,omitempty"`
	LogName string `json:"log_name,omitempty"`
	// OriginalTime là giờ ghi trong log, chỉ có khi giờ đó bị coi là sai và time lấy lúc nhận.
	OriginalTime string   `json:"original_time,omitempty"`
	Product      *Product `json:"product,omitempty"`
}

// Product là metadata.product.
type Product struct {
	Name string `json:"name,omitempty"`
}

// Siem là các trường hệ thống "siem.*": chỉ Normalizer ghi, parser không chạm được (T-19).
type Siem struct {
	SourceID      string `json:"source_id"`
	Parser        string `json:"parser"`
	ParserVersion string `json:"parser_version"`
	ReceivedAt    int64  `json:"received_at"` // mili giây epoch, cùng đơn vị với time
	ParseError    string `json:"parse_error,omitempty"`
	TimeSuspect   bool   `json:"time_suspect,omitempty"`
	Masked        bool   `json:"masked,omitempty"` // có giá trị bí mật bị thay bằng "***" trước khi parser đọc (T-39)
}
