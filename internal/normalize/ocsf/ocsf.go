// Package ocsf là kiểu sự kiện OCSF 1.10.0 mà Normalizer dựng và ghi vào ocsf_json
// (06-1 mục 5, ADR-0002). Chỉ có những đối tượng mà parser Phase 1 dùng tới; thêm lớp mới
// thì thêm trường ở đây, không đổi tên trường đã có (ocsf_json là hợp đồng với kho).
package ocsf

// Version là phiên bản OCSF đã chọn (ADR-0002), ghi vào metadata.version và cột ocsf_version.
const Version = "1.10.0"

// Lớp, nhóm và giá trị liệt kê dùng ở Phase 1 (OCSF 1.10.0).
const (
	ClassBase           = 0    // Base Event: bản ghi không map được vào lớp nào
	ClassAuthentication = 3002 // Authentication
	CategoryIAM         = 3    // Identity & Access Management

	ActivityLogon = 1 // Authentication: Logon

	StatusSuccess = 1
	StatusFailure = 2

	SeverityInformational = 1
	SeverityLow           = 2
)

// TypeUID tính type_uid = class_uid × 100 + activity_id (06-1 mục 5.1).
func TypeUID(classUID, activityID uint32) uint64 {
	return uint64(classUID)*100 + uint64(activityID)
}

// Event là một sự kiện OCSF. Thứ tự trường là thứ tự khoá trong ocsf_json; encoding/json
// ghi theo thứ tự này nên cùng sự kiện luôn ra cùng byte (golden test so được).
//
// Parser chỉ điền phần OCSF và Unmapped. Metadata.TenantUID, Metadata.UID và Siem do Normalizer
// ghi đè từ envelope sau khi parser trả về (T-19). Sự kiện OCSF đầy đủ còn có raw_data và unmapped:
// hai phần đó đi và nằm ở trường riêng (NormalizedEvent.raw_data, unmapped_json), Normalizer bỏ
// Unmapped trước khi ghi ocsf_json, và chquery.JoinOCSF ghép lại lúc đọc (LLD 02 mục 3.10).
type Event struct {
	ClassUID     uint32            `json:"class_uid"`
	CategoryUID  uint32            `json:"category_uid"`
	ActivityID   uint32            `json:"activity_id"`
	TypeUID      uint64            `json:"type_uid"`
	SeverityID   uint32            `json:"severity_id"`
	StatusID     uint32            `json:"status_id,omitempty"`
	Time         int64             `json:"time"` // mili giây epoch
	AuthProtocol string            `json:"auth_protocol,omitempty"`
	User         *User             `json:"user,omitempty"`
	SrcEndpoint  *Endpoint         `json:"src_endpoint,omitempty"`
	DstEndpoint  *Endpoint         `json:"dst_endpoint,omitempty"`
	Device       *Device           `json:"device,omitempty"`
	Service      *Service          `json:"service,omitempty"`
	Metadata     Metadata          `json:"metadata"`
	Unmapped     map[string]string `json:"unmapped,omitempty"` // encoding/json sắp khoá map, nên vẫn tất định
	Siem         *Siem             `json:"siem,omitempty"`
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
}

// Device là máy sinh ra bản ghi, dùng cho Base Event khi chỉ đọc được header syslog.
type Device struct {
	Hostname string `json:"hostname"`
}

// Service là dịch vụ ghi log (APP-NAME của syslog).
type Service struct {
	Name string `json:"name"`
}

// Metadata là đối tượng metadata của OCSF.
type Metadata struct {
	Version   string   `json:"version"`
	UID       string   `json:"uid,omitempty"`
	TenantUID string   `json:"tenant_uid,omitempty"`
	LogName   string   `json:"log_name,omitempty"`
	Product   *Product `json:"product,omitempty"`
}

// Product là metadata.product.
type Product struct {
	Name string `json:"name,omitempty"`
}

// Siem là các trường hệ thống "siem.*": chỉ Normalizer ghi (06-1 mục 5.1, T-19).
type Siem struct {
	TenantID        string `json:"tenant_id"`
	SourceID        string `json:"source_id"`
	Parser          string `json:"parser"`
	ParserVersion   string `json:"parser_version"`
	ReceivedAt      int64  `json:"received_at"` // mili giây epoch, cùng đơn vị với time
	IngestAttemptID string `json:"ingest_attempt_id"`
	ParseError      string `json:"parse_error,omitempty"`
	TimeSuspect     bool   `json:"time_suspect,omitempty"`
}
