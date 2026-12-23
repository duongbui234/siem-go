// Package row đổi một bản ghi events.norm thành một dòng của events_raw_local và kiểm mọi giá trị
// trước khi gửi (LLD 06-5 mục 3.2, tầng một). Kiểm ở đây chứ không để ClickHouse từ chối vì hai lý
// do: driver cắt cụt hay cuộn vòng im lặng vài giá trị sai, và một dòng hỏng lọt vào INSERT làm cả
// lô bị từ chối rồi phải chia đôi nhiều lần.
//
// Không có I/O, không đọc đồng hồ.
package row

import (
	"bytes"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/tenant"
)

// Table là bảng Null mà Event Sink ghi vào; MV chuyển tiếp sang events_local (06-1 mục 6.2).
const Table = "events_raw_local"

// Reject là lý do một bản ghi không vào kho được. Reason là chuỗi cố định, đi thẳng vào
// DeadLetter.error, nên không bao giờ chứa giá trị của bản ghi (T-17).
type Reject struct{ Reason string }

// Error trả lý do.
func (r *Reject) Error() string { return r.Reason }

var (
	errDecode    = &Reject{"event not decodable"}
	errKey       = &Reject{"record key has no valid tenant"}
	errMismatch  = &Reject{"tenant or source differs from record key"}
	errInstallID = &Reject{"invalid install id"}
	errAuth      = &Reject{"invalid source auth"}
	errEventID   = &Reject{"event_id is not 16 bytes"}
	errAttemptID = &Reject{"ingest_attempt_id is not a uuid"}
	errIP        = &Reject{"ip address is not 16 bytes"}
	errNumber    = &Reject{"number out of column range"}
	errTimestamp = &Reject{"timestamp missing or out of column range"}
)

// Miền giá trị mà clickhouse-go mã hoá được: DateTime64 từ 1900 tới hết 2261, DateTime tới hết 2105.
var (
	minDateTime64 = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	maxDateTime64 = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)
	epoch         = time.Unix(0, 0)
	maxDateTime   = time.Date(2105, 12, 31, 0, 0, 0, 0, time.UTC)
)

// Row là một dòng đã kiểm, mỗi trường đúng kiểu của cột.
type Row struct {
	Tenant tenant.ID // từ khoá Kafka, đã khớp tenant_id của sự kiện

	ev                               *eventv1.NormalizedEvent
	cols                             *eventv1.Columns
	attemptID                        uuid.UUID
	time, receivedAt                 time.Time
	coldAt, expiresAt                time.Time
	srcIP, dstIP                     [16]byte
	categoryUID, activityID          uint16
	srcPort, dstPort, httpStatus     uint16
	severityID, statusID, storageCls uint8
}

// Decode giải mã và kiểm một bản ghi events.norm. Lỗi *Reject nghĩa là bản ghi đó phải vào DLQ,
// thử lại vô ích; *install.MismatchError nghĩa là bản ghi của bản cài khác, người gọi phải dừng và
// không commit. Tenant lấy từ khoá Kafka do gateway đặt theo danh tính kết nối; sự kiện mang tenant
// khác khoá thì bị từ chối thay vì tin một trong hai (T-01).
func Decode(key, value []byte, gate *install.Gate) (Row, error) {
	ev := &eventv1.NormalizedEvent{}
	if err := proto.Unmarshal(value, ev); err != nil {
		return Row{}, errDecode // lỗi gốc có thể trích nội dung bản ghi (T-17)
	}
	// Mã bản cài trước mọi kiểm khác, để bản ghi của bản cài khác làm dừng chứ không vào DLQ.
	switch err := gate.Check(ev.GetInstallId()); {
	case errors.Is(err, install.ErrMalformed):
		return Row{}, errInstallID
	case err != nil:
		return Row{}, err
	}
	if a := ev.GetSourceAuth(); a == ingestv1.SourceAuth_SOURCE_AUTH_UNSPECIFIED || ingestv1.SourceAuth_name[int32(a)] == "" {
		return Row{}, errAuth
	}
	id, err := tenant.FromRecordKey(key)
	if err != nil {
		return Row{}, errKey
	}
	_, source, _ := bytes.Cut(key, []byte("|"))
	if ev.GetTenantId() != id.String() || ev.GetSourceId() != string(source) || len(source) == 0 {
		return Row{}, errMismatch
	}
	if len(ev.GetEventId()) != 16 {
		return Row{}, errEventID
	}
	r := Row{Tenant: id, ev: ev, cols: ev.GetColumns()}
	if r.attemptID, err = uuid.Parse(ev.GetIngestAttemptId()); err != nil {
		return Row{}, errAttemptID
	}
	if !ip(&r.srcIP, r.cols.GetSrcIp()) || !ip(&r.dstIP, r.cols.GetDstIp()) {
		return Row{}, errIP
	}
	if !narrow(&r.categoryUID, ev.GetCategoryUid(), math.MaxUint16) ||
		!narrow(&r.activityID, ev.GetActivityId(), math.MaxUint16) ||
		!narrow(&r.srcPort, r.cols.GetSrcPort(), math.MaxUint16) ||
		!narrow(&r.dstPort, r.cols.GetDstPort(), math.MaxUint16) ||
		!narrow(&r.httpStatus, r.cols.GetHttpStatus(), math.MaxUint16) ||
		!narrow(&r.severityID, ev.GetSeverityId(), math.MaxUint8) ||
		!narrow(&r.statusID, ev.GetStatusId(), math.MaxUint8) ||
		!narrow(&r.storageCls, ev.GetStorageClass(), math.MaxUint8) {
		return Row{}, errNumber
	}
	if !instant(&r.time, ev.GetTime(), minDateTime64, maxDateTime64) ||
		!instant(&r.receivedAt, ev.GetReceivedAt(), minDateTime64, maxDateTime64) ||
		!instant(&r.coldAt, ev.GetColdAt(), epoch, maxDateTime) ||
		!instant(&r.expiresAt, ev.GetExpiresAt(), epoch, maxDateTime) {
		return Row{}, errTimestamp
	}
	return r, nil
}

// ip chép địa chỉ 16 byte; rỗng nghĩa là không có, thành "::" của ClickHouse.
func ip(dst *[16]byte, b []byte) bool {
	if len(b) == 0 {
		return true
	}
	return copy(dst[:], b) == 16 && len(b) == 16
}

func narrow[T uint8 | uint16](dst *T, v, limit uint32) bool {
	*dst = T(v)
	return v <= limit
}

// instant nhận thời điểm trong khoảng (after, before). Thiếu là hỏng: expires_at bằng 0 làm TTL
// xoá dòng ngay khi ghi, cold_at bằng 0 đẩy thẳng dòng xuống tầng lạnh.
func instant(dst *time.Time, ts *timestamppb.Timestamp, after, before time.Time) bool {
	if ts.CheckValid() != nil { // nil cũng không hợp lệ
		return false
	}
	*dst = ts.AsTime()
	return dst.After(after) && dst.Before(before)
}

// Columns xếp các dòng thành cột theo thứ tự của bảng events_raw_local. rows không được rỗng.
func Columns(rows []Row) []chquery.Column {
	n := len(rows)
	var (
		tenantID, sourceID, ocsfVersion             = make([]string, n), make([]string, n), make([]string, n)
		parser, parserVersion, parseError           = make([]string, n), make([]string, n), make([]string, n)
		userName, hostname, processName, processCmd = make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		httpURL, dnsQuery, srcCountry, unmapped     = make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		eventID, rawData, ocsfJSON                  = make([][]byte, n), make([][]byte, n), make([][]byte, n)
		attemptID                                   = make([]uuid.UUID, n)
		at, receivedAt, coldAt, expiresAt           = make([]time.Time, n), make([]time.Time, n), make([]time.Time, n), make([]time.Time, n)
		classUID                                    = make([]uint32, n)
		typeUID                                     = make([]uint64, n)
		categoryUID, activityID                     = make([]uint16, n), make([]uint16, n)
		srcPort, dstPort, httpStatus                = make([]uint16, n), make([]uint16, n), make([]uint16, n)
		severityID, statusID, storageClass, suspect = make([]uint8, n), make([]uint8, n), make([]uint8, n), make([]uint8, n)
		srcIP, dstIP                                = make([][16]byte, n), make([][16]byte, n)
		iocLabels                                   = make([][]string, n)
	)
	for i := range rows {
		r := &rows[i]
		tenantID[i], sourceID[i] = r.ev.GetTenantId(), r.ev.GetSourceId()
		eventID[i], attemptID[i] = r.ev.GetEventId(), r.attemptID
		at[i], receivedAt[i], coldAt[i], expiresAt[i] = r.time, r.receivedAt, r.coldAt, r.expiresAt
		classUID[i], categoryUID[i], activityID[i], typeUID[i] = r.ev.GetClassUid(), r.categoryUID, r.activityID, r.ev.GetTypeUid()
		severityID[i], statusID[i], storageClass[i] = r.severityID, r.statusID, r.storageCls
		ocsfVersion[i], parser[i], parserVersion[i] = r.ev.GetOcsfVersion(), r.ev.GetParser(), r.ev.GetParserVersion()
		userName[i], hostname[i] = r.cols.GetUserName(), r.cols.GetDeviceHostname()
		srcIP[i], srcPort[i], dstIP[i], dstPort[i] = r.srcIP, r.srcPort, r.dstIP, r.dstPort
		processName[i], processCmd[i] = r.cols.GetProcessName(), r.cols.GetProcessCmdLine()
		httpURL[i], httpStatus[i], dnsQuery[i] = r.cols.GetHttpUrl(), r.httpStatus, r.cols.GetDnsQuery()
		srcCountry[i], iocLabels[i] = r.cols.GetSrcCountry(), r.ev.GetIocLabels()
		if r.ev.GetTimeSuspect() {
			suspect[i] = 1
		}
		parseError[i], unmapped[i] = r.ev.GetParseError(), r.ev.GetUnmappedJson()
		rawData[i], ocsfJSON[i] = r.ev.GetRawData(), r.ev.GetOcsfJson()
	}
	return []chquery.Column{
		{Name: "tenant_id", Values: tenantID},
		{Name: "source_id", Values: sourceID},
		{Name: "event_id", Values: eventID},
		{Name: "ingest_attempt_id", Values: attemptID},
		{Name: "time", Values: at},
		{Name: "received_at", Values: receivedAt},
		{Name: "class_uid", Values: classUID},
		{Name: "category_uid", Values: categoryUID},
		{Name: "activity_id", Values: activityID},
		{Name: "type_uid", Values: typeUID},
		{Name: "severity_id", Values: severityID},
		{Name: "status_id", Values: statusID},
		{Name: "ocsf_version", Values: ocsfVersion},
		{Name: "parser", Values: parser},
		{Name: "parser_version", Values: parserVersion},
		{Name: "storage_class", Values: storageClass},
		{Name: "cold_at", Values: coldAt},
		{Name: "expires_at", Values: expiresAt},
		{Name: "user_name", Values: userName},
		{Name: "src_ip", Values: srcIP},
		{Name: "src_port", Values: srcPort},
		{Name: "dst_ip", Values: dstIP},
		{Name: "dst_port", Values: dstPort},
		{Name: "device_hostname", Values: hostname},
		{Name: "process_name", Values: processName},
		{Name: "process_cmd_line", Values: processCmd},
		{Name: "http_url", Values: httpURL},
		{Name: "http_status", Values: httpStatus},
		{Name: "dns_query", Values: dnsQuery},
		{Name: "src_country", Values: srcCountry},
		{Name: "ioc_labels", Values: iocLabels},
		{Name: "time_suspect", Values: suspect},
		{Name: "parse_error", Values: parseError},
		{Name: "raw_data", Values: rawData},
		{Name: "ocsf_json", Values: ocsfJSON},
		{Name: "unmapped_json", Values: unmapped},
	}
}
