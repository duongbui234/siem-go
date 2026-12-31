// Package row đổi một bản ghi events.norm thành một dòng của bảng events và kiểm mọi giá trị
// trước khi gửi (LLD 02 mục 3.9). Kiểm ở đây chứ không để ClickHouse từ chối vì hai lý
// do: driver cắt cụt hay cuộn vòng im lặng vài giá trị sai, và một dòng hỏng lọt vào INSERT làm cả
// lô bị từ chối rồi phải chia đôi nhiều lần.
//
// Không có I/O, không đọc đồng hồ.
package row

import (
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
)

// Table là bảng duy nhất mà event-sink ghi vào (LLD 02 mục 4.1).
const Table = "events"

// maxStorageClass là số lớp thời hạn lớn nhất. Phân vùng theo (lớp, ngày nhận), và một INSERT chỉ
// được chạm 100 phân vùng: 8 lớp nhân 8 ngày dữ liệu còn lại là 64.
const maxStorageClass = 7

// authNames là chữ ghi vào cột source_auth. Giá trị không có trong bảng, kể cả UNSPECIFIED, là bản
// ghi hỏng.
var authNames = map[ingestv1.SourceAuth]string{
	ingestv1.SourceAuth_SOURCE_AUTH_TOKEN:   "token",
	ingestv1.SourceAuth_SOURCE_AUTH_MTLS:    "mtls",
	ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS: "address",
	// Tín hiệu do jobs ghi. Chỉ jobs đặt được giá trị này: cửa nhận không bao giờ đặt, còn
	// normalizer đẩy bản ghi thô mang nó vào DLQ.
	ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL: "internal",
}

// Reject là lý do một bản ghi không vào kho được. Reason là chuỗi cố định, đi thẳng vào
// DeadLetter.error, nên không bao giờ chứa giá trị của bản ghi (T-17).
type Reject struct{ Reason string }

// Error trả lý do.
func (r *Reject) Error() string { return r.Reason }

var (
	errDecode    = &Reject{"event not decodable"}
	errSource    = &Reject{"source id is empty"}
	errInstallID = &Reject{"invalid install id"}
	errAuth      = &Reject{"invalid source auth"}
	errEventID   = &Reject{"event_id is not 16 bytes"}
	errIP        = &Reject{"ip address is not 16 bytes"}
	errNumber    = &Reject{"number out of column range"}
	errPosition  = &Reject{"kafka position out of column range"}
	errTimestamp = &Reject{"timestamp missing or out of column range"}
)

// Miền giá trị mà clickhouse-go mã hoá được: DateTime64 từ 1900 tới hết 2261, DateTime tới hết 2105.
var (
	minDateTime64 = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	maxDateTime64 = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)
	epoch         = time.Unix(0, 0)
	maxDateTime   = time.Date(2105, 12, 31, 0, 0, 0, 0, time.UTC)
)

// Position là chỗ bản ghi nằm trong Kafka: mã topic, partition, offset. Mỗi dòng mang nó, để từ
// một dòng chỉ ngược được về đúng một bản ghi, kể cả khi topic cùng tên bị tạo lại.
type Position struct {
	TopicID   [16]byte // lấy từ chính lần fetch trả bản ghi (kafkax.Consumer.TopicID)
	Partition int32
	Offset    int64
}

// Row là một dòng đã kiểm, mỗi trường đúng kiểu của cột.
type Row struct {
	at                               Position
	ev                               *eventv1.NormalizedEvent
	cols                             *eventv1.Columns
	auth                             string
	time, receivedAt, expiresAt      time.Time
	srcIP, dstIP                     [16]byte
	categoryUID, activityID          uint16
	srcPort, dstPort, httpStatus     uint16
	severityID, statusID, storageCls uint8
}

// Event trả bản ghi đã giải mà Decode đã kiểm, cho người đọc events.norm khác event-sink (matcher) dùng đúng phép
// kiểm đó thay vì tự giải. Người gọi không được sửa nó: Columns đọc từ cùng con trỏ.
func (r Row) Event() *eventv1.NormalizedEvent { return r.ev }

// Decode giải mã và kiểm một bản ghi events.norm nằm ở at trong Kafka. Lỗi *Reject nghĩa là bản ghi đó phải vào DLQ,
// thử lại vô ích; *install.MismatchError nghĩa là bản ghi của bản cài khác, người gọi phải dừng và
// không commit. source_id là của envelope, do cửa nhận đặt theo danh tính kết nối (INV-03);
// events.norm không có khoá nên không có gì để đối chiếu.
func Decode(value []byte, at Position, gate *install.Gate) (Row, error) {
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
	auth, ok := authNames[ev.GetSourceAuth()]
	if !ok {
		return Row{}, errAuth
	}
	if ev.GetSourceId() == "" {
		return Row{}, errSource
	}
	if len(ev.GetEventId()) != 16 {
		return Row{}, errEventID
	}
	// Cột partition là UInt16: driver cuộn vòng im lặng số lớn hơn. Kafka không trả offset âm cho
	// một bản ghi đọc được.
	if at.Partition < 0 || at.Partition > math.MaxUint16 || at.Offset < 0 {
		return Row{}, errPosition
	}
	r := Row{at: at, ev: ev, cols: ev.GetColumns(), auth: auth}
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
		!narrow(&r.storageCls, ev.GetStorageClass(), maxStorageClass) {
		return Row{}, errNumber
	}
	if !instant(&r.time, ev.GetTime(), minDateTime64, maxDateTime64) ||
		!instant(&r.receivedAt, ev.GetReceivedAt(), minDateTime64, maxDateTime64) ||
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
// xoá dòng ngay khi ghi.
func instant(dst *time.Time, ts *timestamppb.Timestamp, after, before time.Time) bool {
	if ts.CheckValid() != nil { // nil cũng không hợp lệ
		return false
	}
	*dst = ts.AsTime()
	return dst.After(after) && dst.Before(before)
}

// Columns xếp các dòng thành cột theo thứ tự của bảng events, trừ ingest_time do máy chủ điền.
// rows không được rỗng.
func Columns(rows []Row) []chquery.Column {
	n := len(rows)
	var (
		sourceID, sourceAuth, ocsfVersion           = make([]string, n), make([]string, n), make([]string, n)
		parser, parserVersion, parseError           = make([]string, n), make([]string, n), make([]string, n)
		userName, hostname, processName, processCmd = make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		httpURL, dnsQuery, srcCountry, unmapped     = make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		eventID, rawData, ocsfJSON                  = make([][]byte, n), make([][]byte, n), make([][]byte, n)
		at, receivedAt, expiresAt                   = make([]time.Time, n), make([]time.Time, n), make([]time.Time, n)
		classUID                                    = make([]uint32, n)
		typeUID                                     = make([]uint64, n)
		categoryUID, activityID                     = make([]uint16, n), make([]uint16, n)
		srcPort, dstPort, httpStatus                = make([]uint16, n), make([]uint16, n), make([]uint16, n)
		severityID, statusID, storageClass, suspect = make([]uint8, n), make([]uint8, n), make([]uint8, n), make([]uint8, n)
		truncated                                   = make([]uint8, n)
		originSources                               = make([][]string, n)
		srcCity, srcASOrg, dstCountry, dstCity      = make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		dstASOrg, geoVersion, fileSHA256            = make([]string, n), make([]string, n), make([]string, n)
		srcASN, dstASN                              = make([]uint32, n), make([]uint32, n)
		srcLat, srcLon, dstLat, dstLon              = make([]*float32, n), make([]*float32, n), make([]*float32, n), make([]*float32, n)
		originalSize                                = make([]uint32, n)
		srcIP, dstIP                                = make([][16]byte, n), make([][16]byte, n)
		topicID                                     = make([]uuid.UUID, n)
		partition                                   = make([]uint16, n)
		offset                                      = make([]uint64, n)
	)
	for i := range rows {
		r := &rows[i]
		eventID[i], sourceID[i], sourceAuth[i] = r.ev.GetEventId(), r.ev.GetSourceId(), r.auth
		originSources[i] = r.ev.GetOriginSourceIds()
		at[i], receivedAt[i], expiresAt[i] = r.time, r.receivedAt, r.expiresAt
		classUID[i], categoryUID[i], activityID[i], typeUID[i] = r.ev.GetClassUid(), r.categoryUID, r.activityID, r.ev.GetTypeUid()
		severityID[i], statusID[i], storageClass[i] = r.severityID, r.statusID, r.storageCls
		ocsfVersion[i], parser[i], parserVersion[i] = r.ev.GetOcsfVersion(), r.ev.GetParser(), r.ev.GetParserVersion()
		userName[i], hostname[i] = r.cols.GetUserName(), r.cols.GetDeviceHostname()
		srcIP[i], srcPort[i], dstIP[i], dstPort[i] = r.srcIP, r.srcPort, r.dstIP, r.dstPort
		processName[i], processCmd[i] = r.cols.GetProcessName(), r.cols.GetProcessCmdLine()
		httpURL[i], httpStatus[i], dnsQuery[i] = r.cols.GetHttpUrl(), r.httpStatus, r.cols.GetDnsQuery()
		srcCountry[i] = r.cols.GetSrcCountry()
		// Trường GeoIP (LLD 11d). Toạ độ là con trỏ: vắng thì ghi NULL, không ghi 0.
		srcCity[i], srcASN[i], srcASOrg[i] = r.cols.GetSrcCity(), r.cols.GetSrcAsn(), r.cols.GetSrcAsOrg()
		dstCountry[i], dstCity[i], dstASN[i], dstASOrg[i] = r.cols.GetDstCountry(), r.cols.GetDstCity(), r.cols.GetDstAsn(), r.cols.GetDstAsOrg()
		if c := r.cols; c != nil {
			srcLat[i], srcLon[i], dstLat[i], dstLon[i] = c.SrcLat, c.SrcLon, c.DstLat, c.DstLon
		}
		geoVersion[i] = r.cols.GetGeoVersion()
		fileSHA256[i] = r.cols.GetFileSha256()
		if r.ev.GetTimeSuspect() {
			suspect[i] = 1
		}
		parseError[i], unmapped[i] = r.ev.GetParseError(), r.ev.GetUnmappedJson()
		if r.ev.GetTruncated() {
			truncated[i] = 1
		}
		originalSize[i] = r.ev.GetOriginalSize()
		rawData[i], ocsfJSON[i] = r.ev.GetRawData(), r.ev.GetOcsfJson()
		// Decode đã kiểm khoảng của partition và offset.
		topicID[i], partition[i], offset[i] = r.at.TopicID, uint16(r.at.Partition), uint64(r.at.Offset) //nolint:gosec // G115: đã kiểm ở Decode
	}
	return []chquery.Column{
		{Name: "event_id", Values: eventID},
		{Name: "source_id", Values: sourceID},
		{Name: "source_auth", Values: sourceAuth},
		{Name: "origin_source_ids", Values: originSources},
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
		{Name: "src_city", Values: srcCity},
		{Name: "src_asn", Values: srcASN},
		{Name: "src_as_org", Values: srcASOrg},
		{Name: "src_lat", Values: srcLat},
		{Name: "src_lon", Values: srcLon},
		{Name: "dst_country", Values: dstCountry},
		{Name: "dst_city", Values: dstCity},
		{Name: "dst_asn", Values: dstASN},
		{Name: "dst_as_org", Values: dstASOrg},
		{Name: "dst_lat", Values: dstLat},
		{Name: "dst_lon", Values: dstLon},
		{Name: "geo_version", Values: geoVersion},
		{Name: "time_suspect", Values: suspect},
		{Name: "parse_error", Values: parseError},
		{Name: "raw_data", Values: rawData},
		{Name: "ocsf_json", Values: ocsfJSON},
		{Name: "unmapped_json", Values: unmapped},
		{Name: "truncated", Values: truncated},
		{Name: "original_size", Values: originalSize},
		{Name: "topic_id", Values: topicID},
		{Name: "partition", Values: partition},
		{Name: "offset", Values: offset},
		{Name: "file_sha256", Values: fileSHA256},
	}
}
