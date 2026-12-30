package normalize

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Tệp này dựng sự kiện cho tín hiệu của luật (LLD 09 mục 3.4). Nó đứng cạnh đường chuẩn hoá để hai đường ra cùng một
// dạng sự kiện: cùng kho, cùng câu tìm, cùng cách đọc lại OCSF.

// maxEntityText là phần dài nhất của một giá trị thực thể được chép vào raw_data.
const maxEntityText = 1 << 10

// Finding là những gì cần để dựng sự kiện OCSF Detection Finding của một lần khớp. Mọi trường là của người gọi, trừ
// Entity: giá trị của nó đến từ nội dung log nên được coi là không tin được.
type Finding struct {
	InstallID uuid.UUID
	// SourceID là nguồn của tín hiệu. Người gọi đưa query.FindingsSource: normalize không import gói truy vấn, nơi tên
	// đó được khai cho mọi chỗ đọc.
	SourceID    string
	UID         ids.SignalID // cũng là event_id
	RuleID      string
	RuleVersion int32
	Title       string // tên luật
	SeverityID  uint32 // 1 (thông tin) tới 5 (nghiêm trọng), cùng số với OCSF
	Revision    int32  // 1 là lần đầu
	Count       int64  // số sự kiện khớp của cửa sổ
	WindowStart time.Time
	WindowEnd   time.Time
	// At là giờ của sự kiện đã khớp, với tín hiệu của luật khớp từng sự kiện; zero là tín hiệu của cả cửa sổ.
	At        time.Time
	Entity    []ids.EntityField
	Origin    []string  // các nguồn đã làm nên lần khớp
	Exception uuid.UUID // ngoại lệ chặn lần khớp; uuid.Nil là không bị chặn
	// Lookups là các bảng tra luật đã đọc, dạng "tên@bản" nối bằng dấu phẩy; rỗng là không tra bảng. Người gọi dựng chuỗi:
	// normalize không import gói truy vấn.
	Lookups string
	// FeedHits là các dòng của bảng danh sách tải đã khớp, người gọi đã viết thành chữ; rỗng là không có (ADR-0056).
	FeedHits   string
	ReceivedAt time.Time
	Policy     retention.Policy
}

// BuildFinding dựng sự kiện của f. Hàm thuần: cùng đầu vào ra cùng byte, nên chạy lại sau sập ghi đúng bản cũ.
//
// time là đầu cửa sổ (hay giờ sự kiện, f.At) cộng (Revision − 1) mili giây: người đọc giữ bản có time mới nhất của một
// event_id, nên lần ghi lại thắng mà không cần cột phiên bản trong kho.
func BuildFinding(f Finding) *eventv1.NormalizedEvent {
	at := f.At
	if at.IsZero() {
		at = f.WindowStart
	}
	at = at.Add(time.Duration(f.Revision-1) * time.Millisecond).UTC()
	activity := uint32(ocsf.ActivityCreate)
	if f.Revision > 1 {
		activity = ocsf.ActivityUpdate
	}
	uid := hex.EncodeToString(f.UID[:])
	title := validUTF8(f.Title)
	status := uint32(ocsf.StatusNew)
	extra := map[string]string{
		"rule_id": f.RuleID, "rule_version": strconv.FormatInt(int64(f.RuleVersion), 10),
		"signal_count": strconv.FormatInt(f.Count, 10),
		"window_start": f.WindowStart.UTC().Format(time.RFC3339Nano), "window_end": f.WindowEnd.UTC().Format(time.RFC3339Nano),
	}
	if f.Exception != uuid.Nil {
		status, extra["exception_id"] = ocsf.StatusSuppressed, f.Exception.String()
	}
	if f.Lookups != "" {
		extra["lookups"] = f.Lookups
	}
	if f.FeedHits != "" {
		extra["feed_hits"] = f.FeedHits
	}
	ev := ocsf.Event{
		ClassUID: ocsf.ClassDetectionFinding, CategoryUID: ocsf.CategoryFindings, ActivityID: activity,
		TypeUID: ocsf.TypeUID(ocsf.ClassDetectionFinding, activity), SeverityID: f.SeverityID, StatusID: status,
		Time:        at.UnixMilli(),
		FindingInfo: &ocsf.FindingInfo{UID: uid, Title: title},
		Count:       f.Count, StartTime: f.WindowStart.UnixMilli(), EndTime: f.WindowEnd.UnixMilli(),
		Metadata: ocsf.Metadata{Version: ocsf.Version, UID: uid, LogName: "detect", Product: &ocsf.Product{Name: "siem-go"}},
		Siem:     &ocsf.Siem{SourceID: f.SourceID, ReceivedAt: f.ReceivedAt.UnixMilli()},
	}
	cols := &eventv1.Columns{}
	var text strings.Builder
	text.WriteString(title)
	for _, field := range f.Entity {
		value := validUTF8(field.Value)
		entityColumn(&ev, cols, field.Name, value)
		text.WriteString(" " + field.Name + "=" + truncate(value, maxEntityText))
	}
	text.WriteString(" count=" + strconv.FormatInt(f.Count, 10))
	return &eventv1.NormalizedEvent{
		SchemaVersion: schemaVersion, InstallId: f.InstallID[:], EventId: f.UID[:],
		SourceId: f.SourceID, SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL, OriginSourceIds: f.Origin,
		Time: timestamppb.New(at), ReceivedAt: timestamppb.New(f.ReceivedAt),
		ClassUid: ev.ClassUID, CategoryUid: ev.CategoryUID, ActivityId: ev.ActivityID, TypeUid: ev.TypeUID,
		SeverityId: ev.SeverityID, StatusId: ev.StatusID, OcsfVersion: ocsf.Version,
		StorageClass: f.Policy.StorageClass, ExpiresAt: timestamppb.New(f.Policy.ExpiresAt(f.ReceivedAt)),
		Columns: cols, OcsfJson: marshal(ev), RawData: []byte(text.String()),
		UnmappedJson: unmappedJSON(extra),
	}
}

// entityColumn đặt giá trị của trường thực thể name vào đúng cột và đúng đối tượng OCSF, để câu "src_endpoint.ip=…"
// tìm ra tín hiệu cạnh các sự kiện của nó. name là đường dẫn thuộc tính OCSF, đúng chữ luật viết sau "by". Trường không
// có cột, giá trị rỗng hay không đổi được về kiểu của cột thì bỏ qua: nó vẫn nằm trong raw_data.
func entityColumn(ev *ocsf.Event, c *eventv1.Columns, name, value string) {
	if value == "" {
		return
	}
	// address và port đặt giá trị vào một đầu của kết nối, khi nó đọc được.
	address := func(column *[]byte, side **ocsf.Endpoint) {
		a, err := netip.ParseAddr(value)
		if err != nil {
			return
		}
		ip := a.As16()
		*column = ip[:]
		endpoint(side).IP = value
	}
	port := func(column *uint32, side **ocsf.Endpoint) {
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return
		}
		*column = uint32(n)
		endpoint(side).Port = uint32(n)
	}
	switch name {
	case "user.name":
		c.UserName, ev.User = value, &ocsf.User{Name: value}
	case "src_endpoint.ip":
		address(&c.SrcIp, &ev.SrcEndpoint)
	case "dst_endpoint.ip":
		address(&c.DstIp, &ev.DstEndpoint)
	case "src_endpoint.port":
		port(&c.SrcPort, &ev.SrcEndpoint)
	case "dst_endpoint.port":
		port(&c.DstPort, &ev.DstEndpoint)
	case "device.hostname":
		c.DeviceHostname, ev.Device = value, &ocsf.Device{Hostname: value}
	case "process.name":
		c.ProcessName = value
	case "process.cmd_line":
		c.ProcessCmdLine = value
	}
}

// endpoint trả *p, tạo nó khi chưa có.
func endpoint(p **ocsf.Endpoint) *ocsf.Endpoint {
	if *p == nil {
		*p = &ocsf.Endpoint{}
	}
	return *p
}

// truncate cắt s còn tối đa n byte mà không cắt đôi một ký tự.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
