package normalize

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Tệp này dựng sự kiện cho một dòng của nhật ký kiểm toán (LLD 10 mục 3.13). Như finding.go, nó đứng cạnh đường chuẩn
// hoá để bản sao kiểm toán tìm được, chạy luật được và vào bản lưu như mọi log.

// Audit là một dòng kiểm toán cần dựng thành sự kiện. Mọi trường là của người gọi; Actor và Object có thể là chữ người lạ
// gõ vào ô đăng nhập.
type Audit struct {
	InstallID uuid.UUID
	SourceID  string // người gọi đưa contract.AuditSource
	EventID   ids.EventID
	Seq       int64
	At        time.Time // giờ của dòng
	Actor     string
	Action    string // "auth.login", "alert.close"
	Object    string
	OK        bool // false là bị từ chối
	ClientIP  string
	RequestID string
	Count     int64  // số lần dòng này đại diện; 0 khi nó là một lần
	Raw       []byte // dòng nguyên văn ở dạng của bản sao; thành raw_data, và phép so đọc lại từ đây
	// ReceivedAt là lúc chép. KHÔNG phải At: hạn giữ, phân vùng của kho và phép đo "log chờ quá lâu" tính từ lúc vào hàng
	// đợi, và lần chép đầu của một bản cài cũ mang những dòng đã nhiều tháng tuổi.
	ReceivedAt time.Time
	Policy     retention.Policy
}

// logoffs là các việc đóng phiên.
var logoffs = map[string]bool{"auth.logout": true, "auth.close_sessions": true}

// BuildAudit dựng sự kiện của a. Hàm thuần: cùng đầu vào ra cùng byte. Việc bắt đầu bằng "auth." là OCSF Authentication,
// để câu và luật viết cho đăng nhập của máy khác dùng được cho đăng nhập vào siem-go; còn lại là API Activity.
func BuildAudit(a Audit) *eventv1.NormalizedEvent {
	at := a.At.UTC()
	uid := hex.EncodeToString(a.EventID[:])
	action := validUTF8(a.Action)
	ev := ocsf.Event{
		ClassUID: ocsf.ClassAPIActivity, CategoryUID: ocsf.CategoryApplication, ActivityID: ocsf.ActivityOther,
		SeverityID: ocsf.SeverityInformational, StatusID: ocsf.StatusSuccess, Time: at.UnixMilli(), Count: a.Count,
		Metadata: ocsf.Metadata{Version: ocsf.Version, UID: uid, LogName: "audit", Product: &ocsf.Product{Name: "siem-go"}},
		Siem:     &ocsf.Siem{SourceID: a.SourceID, ReceivedAt: a.ReceivedAt.UnixMilli()},
	}
	switch {
	case logoffs[a.Action]:
		ev.ClassUID, ev.CategoryUID, ev.ActivityID = ocsf.ClassAuthentication, ocsf.CategoryIAM, ocsf.ActivityLogoff
	case strings.HasPrefix(a.Action, "auth."):
		ev.ClassUID, ev.CategoryUID, ev.ActivityID = ocsf.ClassAuthentication, ocsf.CategoryIAM, ocsf.ActivityLogon
	default:
		ev.API = &ocsf.API{Operation: action}
	}
	ev.TypeUID = ocsf.TypeUID(ev.ClassUID, ev.ActivityID)
	result := "ok"
	if !a.OK {
		ev.StatusID, ev.SeverityID, result = ocsf.StatusFailure, ocsf.SeverityLow, "denied"
	}
	cols := &eventv1.Columns{}
	entityColumn(&ev, cols, "user.name", validUTF8(a.Actor))
	entityColumn(&ev, cols, "src_endpoint.ip", a.ClientIP)
	extra := map[string]string{"action": action, "result": result, "seq": strconv.FormatInt(a.Seq, 10)}
	if a.Object != "" {
		extra["object"] = validUTF8(a.Object)
	}
	if a.RequestID != "" {
		extra["request_id"] = validUTF8(a.RequestID)
	}
	if a.Count != 0 {
		extra["count"] = strconv.FormatInt(a.Count, 10)
	}
	return &eventv1.NormalizedEvent{
		SchemaVersion: schemaVersion, InstallId: a.InstallID[:], EventId: a.EventID[:],
		SourceId: a.SourceID, SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL,
		Time: timestamppb.New(at), ReceivedAt: timestamppb.New(a.ReceivedAt),
		ClassUid: ev.ClassUID, CategoryUid: ev.CategoryUID, ActivityId: ev.ActivityID, TypeUid: ev.TypeUID,
		SeverityId: ev.SeverityID, StatusId: ev.StatusID, OcsfVersion: ocsf.Version,
		StorageClass: a.Policy.StorageClass, ExpiresAt: timestamppb.New(a.Policy.ExpiresAt(a.ReceivedAt)),
		Columns: cols, OcsfJson: marshal(ev), RawData: a.Raw, UnmappedJson: unmappedJSON(extra),
	}
}
