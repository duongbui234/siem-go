// Package consume đọc topic alert và ghi từng cảnh báo vào kho đúng một lần cho mỗi lần phát
// (LLD 06-7 mục 3, 8).
package consume

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/tenant"
)

// Hit là một lần phát cảnh báo đã kiểm, sẵn sàng ghi kho.
type Hit struct {
	Tenant   tenant.ID // từ khoá Kafka, không từ thân
	Alert    store.Alert
	SignalID ids.SignalID
}

var alertID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// origins là tên trong cột origin và JSON của API (06-7 mục 3.1). Bảng riêng thay vì suy từ tên
// enum, vì tên này là hợp đồng với client còn tên enum thì không.
var origins = map[alertv1.Origin]string{
	alertv1.Origin_ORIGIN_SCHEDULED_RULE: "scheduled_rule",
	alertv1.Origin_ORIGIN_INSTANT_RULE:   "instant_rule",
	alertv1.Origin_ORIGIN_IOC_BACKMATCH:  "ioc_backmatch",
	alertv1.Origin_ORIGIN_CORRELATION:    "correlation",
	alertv1.Origin_ORIGIN_RISK_RULE:      "risk_rule",
}

// Decode giải mã và kiểm một bản ghi của topic alert theo 06-7 mục 3.1. Lỗi nêu mọi trường sai
// một lần và chỉ nêu tên trường: giá trị có thể lấy từ log của tenant, mà lỗi này đi vào log
// của siem-go (T-17). *install.MismatchError nghĩa là cảnh báo của bản cài khác: người gọi phải
// dừng và không commit; mọi lỗi khác là bản ghi hỏng, người gọi bỏ nó và đếm.
func Decode(key, value []byte, gate *install.Gate) (Hit, error) {
	t, err := tenant.FromRecordKey(key)
	if err != nil {
		return Hit{}, errors.New("kafka key is not a tenant slug") // không bọc err: nó chứa khoá
	}
	var a alertv1.Alert
	if err := proto.Unmarshal(value, &a); err != nil {
		return Hit{}, fmt.Errorf("decode alert: %w", err)
	}
	// ErrMalformed rơi xuống dưới, gộp với các trường sai khác; mã lạ thì trả ngay.
	installErr := gate.Check(a.GetInstallId())
	if installErr != nil && !errors.Is(installErr, install.ErrMalformed) {
		return Hit{}, installErr
	}

	var errs []error
	bad := func(cond bool, reason string) {
		if cond {
			errs = append(errs, errors.New(reason))
		}
	}
	bad(installErr != nil, "install_id is not 16 bytes")
	bad(a.GetTenantId() != t.String(), "tenant_id differs from kafka key")
	bad(!alertID.MatchString(a.GetAlertId()), "alert_id is not 64 lowercase hex characters")
	bad(len(a.GetSignalId()) != len(ids.SignalID{}), "signal_id is not 16 bytes")
	bad(a.GetRuleId() == "", "rule_id is empty")
	bad(a.GetEntityKey() == "", "entity_key is empty")
	bad(a.GetSeverity() < alertv1.Severity_SEVERITY_INFO || a.GetSeverity() > alertv1.Severity_SEVERITY_CRITICAL, "severity is out of range")
	origin, known := origins[a.GetOrigin()]
	bad(!known, "origin is unknown")
	bad(a.GetRiskScore() > 100, "risk_score is over 100")
	bad(a.GetRuleVersion() > math.MaxInt32, "rule_version overflows")
	bad(a.GetEventCount() > math.MaxInt64, "event_count overflows")
	at := func(ts *timestamppb.Timestamp, field string) time.Time {
		bad(ts.CheckValid() != nil, field+" is missing or invalid") // nil cũng là không hợp lệ
		return ts.AsTime()
	}
	hit := Hit{Tenant: t, Alert: store.Alert{
		AlertID:         a.GetAlertId(),
		RuleID:          a.GetRuleId(),
		RuleName:        a.GetRuleName(),
		Origin:          origin,
		OriginRef:       replaceNUL(a.GetOriginRef()),
		EntityKey:       replaceNUL(a.GetEntityKey()),
		WindowStart:     at(a.GetWindowStart(), "window_start"),
		FirstEventTime:  at(a.GetFirstEventTime(), "first_event_time"),
		LastEventTime:   at(a.GetLastEventTime(), "last_event_time"),
		DetectedAt:      at(a.GetDetectedAt(), "detected_at"),
		MITRETechniques: a.GetMitreTechniques(),
		MITRETactics:    a.GetMitreTactics(),
	}}
	if err := errors.Join(errs...); err != nil {
		return Hit{}, err
	}

	// Các phép đổi kiểu dưới đây an toàn vì khoảng giá trị đã kiểm ở trên.
	hit.SignalID = ids.SignalID(a.GetSignalId())
	hit.Alert.Severity = store.Severity(a.GetSeverity()) //nolint:gosec // G115: 1–5
	hit.Alert.RuleVersion = int32(a.GetRuleVersion())    //nolint:gosec // G115: ≤ MaxInt32
	hit.Alert.EventCount = int64(a.GetEventCount())      //nolint:gosec // G115: ≤ MaxInt64
	hit.Alert.RiskScore = int16(a.GetRiskScore())        //nolint:gosec // G115: ≤ 100
	hit.Alert.SampleEventIDs = hexAll(a.GetSampleEventIds())
	hit.Alert.Fields = make(map[string]string, len(a.GetFields()))
	for k, v := range a.GetFields() {
		hit.Alert.Fields[replaceNUL(k)] = replaceNUL(v)
	}
	return hit, nil
}

// replaceNUL đổi NUL thành U+FFFD: PostgreSQL từ chối NUL trong text và jsonb, nên giữ nguyên
// thì kẻ tấn công chỉ cần một NUL trong tên đăng nhập là làm mất cảnh báo về mình.
func replaceNUL(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }

// hexAll đổi event_id 16 byte trên bus thành hex, dạng hiển thị ở API (06-1 mục 3.1).
func hexAll(raw [][]byte) []string {
	out := make([]string, len(raw))
	for i, b := range raw {
		out[i] = hex.EncodeToString(b)
	}
	return out
}
