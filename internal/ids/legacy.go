package ids

// Công thức cũ (tiền tố "siem-v1", có tenant), còn đây vì ingest, alertcase chưa chuyển sang công
// thức mới. Ticket 15 của giai đoạn 0 xoá cả tệp này cùng gói tenant. Không thêm người gọi mới.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/tenant"
)

// ErrComponent báo một thành phần chứa ký tự phân cách "|". Băm chuỗi đó sẽ cho hai bộ
// đầu vào khác nhau cùng một định danh, nên hàm cũ từ chối thay vì băm.
var ErrComponent = errors.New("id component contains separator")

const (
	legacyPrefix = "siem-v1"
	legacySep    = "|"
)

// LegacySyslogEventID tính event_id cho kênh syslog (UDP, TCP, TLS, RELP) ở Ingest Gateway:
// siem-v1|syslog|{tenant_id}|{source_id}|{connection_id}|{record_index}.
// Trả ErrComponent khi sourceID hay connectionID chứa "|". Bị thay bằng SyslogEventID ở ticket 14.
func LegacySyslogEventID(t tenant.ID, sourceID, connectionID string, recordIndex uint64) (EventID, error) {
	s, err := join("syslog", t.String(), sourceID, connectionID, strconv.FormatUint(recordIndex, 10))
	if err != nil {
		return EventID{}, err
	}
	return EventID(sum16(s)), nil
}

// NewSignalID tính signal_id cho một lần luật khớp:
// siem-v1|signal|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{anchor}.
// anchor là event_id hex với luật một sự kiện, window_start RFC 3339 UTC với luật gộp.
func NewSignalID(t tenant.ID, ruleID string, ruleVersion uint32, entityKey, anchor string) (SignalID, error) {
	s, err := join("signal", t.String(), ruleID, strconv.FormatUint(uint64(ruleVersion), 10), entityKey, anchor)
	if err != nil {
		return SignalID{}, err
	}
	return SignalID(sum16(s)), nil
}

// LegacyAlertID tính alert_id, hex SHA-256 đủ 64 ký tự:
// siem-v1|alert|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{window_start}.
// windowStart được đưa về UTC trước khi định dạng, để múi giờ của máy chạy không đổi định danh.
func LegacyAlertID(t tenant.ID, ruleID string, ruleVersion uint32, entityKey string, windowStart time.Time) (string, error) {
	s, err := join("alert", t.String(), ruleID, strconv.FormatUint(uint64(ruleVersion), 10), entityKey,
		windowStart.UTC().Format(time.RFC3339))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:]), nil
}

// join ghép "siem-v1|kind|parts…" sau khi kiểm không thành phần nào chứa "|".
func join(kind string, parts ...string) (string, error) {
	for _, p := range parts {
		if strings.Contains(p, legacySep) {
			return "", fmt.Errorf("%s id: %w", kind, ErrComponent)
		}
	}
	return legacyPrefix + legacySep + kind + legacySep + strings.Join(parts, legacySep), nil
}

// sum16 là 16 byte đầu SHA-256 của s, cách cắt của công thức cũ.
func sum16(s string) [16]byte {
	sum := sha256.Sum256([]byte(s))
	return [16]byte(sum[:16])
}
