// Package ids tính các định danh tất định của siem-go: event_id, signal_id, alert_id (ADR-0024).
//
// Tất định nghĩa là cùng đầu vào luôn ra cùng định danh: bản phát lại sau khi một dịch vụ
// sập sinh lại đúng định danh cũ, nên phép đếm theo định danh khác nhau vẫn đúng và Alert & Case
// không tạo cảnh báo thứ hai. Kho sự kiện không tự bỏ dòng trùng.
// Đổi công thức là đổi hợp đồng: cần ADR, và tiền tố "siem-v1" phải tăng phiên bản.
package ids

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
// đầu vào khác nhau cùng một định danh, nên hàm từ chối thay vì băm.
var ErrComponent = errors.New("id component contains separator")

const (
	prefix = "siem-v1"
	sep    = "|"
)

// EventID là 16 byte đầu SHA-256 của chuỗi theo kênh (06-1 mục 3.1);
// FixedString(16) ở ClickHouse, bytes 16 byte trong protobuf.
type EventID [16]byte

// String trả hex chữ thường 32 ký tự, dạng hiển thị ở API và log.
func (id EventID) String() string { return hex.EncodeToString(id[:]) }

// SignalID là 16 byte đầu SHA-256 của chuỗi tín hiệu (06-10 mục 2.4).
type SignalID [16]byte

// String trả hex chữ thường 32 ký tự.
func (id SignalID) String() string { return hex.EncodeToString(id[:]) }

// SyslogEventID tính event_id cho kênh syslog (UDP, TCP, TLS, RELP) ở Ingest Gateway (L2):
// siem-v1|syslog|{tenant_id}|{source_id}|{connection_id}|{record_index}.
// Trả ErrComponent khi sourceID hay connectionID chứa "|".
func SyslogEventID(t tenant.ID, sourceID, connectionID string, recordIndex uint64) (EventID, error) {
	s, err := join("syslog", t.String(), sourceID, connectionID, strconv.FormatUint(recordIndex, 10))
	if err != nil {
		return EventID{}, err
	}
	return EventID(sum16(s)), nil
}

// NewSignalID tính signal_id cho một lần luật khớp, ở Emitter (06-10 mục 9):
// siem-v1|signal|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{anchor}.
// anchor là event_id hex với luật một sự kiện, window_start RFC 3339 UTC với luật gộp.
func NewSignalID(t tenant.ID, ruleID string, ruleVersion uint32, entityKey, anchor string) (SignalID, error) {
	s, err := join("signal", t.String(), ruleID, strconv.FormatUint(uint64(ruleVersion), 10), entityKey, anchor)
	if err != nil {
		return SignalID{}, err
	}
	return SignalID(sum16(s)), nil
}

// NewAlertID tính alert_id, hex SHA-256 đủ 64 ký tự (06-1 mục 3.3), ở Emitter:
// siem-v1|alert|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{window_start}.
// windowStart được đưa về UTC trước khi định dạng, để múi giờ của máy chạy không đổi định danh.
func NewAlertID(t tenant.ID, ruleID string, ruleVersion uint32, entityKey string, windowStart time.Time) (string, error) {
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
		if strings.Contains(p, sep) {
			return "", fmt.Errorf("%s id: %w", kind, ErrComponent)
		}
	}
	return prefix + sep + kind + sep + strings.Join(parts, sep), nil
}

// sum16 là 16 byte đầu SHA-256 của s: 128 bit đủ cho bỏ trùng trong một tenant
// (06-1 mục 3.1), và cột không nén được nên ngắn hơn là rẻ hơn.
func sum16(s string) [16]byte {
	sum := sha256.Sum256([]byte(s))
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}
