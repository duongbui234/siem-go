// Package envelope dựng RawRecord cho ingest.raw từ một khung đã tách (LLD 06-4 mục 3,
// 06-1 mục 3.1, 4): gắn tenant và nguồn của kết nối, received_at, ingest_attempt_id,
// event_id theo công thức của kênh, và tenant_hint chỉ để đối chiếu.
package envelope

import (
	"bytes"
	"fmt"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
	"github.com/duongbui234/siem-go/internal/tenant"
)

// Version là envelope_version hiện tại (06-1 mục 4).
const Version = 1

// Conn là phần chung của mọi bản ghi trên một kết nối.
type Conn struct {
	// Install là mã bản cài của cửa nhận (install.id), đi vào mọi bản ghi.
	Install uuid.UUID
	// Auth là cách kết nối này được xác thực; bên đọc coi UNSPECIFIED là bản ghi hỏng.
	Auth ingestv1.SourceAuth
	// Tenant đến từ danh tính kết nối (identity.FromTLS), không bao giờ từ payload (T-01).
	Tenant       tenant.ID
	SourceID     string
	Channel      ingestv1.Channel
	ConnectionID string // UUIDv7 sinh khi kết nối mở; là một phần của event_id
	PeerAddr     string
	GatewayID    string
}

// Build dựng RawRecord cho bản ghi thứ index (đếm từ 0) của kết nối. Payload được sao chép
// vì f.Data bị framing.Reader dùng lại ở bản ghi sau.
func Build(c Conn, index uint64, f framing.Frame, receivedAt time.Time) (*ingestv1.RawRecord, error) {
	eid, err := ids.LegacySyslogEventID(c.Tenant, c.SourceID, c.ConnectionID, index)
	if err != nil {
		return nil, fmt.Errorf("event id: %w", err)
	}
	attempt, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("ingest attempt id: %w", err)
	}
	return &ingestv1.RawRecord{
		EnvelopeVersion: Version,
		EventId:         eid[:],
		TenantId:        c.Tenant.String(),
		SourceId:        c.SourceID,
		Channel:         c.Channel,
		ReceivedAt:      timestamppb.New(receivedAt.UTC()),
		IngestAttemptId: attempt.String(),
		ConnectionId:    c.ConnectionID,
		RecordIndex:     index,
		Payload:         bytes.Clone(f.Data),
		Truncated:       f.Truncated,
		OriginalSize:    uint32(f.OriginalSize), //nolint:gosec // G115: OriginalSize ≤ framing.HardLimitBytes (1 MiB)
		PeerAddr:        c.PeerAddr,
		GatewayId:       c.GatewayID,
		TenantHint:      TenantHint(f.Data),
		InstallId:       c.Install[:],
		SourceAuth:      c.Auth,
	}, nil
}

// Key là khoá Kafka "tenant_id|source_id" của bản ghi (HLD mục 9).
func Key(rec *ingestv1.RawRecord) []byte {
	return []byte(rec.GetTenantId() + "|" + rec.GetSourceId())
}

// sdID là SD-ID mà loggen và nguồn cũ dùng để tự khai tenant (TD-02).
var sdID = []byte("siem@32473")

// maxHintBytes giới hạn tenant_hint: giá trị do nguồn tự viết, chỉ để so với slug tenant
// (tối đa 32 ký tự), không có lý do giữ dài hơn.
const maxHintBytes = 64

// TenantHint đọc giá trị tenant="…" trong phần tử [siem@32473 …] của STRUCTURED-DATA của một
// bản ghi RFC 5424; không có thì trả "". Giá trị này chỉ để đối chiếu với tenant của danh tính
// (06-4 mục 3), không bao giờ quyết định tenant. Bản ghi không phải RFC 5424 trả "".
func TenantHint(msg []byte) string {
	sd, ok := structuredData(msg)
	if !ok {
		return ""
	}
	// Duyệt từng phần tử "[SD-ID param="value" …]".
	for len(sd) > 0 && sd[0] == '[' {
		id, rest := token(sd[1:])
		var hint string
		var found bool
		for len(rest) > 0 && rest[0] == ' ' {
			var name, value []byte
			name, rest = token(rest[1:])
			if len(rest) < 2 || rest[0] != '=' || rest[1] != '"' {
				return ""
			}
			value, rest, ok = quoted(rest[2:])
			if !ok {
				return ""
			}
			if bytes.Equal(id, sdID) && string(name) == "tenant" && !found {
				hint, found = string(value[:min(len(value), maxHintBytes)]), true
			}
		}
		if len(rest) == 0 || rest[0] != ']' {
			return ""
		}
		if found {
			return hint
		}
		sd = rest[1:]
	}
	return ""
}

// structuredData trả phần bản ghi bắt đầu từ STRUCTURED-DATA:
// "<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD…" (RFC 5424 mục 6).
func structuredData(msg []byte) ([]byte, bool) {
	end := bytes.IndexByte(msg, '>')
	if len(msg) == 0 || msg[0] != '<' || end < 0 || !bytes.HasPrefix(msg[end+1:], []byte("1 ")) {
		return nil, false
	}
	rest := msg[end+3:]
	for range 5 { // TIMESTAMP HOSTNAME APP-NAME PROCID MSGID
		i := bytes.IndexByte(rest, ' ')
		if i < 0 {
			return nil, false
		}
		rest = rest[i+1:]
	}
	return rest, true
}

// token đọc tới dấu cách, "=" hoặc "]".
func token(b []byte) ([]byte, []byte) {
	i := bytes.IndexAny(b, " =]")
	if i < 0 {
		return b, nil
	}
	return b[:i], b[i:]
}

// quoted đọc PARAM-VALUE tới dấu nháy đóng, bỏ các ký tự thoát \" \\ \] (RFC 5424 mục 6.3.3).
func quoted(b []byte) (value, rest []byte, ok bool) {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			if i+1 < len(b) && (b[i+1] == '"' || b[i+1] == '\\' || b[i+1] == ']') {
				i++
			}
			value = append(value, b[i])
		case '"':
			return value, b[i+1:], true
		default:
			value = append(value, b[i])
		}
	}
	return nil, nil, false
}
