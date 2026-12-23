// Package envelope dựng RawRecord cho ingest.raw từ một khung đã tách: gắn nguồn của kết nối,
// received_at, ingest_attempt_id và event_id theo công thức của kênh (LLD 02 mục 3.7).
//
// Nguồn của bản ghi chỉ đến từ Conn, tức từ danh tính kết nối; gói này không đọc gì trong payload
// để quyết định một trường nào của envelope (INV-03, T-01).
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
)

// Version là envelope_version hiện tại (06-1 mục 4).
const Version = 1

// Conn là phần chung của mọi bản ghi trên một kết nối.
type Conn struct {
	// Install là mã bản cài của cửa nhận (install.id), đi vào mọi bản ghi.
	Install uuid.UUID
	// Auth là cách kết nối này được xác thực; bên đọc coi UNSPECIFIED là bản ghi hỏng.
	Auth ingestv1.SourceAuth
	// SourceID đến từ danh tính kết nối (identity.FromTLS), không bao giờ từ payload (T-01).
	SourceID     string
	Channel      ingestv1.Channel
	ConnectionID string // UUIDv7 sinh khi kết nối mở; là một phần của event_id
	PeerAddr     string
	GatewayID    string
}

// Build dựng RawRecord cho bản ghi thứ index (đếm từ 0) của kết nối. event_id băm mã bản cài,
// nguồn, kết nối và index (ids.SyslogEventID): producer gửi lại thì ra đúng mã cũ, còn nguồn gửi
// lại qua kết nối mới là sự kiện mới, vì syslog không có mã lô. Payload được sao chép vì f.Data bị
// framing.Reader dùng lại ở bản ghi sau. Lỗi chỉ xảy ra khi không sinh được UUID.
func Build(c Conn, index uint64, f framing.Frame, receivedAt time.Time) (*ingestv1.RawRecord, error) {
	attempt, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("ingest attempt id: %w", err)
	}
	eid := ids.SyslogEventID(c.Install, c.SourceID, c.ConnectionID, index)
	return &ingestv1.RawRecord{
		EnvelopeVersion: Version,
		EventId:         eid[:],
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
		InstallId:       c.Install[:],
		SourceAuth:      c.Auth,
	}, nil
}
