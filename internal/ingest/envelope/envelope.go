// Package envelope dựng RawRecord cho ingest.raw từ một khung syslog hay một dòng HTTP đã tách: gắn
// nguồn của kết nối, received_at và event_id theo công thức của kênh (LLD 02 mục 3.7).
//
// Nguồn của bản ghi chỉ đến từ Conn, tức từ danh tính kết nối; gói này không đọc gì trong payload
// để quyết định một trường nào của envelope (INV-03, T-01).
package envelope

import (
	"bytes"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
)

// Version là envelope_version hiện tại.
const Version = 1

// MaxRecordBytes là trần của một bản ghi: phần dài hơn bị cắt và bản ghi mang cờ truncated (LLD 03
// mục 3.9). BuildLine cắt cho cửa HTTP; cửa syslog được framing cắt ngay lúc đọc, cùng một hằng.
const MaxRecordBytes = framing.MaxRecordBytes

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

// BuildLine dựng RawRecord cho bản ghi HTTP ở vị trí line (đếm từ 0: dòng trong thân, hay phần tử
// trong mảng JSON) của lô batchID. event_id băm mã bản cài, nguồn, mã lô, vị trí và CẢ bản ghi trước khi cắt (ids.HTTPEventID): nguồn gửi lại
// cùng mã lô và cùng byte thì ra đúng mã cũ (INV-11), hai dòng chỉ khác ở đuôi bị cắt vẫn khác mã.
//
// Payload trỏ thẳng vào data, không sao chép: thân của yêu cầu không bị dùng lại, và sao chép là
// giữ ba bản của một lô 4 MiB cùng lúc. Người gọi không được sửa data trước khi bản ghi được mã hoá.
// batchID phải là UTF-8, nếu không proto không mã hoá được.
func BuildLine(c Conn, batchID string, line uint64, data []byte, receivedAt time.Time) *ingestv1.RawRecord {
	eid := ids.HTTPEventID(c.Install, c.SourceID, batchID, line, data)
	payload := data[:min(len(data), MaxRecordBytes)]
	return &ingestv1.RawRecord{
		EnvelopeVersion: Version,
		EventId:         eid[:],
		SourceId:        c.SourceID,
		Channel:         c.Channel,
		ReceivedAt:      timestamppb.New(receivedAt.UTC()),
		RecordIndex:     line,
		IdempotencyKey:  batchID,
		Payload:         payload,
		Truncated:       len(payload) < len(data),
		OriginalSize:    uint32(len(data)), //nolint:gosec // G115: data là một phần của thân ≤ 4 MiB
		PeerAddr:        c.PeerAddr,
		GatewayId:       c.GatewayID,
		InstallId:       c.Install[:],
		SourceAuth:      c.Auth,
	}
}

// Build dựng RawRecord cho bản ghi thứ index (đếm từ 0) của kết nối. event_id băm mã bản cài,
// nguồn, kết nối và index (ids.SyslogEventID): producer gửi lại thì ra đúng mã cũ, còn nguồn gửi
// lại qua kết nối mới là sự kiện mới, vì syslog không có mã lô. Payload được sao chép vì f.Data bị
// framing.Reader dùng lại ở bản ghi sau. receivedAt là giờ của cửa nhận lúc đọc xong khung.
func Build(c Conn, index uint64, f framing.Frame, receivedAt time.Time) *ingestv1.RawRecord {
	eid := ids.SyslogEventID(c.Install, c.SourceID, c.ConnectionID, index)
	return &ingestv1.RawRecord{
		EnvelopeVersion: Version,
		EventId:         eid[:],
		SourceId:        c.SourceID,
		Channel:         c.Channel,
		ReceivedAt:      timestamppb.New(receivedAt.UTC()),
		ConnectionId:    c.ConnectionID,
		RecordIndex:     index,
		Payload:         bytes.Clone(f.Data),
		Truncated:       f.Truncated,
		OriginalSize:    uint32(f.OriginalSize), //nolint:gosec // G115: OriginalSize ≤ framing.HardLimitBytes (1 MiB)
		PeerAddr:        c.PeerAddr,
		GatewayId:       c.GatewayID,
		InstallId:       c.Install[:],
		SourceAuth:      c.Auth,
	}
}
