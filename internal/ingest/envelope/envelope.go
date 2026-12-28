// Package envelope dựng RawRecord cho ingest.raw từ một khung syslog hay một bản ghi HTTP đã tách: gắn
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
// mục 3.9). BuildItem cắt cho cửa HTTP; cửa syslog được framing cắt ngay lúc đọc, cùng một hằng.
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

// Item là một bản ghi mà giao thức của cổng HTTP đã tách khỏi thân (LLD 10 mục 3.8), trước khi mang danh tính của
// kết nối. Mọi trường đều do người gửi viết, nên không trường nào quyết định được nguồn hay cách xác thực (INV-03).
type Item struct {
	// Line là vị trí trong lô, đếm từ 0; một phần của event_id.
	Line uint64
	// Payload thành bản ghi gốc, bị cắt ở MaxRecordBytes.
	Payload []byte
	// ID là phần đem băm ra event_id: cả bản ghi kể cả phần vỏ, trước khi cắt (ADR-0036).
	ID []byte
	// Attributes là phần vỏ, chỉ vào unmapped["envelope.<tên>"].
	Attributes map[string]string
	// Time là giờ ghi ở phần vỏ; zero là không có.
	Time time.Time
	// Problem khác rỗng là phần vỏ hỏng: sự kiện được giữ và gắn parse_error (INV-04).
	Problem string
}

// BuildItem dựng RawRecord cho bản ghi it của lô batchID. event_id băm mã bản cài, nguồn, mã lô, vị trí và it.ID
// (ids.HTTPEventID): nguồn gửi lại cùng mã lô và cùng byte thì ra đúng mã cũ (INV-11), hai bản ghi chỉ khác ở đuôi
// bị cắt vẫn khác mã.
//
// Payload trỏ thẳng vào it.Payload, không sao chép: thân của yêu cầu không bị dùng lại, và sao chép là giữ ba bản
// của một lô 4 MiB cùng lúc. Người gọi không được sửa it trước khi bản ghi được mã hoá. batchID, tên và giá trị của
// Attributes, Problem phải là UTF-8, nếu không proto không mã hoá được.
func BuildItem(c Conn, batchID string, it Item, receivedAt time.Time) *ingestv1.RawRecord {
	eid := ids.HTTPEventID(c.Install, c.SourceID, batchID, it.Line, it.ID)
	payload := it.Payload[:min(len(it.Payload), MaxRecordBytes)]
	rec := &ingestv1.RawRecord{
		EnvelopeVersion: Version,
		EventId:         eid[:],
		SourceId:        c.SourceID,
		Channel:         c.Channel,
		ReceivedAt:      timestamppb.New(receivedAt.UTC()),
		RecordIndex:     it.Line,
		IdempotencyKey:  batchID,
		Payload:         payload,
		Truncated:       len(payload) < len(it.Payload),
		OriginalSize:    uint32(len(it.Payload)), //nolint:gosec // G115: payload là một phần của thân ≤ 4 MiB
		PeerAddr:        c.PeerAddr,
		GatewayId:       c.GatewayID,
		InstallId:       c.Install[:],
		SourceAuth:      c.Auth,
		Attributes:      it.Attributes,
		EnvelopeError:   it.Problem,
	}
	if !it.Time.IsZero() {
		rec.EnvelopeTime = timestamppb.New(it.Time.UTC())
	}
	return rec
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
