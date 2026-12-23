// Package identity xác định nguồn của một kết nối từ danh tính đã xác minh (ADR-0023): hiện là
// vân tay chứng chỉ client tra trong tệp nguồn YAML (TD-01). Giai đoạn 1 thay Static bằng bản
// chụp đọc từ PostgreSQL, giữ interface Resolver.
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

// ChannelSyslogTLS là tên kênh syslog TLS trong allowed_channels.
const ChannelSyslogTLS = "syslog_tls"

var (
	// ErrUnknownIdentity nghĩa là danh tính không thuộc nguồn nào: phải từ chối kết nối.
	ErrUnknownIdentity = errors.New("unknown identity")
	// ErrChannelNotAllowed nghĩa là nguồn không được phép dùng kênh của kết nối này.
	ErrChannelNotAllowed = errors.New("channel not allowed for source")
	// ErrUnverified báo kết nối TLS chưa có chứng chỉ client đã được xác minh theo CA.
	ErrUnverified = errors.New("peer certificate not verified")
)

// Identity là danh tính kết nối dùng để tra tệp nguồn.
type Identity struct {
	// CertFingerprintSHA256 là SHA-256 của chứng chỉ client (DER), hex chữ thường.
	CertFingerprintSHA256 string
}

// Source là cấu hình một nguồn mà cửa nhận dùng.
type Source struct {
	SourceID        string
	Kind            string
	AllowedChannels []string
	Parser          string
	Timezone        string
	MaxRecordBytes  int // giới hạn một bản ghi, byte
}

// Resolver trả cấu hình nguồn cho một danh tính kết nối. Lỗi ErrUnknownIdentity nghĩa là phải từ
// chối kết nối; lỗi khác là nơi giữ danh sách nguồn không trả lời được.
type Resolver interface {
	Resolve(ctx context.Context, id Identity) (Source, error)
}

// FromTLS trả nguồn của kết nối TLS cs đã bắt tay xong: tra vân tay chứng chỉ client qua r, kiểm
// nguồn được phép dùng channel.
//
// Chỉ chấp nhận kết nối đã xác minh chuỗi chứng chỉ theo CA (cs.VerifiedChains khác rỗng): cấu
// hình TLS lỡ tay không đòi chứng chỉ client thì hàm từ chối chứ không tin chứng chỉ chưa kiểm.
// Nguồn chỉ đến từ bảng tra theo vân tay, không từ subject hay SAN của chứng chỉ, càng không từ
// nội dung log (INV-03, T-01).
func FromTLS(ctx context.Context, r Resolver, cs tls.ConnectionState, channel string) (Source, error) {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return Source{}, ErrUnverified
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	src, err := r.Resolve(ctx, Identity{CertFingerprintSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		return Source{}, fmt.Errorf("resolve peer certificate: %w", err)
	}
	if !slices.Contains(src.AllowedChannels, channel) {
		return Source{}, fmt.Errorf("source %s on %s: %w", src.SourceID, channel, ErrChannelNotAllowed)
	}
	return src, nil
}
