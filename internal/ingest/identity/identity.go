// Package identity xác định tenant và nguồn của một kết nối từ danh tính đã xác minh
// (LLD 06-4 mục 3, 5.1; ADR-0003): ở Phase 1 là vân tay chứng chỉ client tra trong tệp
// Registry YAML (TD-01). Phase 2 thay Static bằng client của Registry, giữ interface Resolver.
package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/duongbui234/mini-siem/internal/tenant"
)

// ChannelSyslogTLS là tên kênh syslog TLS trong allowed_channels (06-4 mục 5.1).
const ChannelSyslogTLS = "syslog_tls"

var (
	// ErrUnknownIdentity nghĩa là danh tính không thuộc nguồn nào: phải từ chối kết nối.
	ErrUnknownIdentity = errors.New("unknown identity")
	// ErrChannelNotAllowed nghĩa là nguồn không được phép dùng kênh của kết nối này.
	ErrChannelNotAllowed = errors.New("channel not allowed for source")
)

// Identity là danh tính kết nối dùng để tra Registry.
type Identity struct {
	// CertFingerprintSHA256 là SHA-256 của chứng chỉ client (DER), hex chữ thường.
	CertFingerprintSHA256 string
}

// Source là cấu hình một nguồn trong Registry.
type Source struct {
	TenantID        string // slug tenant chủ của nguồn; chỉ đọc qua tenant.FromPeerCertificate
	SourceID        string
	Kind            string
	AllowedChannels []string
	Parser          string
	Timezone        string
	MaxRecordBytes  int // giới hạn một bản ghi, byte (06-4 mục 3)
}

// Tenant là cấu hình một tenant trong Registry.
type Tenant struct {
	TenantID     string
	StorageClass int
	EPSLimit     int
}

// Resolver trả cấu hình nguồn cho một danh tính kết nối. Lỗi ErrUnknownIdentity nghĩa là
// phải từ chối kết nối; lỗi khác là Registry không trả lời được.
type Resolver interface {
	Resolve(ctx context.Context, id Identity) (Source, Tenant, error)
}

// Conn là kết quả xác thực một kết nối: tenant đã xác minh và nguồn của nó.
type Conn struct {
	Tenant tenant.ID
	Source Source
}

// FromTLS xác thực kết nối TLS cs đã bắt tay xong: tra vân tay chứng chỉ client qua r,
// kiểm nguồn được phép dùng channel. tenant.ID đi qua tenant.FromPeerCertificate, nên kết nối
// chưa xác minh chuỗi chứng chỉ không bao giờ ra tenant (T-01).
func FromTLS(ctx context.Context, r Resolver, cs tls.ConnectionState, channel string) (Conn, error) {
	var src Source
	t, err := tenant.FromPeerCertificate(cs, func(fp string) (string, error) {
		s, _, err := r.Resolve(ctx, Identity{CertFingerprintSHA256: fp})
		src = s
		return s.TenantID, err
	})
	if err != nil {
		return Conn{}, err
	}
	if !slices.Contains(src.AllowedChannels, channel) {
		return Conn{}, fmt.Errorf("source %s/%s on %s: %w", t, src.SourceID, channel, ErrChannelNotAllowed)
	}
	return Conn{Tenant: t, Source: src}, nil
}
