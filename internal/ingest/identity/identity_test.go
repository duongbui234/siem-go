package identity_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/mini-siem/internal/ingest/identity"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// conn dựng trạng thái TLS đã xác minh cho một chứng chỉ giả có nội dung der.
func conn(der string) (tls.ConnectionState, string) {
	leaf := &x509.Certificate{Raw: []byte(der)}
	sum := sha256.Sum256(leaf.Raw)
	return tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}, hex.EncodeToString(sum[:])
}

const registryTmpl = `
storage_classes:
  - {storage_class: 0, name: standard-30d, hot_days: 7, retention_days: 30}
tenants:
  - tenant_id: acme
    storage_class: 0
    eps_limit: 5000
    sources:
      - source_id: web01
        kind: linux-syslog
        allowed_channels: [syslog_tls]
        parser: sshd
        timezone: Asia/Ho_Chi_Minh
        cert_fingerprint_sha256: "FP_ACME"
      - source_id: fw01
        kind: firewall
        allowed_channels: [syslog_udp]
        max_record_bytes: 2048
        cert_fingerprint_sha256: "FP_FW"
  - tenant_id: globex
    storage_class: 0
    eps_limit: 100
    sources:
      - source_id: web01
        allowed_channels: [syslog_tls]
        cert_fingerprint_sha256: "FP_GLOBEX"
`

func TestFromTLS_T01(t *testing.T) {
	t.Parallel()
	acmeCS, acmeFP := conn("acme/web01")
	fwCS, fwFP := conn("acme/fw01")
	globexCS, globexFP := conn("globex/web01")
	strangerCS, _ := conn("không có trong Registry")
	unverified := acmeCS
	unverified.VerifiedChains = nil

	y := strings.NewReplacer("FP_ACME", acmeFP, "FP_FW", fwFP, "FP_GLOBEX", globexFP).Replace(registryTmpl)
	reg, err := identity.ParseYAML([]byte(y))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}

	tests := []struct {
		name       string
		cs         tls.ConnectionState
		wantTenant string
		wantSource identity.Source
		wantErr    error
	}{
		{
			name: "acme/web01", cs: acmeCS, wantTenant: "acme",
			wantSource: identity.Source{
				TenantID: "acme", SourceID: "web01", Kind: "linux-syslog", AllowedChannels: []string{"syslog_tls"},
				Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", MaxRecordBytes: 64 << 10,
			},
		},
		{
			name: "globex/web01 cùng source_id khác tenant", cs: globexCS, wantTenant: "globex",
			wantSource: identity.Source{
				TenantID: "globex", SourceID: "web01", AllowedChannels: []string{"syslog_tls"},
				Timezone: "UTC", MaxRecordBytes: 64 << 10,
			},
		},
		{name: "chứng chỉ không có trong Registry", cs: strangerCS, wantErr: identity.ErrUnknownIdentity},
		{name: "nguồn không được dùng syslog_tls", cs: fwCS, wantErr: identity.ErrChannelNotAllowed},
		{name: "chưa xác minh chuỗi chứng chỉ", cs: unverified, wantErr: tenant.ErrUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := identity.FromTLS(context.Background(), reg, tt.cs, identity.ChannelSyslogTLS)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromTLS lỗi = %v, muốn %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if got.Tenant.String() != tt.wantTenant {
				t.Errorf("FromTLS tenant = %q, muốn %q", got.Tenant.String(), tt.wantTenant)
			}
			if diff := cmp.Diff(tt.wantSource, got.Source); diff != "" {
				t.Errorf("FromTLS nguồn (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

func TestParseYAML_Invalid(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("a", 64)
	tests := []struct {
		name string
		yaml string
		want string // một đoạn phải có trong lỗi
	}{
		{
			name: "trường lạ",
			yaml: "tenants:\n  - tenant_id: acme\n    cert_fingerprint: x\n",
			want: "field cert_fingerprint not found",
		},
		{
			name: "tenant_id không phải slug",
			yaml: "tenants:\n  - {tenant_id: Acme, storage_class: 0, eps_limit: 1}\n",
			want: `tenant_id "Acme"`,
		},
		{
			name: "storage_class chưa khai",
			yaml: "tenants:\n  - {tenant_id: acme, storage_class: 3, eps_limit: 1}\n",
			want: "storage_class 3 not defined",
		},
		{
			name: "vân tay sai dạng",
			yaml: "storage_classes: [{storage_class: 0, name: s, hot_days: 1, retention_days: 1}]\n" +
				"tenants:\n  - tenant_id: acme\n    storage_class: 0\n    eps_limit: 1\n    sources:\n" +
				"      - {source_id: web01, allowed_channels: [syslog_tls], cert_fingerprint_sha256: \"AB:CD\"}\n",
			want: "cert_fingerprint_sha256 want 64 lowercase hex",
		},
		{
			name: "một vân tay cho hai tenant",
			yaml: "storage_classes: [{storage_class: 0, name: s, hot_days: 1, retention_days: 1}]\n" +
				"tenants:\n" +
				"  - tenant_id: acme\n    storage_class: 0\n    eps_limit: 1\n    sources:\n" +
				"      - {source_id: web01, allowed_channels: [syslog_tls], cert_fingerprint_sha256: \"" + fp + "\"}\n" +
				"  - tenant_id: globex\n    storage_class: 0\n    eps_limit: 1\n    sources:\n" +
				"      - {source_id: web01, allowed_channels: [syslog_tls], cert_fingerprint_sha256: \"" + fp + "\"}\n",
			want: "already used by acme/web01",
		},
		{
			name: "kênh lạ và thiếu kênh",
			yaml: "storage_classes: [{storage_class: 0, name: s, hot_days: 1, retention_days: 1}]\n" +
				"tenants:\n  - tenant_id: acme\n    storage_class: 0\n    eps_limit: 1\n    sources:\n" +
				"      - {source_id: web01, allowed_channels: [ftp], cert_fingerprint_sha256: \"" + fp + "\"}\n" +
				"      - {source_id: web02, cert_fingerprint_sha256: \"" + strings.Repeat("b", 64) + "\"}\n",
			want: `unknown channel "ftp"`,
		},
		{
			name: "max_record_bytes ngoài khoảng",
			yaml: "storage_classes: [{storage_class: 0, name: s, hot_days: 1, retention_days: 1}]\n" +
				"tenants:\n  - tenant_id: acme\n    storage_class: 0\n    eps_limit: 1\n    sources:\n" +
				"      - {source_id: web01, allowed_channels: [syslog_tls], max_record_bytes: 10, cert_fingerprint_sha256: \"" + fp + "\"}\n",
			want: "max_record_bytes 10",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := identity.ParseYAML([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseYAML lỗi = %v, muốn chứa %q", err, tt.want)
			}
		})
	}
}
