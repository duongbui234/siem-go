package identity_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
)

// Danh tính của kết nối syslog là mã băm của chứng chỉ client ĐÃ được xác minh theo CA. Kết nối chưa
// xác minh (cấu hình TLS lỡ tay không đòi chứng chỉ) thì không ra mã nào, thay vì tin chứng chỉ chưa
// kiểm (T-01).
func TestCertSum_T01(t *testing.T) {
	t.Parallel()
	leaf := &x509.Certificate{Raw: []byte("web-01")}
	verified := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	tests := []struct {
		name    string
		state   tls.ConnectionState
		want    [32]byte
		wantErr error
	}{
		{name: "đã xác minh", state: verified, want: sha256.Sum256(leaf.Raw)},
		{
			name:    "có chứng chỉ nhưng chưa xác minh chuỗi",
			state:   tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}},
			wantErr: identity.ErrUnverified,
		},
		{name: "không có chứng chỉ", state: tls.ConnectionState{}, wantErr: identity.ErrUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := identity.CertSum(tt.state)
			if !errors.Is(err, tt.wantErr) || got != tt.want {
				t.Errorf("CertSum = %x, %v; muốn %x, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// Giá trị zero của Verdict là Unsure: một câu trả lời quên gán thành "không biết", không thành "cho
// qua". Chữ của từng giá trị là nhãn reason của siem_ingest_auth_rejected_total (LLD 03 mục 7).
func TestVerdict_ZeroIsUnsure_INV09(t *testing.T) {
	t.Parallel()
	var zero identity.Verdict
	tests := []struct {
		verdict identity.Verdict
		want    string
	}{
		{zero, "unsure"},
		{identity.Known, "known"},
		{identity.Unknown, "unknown"},
		{identity.Revoked, "revoked"},
		{identity.Blocked, "blocked"},
		{identity.Verdict(200), "unsure"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := tt.verdict.String(); got != tt.want {
				t.Errorf("Verdict(%d).String() = %q, muốn %q", uint8(tt.verdict), got, tt.want)
			}
		})
	}
}
