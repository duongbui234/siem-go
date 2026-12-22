package tenant_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/duongbui234/mini-siem/internal/tenant"
)

// Khoá Kafka do chính mini-siem ghi luôn bắt đầu bằng "tenant_id|" (quy-tac-code mục 8).
// FromRecordKey là cách duy nhất để đọc lại tenant từ khoá đó.
func TestFromRecordKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		key     string
		want    string
		wantErr error
	}{
		{name: "khoá tenant và nguồn", key: "acme|web01", want: "acme"},
		{name: "khoá tenant và thực thể", key: "globex|ip:45.9.1.2", want: "globex"},
		{name: "khoá chỉ có tenant", key: "acme", want: "acme"},
		{name: "slug có gạch ngang và số", key: "acme-2|x", want: "acme-2"},
		{name: "khoá rỗng", key: "", wantErr: tenant.ErrInvalid},
		{name: "phần tenant rỗng", key: "|web01", wantErr: tenant.ErrInvalid},
		{name: "chữ hoa", key: "Acme|web01", wantErr: tenant.ErrInvalid},
		{name: "bắt đầu bằng số", key: "1acme|web01", wantErr: tenant.ErrInvalid},
		{name: "một ký tự", key: "a|web01", wantErr: tenant.ErrInvalid},
		{name: "dài 33 ký tự", key: "a2345678901234567890123456789012x|s", wantErr: tenant.ErrInvalid},
		{name: "ký tự lạ", key: "ac_me|web01", wantErr: tenant.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tenant.FromRecordKey([]byte(tt.key))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromRecordKey(%q) lỗi = %v, muốn %v", tt.key, err, tt.wantErr)
			}
			if err == nil && got.String() != tt.want {
				t.Errorf("FromRecordKey(%q) = %q, muốn %q", tt.key, got.String(), tt.want)
			}
		})
	}
}

// Giá trị zero của ID là "chưa có tenant", không phải một tenant hợp lệ.
func TestIDZero(t *testing.T) {
	t.Parallel()
	var id tenant.ID
	if !id.IsZero() {
		t.Errorf("ID{}.IsZero() = false, muốn true")
	}
	got, err := tenant.FromRecordKey([]byte("acme|web01"))
	if err != nil {
		t.Fatalf("FromRecordKey: %v", err)
	}
	if got.IsZero() {
		t.Errorf("FromRecordKey(acme|web01).IsZero() = true, muốn false")
	}
}

// T-01: tenant chỉ đến từ Registry tra theo vân tay của chứng chỉ đã xác minh.
func TestFromPeerCertificate_T01(t *testing.T) {
	t.Parallel()
	leaf := &x509.Certificate{Raw: []byte("chứng chỉ acme/web01")}
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	verified := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	errRegistry := errors.New("registry down")
	registry := func(got string) (string, error) {
		if got != fp {
			return "", errRegistry
		}
		return "acme", nil
	}
	tests := []struct {
		name    string
		cs      tls.ConnectionState
		lookup  func(string) (string, error)
		want    string
		wantErr error
	}{
		{name: "chứng chỉ đã xác minh, có trong Registry", cs: verified, lookup: registry, want: "acme"},
		{
			name:    "có chứng chỉ nhưng chưa xác minh chuỗi",
			cs:      tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}},
			lookup:  registry,
			wantErr: tenant.ErrUnverified,
		},
		{name: "không có chứng chỉ", cs: tls.ConnectionState{}, lookup: registry, wantErr: tenant.ErrUnverified},
		{
			name:    "Registry lỗi thì lỗi được bọc nguyên",
			cs:      verified,
			lookup:  func(string) (string, error) { return "", errRegistry },
			wantErr: errRegistry,
		},
		{
			name:    "Registry trả slug sai",
			cs:      verified,
			lookup:  func(string) (string, error) { return "Acme Corp", nil },
			wantErr: tenant.ErrInvalid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tenant.FromPeerCertificate(tt.cs, tt.lookup)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromPeerCertificate lỗi = %v, muốn %v", err, tt.wantErr)
			}
			if err == nil && got.String() != tt.want {
				t.Errorf("FromPeerCertificate = %q, muốn %q", got.String(), tt.want)
			}
		})
	}
}

// API Phase 1 (TD-04): tenant đến từ bên giữ danh sách token, tra theo băm của token client
// trình; token rõ không đi qua lookup nên không lọt vào lỗi hay log của nó.
func TestFromAPIToken(t *testing.T) {
	t.Parallel()
	// printf '%s' 'test-token-acme' | sha256sum
	const acmeSum = "87f7b4a6e427b19155b7c069626a3b359852d988077125bb97ec57bcb3c84abd"
	errUnknown := errors.New("unknown token")
	lookup := func(sum string) (string, error) {
		if sum != acmeSum {
			return "", errUnknown
		}
		return "acme", nil
	}
	tests := []struct {
		name    string
		token   string
		lookup  func(string) (string, error)
		want    string
		wantErr error
	}{
		{name: "token đã đăng ký", token: "test-token-acme", lookup: lookup, want: "acme"},
		{name: "token lạ", token: "test-token-globex", lookup: lookup, wantErr: errUnknown},
		{
			name:    "token rỗng không được tra",
			lookup:  func(string) (string, error) { return "acme", nil },
			wantErr: tenant.ErrNoToken,
		},
		{
			name:    "slug đăng ký sai",
			token:   "test-token-acme",
			lookup:  func(string) (string, error) { return "Acme Corp", nil },
			wantErr: tenant.ErrInvalid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tenant.FromAPIToken(tt.token, tt.lookup)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromAPIToken lỗi = %v, muốn %v", err, tt.wantErr)
			}
			if got.String() != tt.want {
				t.Errorf("FromAPIToken = %q, muốn %q", got.String(), tt.want)
			}
		})
	}
}
