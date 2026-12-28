package tlsconf_test

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
)

// TestLoadKeyPair_T21 giữ cửa đọc khoá: khoá mà tài khoản khác trên máy đọc được thì không dùng, và lỗi nói đúng tệp
// và cách sửa. Khoá lộ thì kẻ đọc được nó giả làm siem-go với mọi máy đã tin CA.
func TestLoadKeyPair_T21(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		mode    os.FileMode
		edit    func(t *testing.T, pair *testkit.Pair, pki *testkit.PKI) // sửa gì trước khi đọc
		wantErr []string                                                 // rỗng: đọc được
	}{
		{name: "0600", mode: 0o600},
		{name: "0400, như bí mật của Compose", mode: 0o400},
		{name: "nhóm đọc được", mode: 0o640, wantErr: []string{"server.key", "chmod 600"}},
		{name: "ai cũng đọc được", mode: 0o644, wantErr: []string{"server.key", "chmod 600"}},
		{name: "không có tệp khoá", mode: 0o600, edit: func(_ *testing.T, p *testkit.Pair, _ *testkit.PKI) {
			p.KeyFile += ".khong-co"
		}, wantErr: []string{".khong-co"}},
		{name: "khoá của chứng chỉ khác", mode: 0o600, edit: func(t *testing.T, p *testkit.Pair, _ *testkit.PKI) {
			p.KeyFile = testkit.NewPKI(t).Server(t).KeyFile
		}, wantErr: []string{"server.crt"}},
		{name: "chứng chỉ không phải PEM", mode: 0o600, edit: func(t *testing.T, p *testkit.Pair, _ *testkit.PKI) {
			if err := os.WriteFile(p.CertFile, []byte("không phải PEM"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, wantErr: []string{"server.crt"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pki := testkit.NewPKI(t)
			pair := pki.Server(t)
			if err := os.Chmod(pair.KeyFile, tt.mode); err != nil {
				t.Fatal(err)
			}
			if tt.edit != nil {
				tt.edit(t, &pair, pki)
			}
			cert, err := tlsconf.LoadKeyPair(pair.CertFile, pair.KeyFile)
			if len(tt.wantErr) == 0 {
				if err != nil || cert.Leaf == nil {
					t.Fatalf("LoadKeyPair = leaf %v, %v", cert.Leaf, err)
				}
				return
			}
			for _, want := range tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("LoadKeyPair = %v, muốn lỗi nêu %q", err, want)
				}
			}
		})
	}
}

// TestServer_MinimumTLS12 giữ mức tối thiểu của mọi cổng: client chỉ nói được TLS 1.1 bị từ chối lúc bắt tay, client
// TLS 1.2 vào được.
func TestServer_MinimumTLS12(t *testing.T) {
	t.Parallel()
	pki := testkit.NewPKI(t)
	pair := pki.Server(t)
	cert, err := tlsconf.LoadKeyPair(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	caPEM, err := os.ReadFile(pki.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("đọc CA: %v", err)
	}
	for _, tt := range []struct {
		name string
		max  uint16
		ok   bool
	}{
		{name: "TLS 1.1", max: tls.VersionTLS11},
		{name: "TLS 1.2", max: tls.VersionTLS12, ok: true},
		{name: "TLS 1.3", max: tls.VersionTLS13, ok: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			clientSide, serverSide := net.Pipe()
			defer func() { _ = clientSide.Close() }()
			served := make(chan error, 1)
			go func() {
				defer func() { _ = serverSide.Close() }()
				served <- tls.Server(serverSide, tlsconf.Server(cert)).HandshakeContext(t.Context())
			}()
			client := tls.Client(clientSide, &tls.Config{ //nolint:gosec // G402: bài này cố ý chào bản TLS cũ
				RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS10, MaxVersion: tt.max,
			})
			err := client.HandshakeContext(t.Context())
			if (err == nil) != tt.ok {
				t.Errorf("bắt tay = %v, muốn được: %v", err, tt.ok)
			}
			_ = clientSide.Close() // cho phía server, đang chờ ghi vé phiên hay cảnh báo, thoát ra
			<-served               //nolint:errcheck // phía server có thể hỏng khi ghi vé phiên vào ống đã đóng; bài xét phía client
		})
	}
}
