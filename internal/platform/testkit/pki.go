package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// PKI là một CA tạm trong t.TempDir() để test mTLS không cần `make lab-certs`: mỗi test có
// CA riêng, khoá không rời thư mục tạm. Dùng được cả trong unit test (không cần lab).
type PKI struct {
	// CAFile là chứng chỉ CA dạng PEM, dùng làm ingest.client_ca hay RootCAs của client.
	CAFile string
	dir    string
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
}

// Pair là một chứng chỉ đã cấp và khoá của nó.
type Pair struct {
	CertFile string
	KeyFile  string
	// Fingerprint là SHA-256 của chứng chỉ (DER), hex chữ thường, như `make lab-certs` in ra.
	Fingerprint string
}

// NewPKI tạo CA mới.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	dir := t.TempDir()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{Organization: []string{"siem-go test"}, CommonName: "test ingest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("testkit.NewPKI: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("testkit.NewPKI: %v", err)
	}
	p := &PKI{dir: dir, cert: cert, key: key, CAFile: filepath.Join(dir, "ca.crt")}
	writePEM(t, p.CAFile, "CERTIFICATE", der)
	return p
}

// Server cấp chứng chỉ máy chủ cho 127.0.0.1 và localhost, dùng được từ một giờ trước tới một ngày sau.
func (p *PKI) Server(t testing.TB) Pair {
	t.Helper()
	return p.ServerValid(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

// ServerValid như Server với hạn dùng cho trước, để thử chứng chỉ đã hết hạn hay sắp hết. Gọi lần nữa trên cùng PKI
// là ghi đè hai tệp cũ, như người vận hành chép chứng chỉ mới vào đúng chỗ.
func (p *PKI) ServerValid(t testing.TB, notBefore, notAfter time.Time) Pair {
	t.Helper()
	return p.issue(t, "server", &x509.Certificate{
		Subject:     pkix.Name{CommonName: "ingest.test"},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
	})
}

// Client cấp chứng chỉ client tên name, hết hạn lúc notAfter (đặt trong quá khứ để thử
// chứng chỉ hết hạn).
func (p *PKI) Client(t testing.TB, name string, notAfter time.Time) Pair {
	t.Helper()
	return p.issue(t, name, &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:   notAfter.Add(-48 * time.Hour),
		NotAfter:    notAfter,
	})
}

// issue ký tmpl bằng CA với khoá mới và ghi cặp <name>.crt, <name>.key vào thư mục của PKI.
func (p *PKI) issue(t testing.TB, name string, tmpl *x509.Certificate) Pair {
	t.Helper()
	key := newKey(t)
	tmpl.SerialNumber = serial(t)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatalf("testkit.PKI cấp %s: %v", name, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("testkit.PKI khoá %s: %v", name, err)
	}
	pair := Pair{CertFile: filepath.Join(p.dir, name+".crt"), KeyFile: filepath.Join(p.dir, name+".key")}
	writePEM(t, pair.CertFile, "CERTIFICATE", der)
	writePEM(t, pair.KeyFile, "PRIVATE KEY", keyDER)
	sum := sha256.Sum256(der)
	pair.Fingerprint = hex.EncodeToString(sum[:])
	return pair
}

// newKey sinh khoá P-256.
func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("testkit.PKI tạo khoá: %v", err)
	}
	return key
}

// serial sinh số serial ngẫu nhiên 64 bit cho một chứng chỉ.
func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatalf("testkit.PKI số serial: %v", err)
	}
	return n
}

// writePEM ghi một khối PEM vào tệp chỉ chủ sở hữu đọc được; tệp đã có thì giữ quyền của nó.
func writePEM(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatalf("testkit.PKI ghi %s: %v", path, err)
	}
}
