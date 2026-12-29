package installer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// signOther ký một chứng chỉ máy chủ cho một tên hay địa chỉ bằng khoá CA của bản cài, như kẻ lấy được khoá đó.
func signOther(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// trusted kiểm cert cho tên name, chỉ tin CA của bản cài: đúng việc một trình duyệt hay collector làm.
func trusted(ca, cert *x509.Certificate, name string) error {
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// TestPKI_NameConstraints_T64: chứng chỉ của bản cài kiểm được cho đúng các tên đã khai; chứng chỉ cho tên khác, ký
// bằng chính khoá CA đó, bị bên kiểm từ chối. CA không ký được CA con.
func TestPKI_NameConstraints_T64(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	o := testOptions(dir)
	o.Names, o.IPs = []string{"siem.nha.lan"}, []string{"192.168.1.10"}
	if out, err := attempt(t, o, goodMachine(), goodDocker(), nil); !errors.Is(err, errRestNotBuilt) {
		t.Fatalf("%v\n%s", err, out)
	}
	ca, err := readCert(filepath.Join(dir, caCertFile))
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := readKey(filepath.Join(dir, caKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := readCert(filepath.Join(dir, leafFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, leafFile), filepath.Join(dir, leafKeyFile)); err != nil {
		t.Fatalf("chứng chỉ và khoá không thành cặp: %v", err)
	}
	if !ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || !ca.PermittedDNSDomainsCritical {
		t.Errorf("CA: IsCA=%v pathlen0=%v keyUsage=%v critical=%v", ca.IsCA, ca.MaxPathLenZero, ca.KeyUsage, ca.PermittedDNSDomainsCritical)
	}
	if got := ca.NotAfter.Sub(ca.NotBefore); got > caLifetime+clockSkew || got < caLifetime {
		t.Errorf("CA sống %v", got)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got > leafLifetime+clockSkew || leaf.NotAfter.After(ca.NotAfter) {
		t.Errorf("chứng chỉ máy chủ sống %v, hạn %v, CA hết %v", got, leaf.NotAfter, ca.NotAfter)
	}
	for _, name := range []string{"localhost", "127.0.0.1", "::1", "may-thu", "siem.nha.lan", "192.168.1.10"} {
		if err := trusted(ca, leaf, name); err != nil {
			t.Errorf("chứng chỉ máy chủ không dùng được cho %s: %v", name, err)
		}
		if err := trusted(ca, signOther(t, ca, caKey, name), name); err != nil {
			t.Errorf("CA không ký được cho tên đã khai %s: %v", name, err)
		}
	}
	for _, name := range []string{"ngan-hang.example", "nha.lan", "192.168.1.11", "8.8.8.8"} {
		err := trusted(ca, signOther(t, ca, caKey, name), name)
		if _, ok := errors.AsType[x509.CertificateInvalidError](err); !ok {
			t.Errorf("chứng chỉ cho %s: lỗi %v, muốn bị giới hạn tên chặn", name, err)
		}
	}
}

// TestPKI_MachineName: tên máy không hợp lệ cho chứng chỉ thì bỏ qua và nói ra, không dừng việc cài.
func TestPKI_MachineName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	m := goodMachine()
	m.hostname = "may_co_gach_duoi"
	out, err := attempt(t, testOptions(dir), m, goodDocker(), nil)
	if !errors.Is(err, errRestNotBuilt) || !strings.Contains(out, "may_co_gach_duoi") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := strings.Fields(readFile(t, dir, namesFile)); !slices.Equal(got, []string{"localhost", "127.0.0.1", "::1"}) {
		t.Errorf("tên trong CA: %v", got)
	}
}

// TestPKI_Reissue: thiếu chứng chỉ máy chủ thì cấp lại bằng khoá cũ, CA giữ nguyên; cất khoá CA đi thì bản cài vẫn
// chạy lại được cho tới khi phải cấp chứng chỉ.
func TestPKI_Reissue(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	installOnce(t, dir)
	ca, key := readFile(t, dir, caCertFile), readFile(t, dir, leafKeyFile)
	remove := func(rel string) {
		t.Helper()
		if err := os.Remove(filepath.Join(dir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	remove(leafFile)
	installOnce(t, dir)
	if readFile(t, dir, caCertFile) != ca || readFile(t, dir, leafKeyFile) != key {
		t.Error("cấp lại chứng chỉ máy chủ đã đổi CA hay khoá")
	}
	remove(caKeyFile)
	installOnce(t, dir)
	remove(leafFile)
	out, err := run(t, testOptions(dir), goodMachine(), goodDocker())
	if err == nil || !strings.Contains(err.Error(), "put the CA key back") {
		t.Errorf("lỗi = %v\n%s", err, out)
	}
}
