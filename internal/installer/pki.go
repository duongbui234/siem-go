package installer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// CA riêng và chứng chỉ của bản cài (LLD 11b mục 3.8), cùng thiết kế với scripts/certs.sh mà bản cài bằng script
// dùng: CA bị giới hạn tên và địa chỉ (T-64), một chứng chỉ lá cho cả ba cổng. Viết bằng Go để máy người cài không
// cần openssl; tệp sinh ra vẫn là PEM mà openssl đọc được.

const (
	caLifetime   = 825 * 24 * time.Hour
	leafLifetime = 365 * 24 * time.Hour
	// clockSkew lùi thời điểm bắt đầu hiệu lực, để một máy gửi log chạy đồng hồ chậm vài phút vẫn tin chứng chỉ mới.
	clockSkew = 5 * time.Minute
)

// Đường dẫn các tệp chứng chỉ, tính từ thư mục cài.
const (
	namesFile   = "certs/names"
	caKeyFile   = "certs/ca.key"
	caCertFile  = "certs/public/ca.crt"
	leafKeyFile = "certs/ingest.key"
	leafFile    = "certs/public/ingest.crt"
)

// caNames trả mọi tên và địa chỉ CA được ký. Lần đầu: loopback, tên máy, và các -name, -ip; ghi vào certs/names. Lần
// sau đọc lại tệp đó, vì giới hạn của một CA đã ký không đổi được.
func (in *Installer) caNames() ([]string, error) {
	data, err := os.ReadFile(filepath.Join(in.dir, namesFile)) //nolint:gosec // G304: tệp của chính bản cài
	var names []string
	switch {
	case err == nil:
		names = strings.Fields(string(data))
	case errors.Is(err, fs.ErrNotExist):
		names = []string{"localhost", "127.0.0.1", "::1"}
		machine, err := in.machine.Hostname()
		switch {
		case err != nil:
			in.say("  chú ý  không đọc được tên máy (" + err.Error() + "); khai tên bằng -name nếu máy khác cần gọi tới")
		case !validHostName(machine):
			in.say(fmt.Sprintf("  chú ý  tên máy %q không hợp lệ cho chứng chỉ, bỏ qua; dùng -name", machine))
		default:
			names = append(names, machine)
		}
		names = append(append(names, in.set.names...), in.set.ips...)
		seen := map[string]bool{}
		names = slices.DeleteFunc(names, func(n string) bool {
			k := strings.ToLower(n)
			dup := seen[k]
			seen[k] = true
			return dup
		})
	default:
		return nil, err
	}
	for _, asked := range append(slices.Clone(in.set.names), in.set.ips...) {
		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, asked) }) {
			return nil, fmt.Errorf("the CA in %s cannot sign for %q; a new name needs a new CA", filepath.Join(in.dir, "certs"), asked)
		}
	}
	return names, in.write(namesFile, []byte(strings.Join(names, "\n")+"\n"), 0o644)
}

// splitNames chia danh sách thành tên máy và địa chỉ IP, đúng hai loại mà chứng chỉ phân biệt. Mục không phải cả hai
// là lỗi: tệp names bị sửa tay.
func splitNames(names []string) (dns []string, ips []netip.Addr, err error) {
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil && a.Zone() == "" {
			ips = append(ips, a.Unmap())
		} else if validHostName(n) {
			dns = append(dns, n)
		} else {
			return nil, nil, fmt.Errorf("certificate names: %q is neither a host name nor an IP address", n)
		}
	}
	return dns, ips, nil
}

// caTemplate soạn chứng chỉ CA: chỉ ký được chứng chỉ (không ký được CA con), và chỉ cho đúng các tên và địa chỉ
// trong names. Giới hạn là critical để bên kiểm không hiểu nó thì từ chối. Đòi ít nhất một tên và một địa chỉ: chỉ
// giới hạn tên thì mọi IP vẫn ký được, và ngược lại (T-64). id phân biệt hai CA khi thay CA.
func caTemplate(names []string, id string, now time.Time) (*x509.Certificate, error) {
	dns, ips, err := splitNames(names)
	if err != nil {
		return nil, err
	}
	if len(dns) == 0 || len(ips) == 0 {
		return nil, fmt.Errorf("a CA needs at least one host name and one IP address to constrain, got %q", names)
	}
	ranges := make([]*net.IPNet, len(ips))
	for i, a := range ips {
		ranges[i] = &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
	}
	return &x509.Certificate{
		Subject:                     pkix.Name{Organization: []string{"siem-go"}, CommonName: "siem-go CA " + id},
		NotBefore:                   now.Add(-clockSkew),
		NotAfter:                    now.Add(caLifetime),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         dns,
		PermittedIPRanges:           ranges,
	}, nil
}

// leafTemplate soạn chứng chỉ máy chủ cho các tên trong names, sống một năm nhưng không quá CA: chứng chỉ sống lâu
// hơn CA thì tới ngày CA hết hạn mọi nguồn bị từ chối mà hạn của chứng chỉ lá không báo trước.
func leafTemplate(names []string, ca *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	dns, addrs, err := splitNames(names)
	if err != nil {
		return nil, err
	}
	end := now.Add(leafLifetime)
	if end.After(ca.NotAfter) {
		end = ca.NotAfter
	}
	if !end.After(now.Add(24 * time.Hour)) {
		return nil, fmt.Errorf("the CA expires on %s; a new CA is needed", ca.NotAfter.Format(time.DateOnly))
	}
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.AsSlice()
	}
	return &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{"siem-go"}, CommonName: "ingest"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              end,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dns,
		IPAddresses:           ips,
	}, nil
}

// signCert ký template bằng khoá của issuer và trả PEM. issuer == template là chứng chỉ tự ký của CA. Số sê-ri để
// thư viện sinh ngẫu nhiên.
func signCert(template, issuer *x509.Certificate, subject *ecdsa.PublicKey, key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, subject, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// parsePEM lấy khối PEM đầu tiên đúng loại kind.
func parsePEM(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp chứng chỉ của chính bản cài
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != kind {
		return nil, fmt.Errorf("%s: not a PEM %s", path, kind)
	}
	return block.Bytes, nil
}

// readCert đọc một chứng chỉ PEM.
func readCert(path string) (*x509.Certificate, error) {
	der, err := parsePEM(path, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert, nil
}

// readKey đọc một khoá ECDSA dạng "EC PRIVATE KEY", đúng dạng openssl ecparam ghi.
func readKey(path string) (*ecdsa.PrivateKey, error) {
	der, err := parsePEM(path, "EC PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// loadOrCreateKey đọc khoá ở rel, hay sinh khoá P-256 mới và ghi nó 0600. Khoá có mà chứng chỉ chưa thì lần chạy sau
// ký tiếp bằng đúng khoá đó.
func (in *Installer) loadOrCreateKey(rel string) (*ecdsa.PrivateKey, error) {
	path := filepath.Join(in.dir, rel)
	key, err := readKey(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, in.write(rel, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

// ensureCA trả chứng chỉ CA của bản cài, tạo nó khi chưa có. Có ca.crt mà không có ca.key thì vẫn được: cất khoá CA
// đi chỗ khác là việc nên làm.
func (in *Installer) ensureCA(names []string) (*x509.Certificate, error) {
	path := filepath.Join(in.dir, caCertFile)
	cert, err := readCert(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return cert, err
	}
	key, err := in.loadOrCreateKey(caKeyFile)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 4)
	_, _ = rand.Read(id) // không bao giờ trả lỗi
	template, err := caTemplate(names, hex.EncodeToString(id), time.Now())
	if err != nil {
		return nil, err
	}
	data, err := signCert(template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := in.write(caCertFile, data, 0o644); err != nil {
		return nil, err
	}
	in.say("  đã tạo CA, chỉ ký được cho: " + strings.Join(names, ", "))
	return readCert(path)
}

// leafUsable báo chứng chỉ lá và khoá đang có còn khớp nhau và khớp CA. Hỏng hay thiếu một trong hai thì cấp lại.
func (in *Installer) leafUsable(ca *x509.Certificate) bool {
	cert, err := readCert(filepath.Join(in.dir, leafFile))
	if err != nil {
		return false
	}
	key, err := readKey(filepath.Join(in.dir, leafKeyFile))
	if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
		return false
	}
	return bytes.Equal(cert.RawIssuer, ca.RawSubject) && cert.CheckSignatureFrom(ca) == nil
}

// makeCerts tạo CA và chứng chỉ máy chủ còn thiếu. Cái đang có và còn dùng được thì giữ nguyên.
func (in *Installer) makeCerts() error {
	names, err := in.caNames()
	if err != nil {
		return err
	}
	ca, err := in.ensureCA(names)
	if err != nil {
		return err
	}
	if in.leafUsable(ca) {
		return nil
	}
	caKey, err := readKey(filepath.Join(in.dir, caKeyFile))
	if err != nil {
		return fmt.Errorf("issue the server certificate: %w (put the CA key back and run again)", err)
	}
	if !caKey.PublicKey.Equal(ca.PublicKey) {
		return fmt.Errorf("%s does not belong to %s", caKeyFile, caCertFile)
	}
	key, err := in.loadOrCreateKey(leafKeyFile)
	if err != nil {
		return err
	}
	template, err := leafTemplate(names, ca, time.Now())
	if err != nil {
		return err
	}
	data, err := signCert(template, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := in.write(leafFile, data, 0o644); err != nil {
		return err
	}
	in.say("  đã cấp chứng chỉ máy chủ, hạn tới " + template.NotAfter.Format(time.DateOnly))
	return nil
}
