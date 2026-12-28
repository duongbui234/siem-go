package tlsconf_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// Seam: deploy/single/setup.sh và scripts/certs.sh chạy thật bằng bash và openssl, rồi crypto/x509 đọc kết quả. Đây là
// đúng CA mà một bản cài một máy có, không phải một CA dựng riêng cho bài.

// repoRoot là gốc cây mã tính từ thư mục của gói này.
const repoRoot = "../../.."

// shell chạy một đoạn bash với set -euo pipefail và umask 077 như người gọi certs.sh phải đặt, args thành $1, $2…;
// thất bại thì dừng bài và in cả stdout lẫn stderr. Dùng để dựng bản cài và cấp chứng chỉ thử.
func shell(t *testing.T, script string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{"-c", "set -euo pipefail; umask 077; " + script, "bash"}, args...)...) //nolint:gosec // G204: đoạn bash viết trong bài
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash %q %v: %v\n%s", script, args, err, out)
	}
}

// readCert đọc khối PEM đầu tiên của tệp và phân tích nó thành chứng chỉ; dừng bài khi không đọc được.
func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: không có khối PEM", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return cert
}

// TestCA_CannotSignOtherNames giữ T-64: kẻ lấy được khoá CA của bản cài vẫn không làm giả được trang nào khác, vì CA chỉ
// ký được cho đúng các tên và IP của bản cài. Mỗi dòng cấp một chứng chỉ bằng khoá CA thật rồi hỏi crypto/x509.
func TestCA_CannotSignOtherNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	shell(t, `"$1" --name may-siem.lan --ip 192.168.1.10 "$2"`, repoRoot+"/deploy/single/setup.sh", dir)
	certs := filepath.Join(dir, "certs")
	ca := readCert(t, filepath.Join(certs, "public", "ca.crt"))
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	if !ca.PermittedDNSDomainsCritical {
		t.Error("giới hạn tên của CA không đánh dấu critical: bên kiểm không hiểu nó được phép bỏ qua")
	}
	for _, name := range []string{"localhost", "may-siem.lan"} {
		if !slices.Contains(ca.PermittedDNSDomains, name) {
			t.Errorf("CA không cho phép tên %q: %v", name, ca.PermittedDNSDomains)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "192.168.1.10"} {
		if !slices.ContainsFunc(ca.PermittedIPRanges, func(n *net.IPNet) bool {
			ones, bits := n.Mask.Size()
			return ones == bits && n.IP.Equal(net.ParseIP(ip))
		}) {
			t.Errorf("CA không giới hạn đúng một địa chỉ %s: %v", ip, ca.PermittedIPRanges)
		}
	}

	// Chứng chỉ mà chính setup.sh cấp phải dùng được cho mọi tên đã khai.
	leaf := readCert(t, filepath.Join(certs, "public", "ingest.crt"))
	for _, name := range []string{"localhost", "127.0.0.1", "::1", "may-siem.lan", "192.168.1.10"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Errorf("chứng chỉ của bản cài không dùng được cho %s: %v", name, err)
		}
	}

	const server, client = "serverAuth", "clientAuth"
	for _, tt := range []struct {
		name string
		eku  string
		san  string
		ok   bool
	}{
		{name: "tên lạ", eku: server, san: "DNS:evil.example"},
		{name: "IP lạ", eku: server, san: "IP:10.9.9.9"},
		{name: "IPv6 lạ", eku: server, san: "IP:fd00::9"},
		{name: "một tên đúng kèm một tên lạ", eku: server, san: "DNS:may-siem.lan,DNS:evil.example"},
		{name: "tên đã khai", eku: server, san: "DNS:may-siem.lan", ok: true},
		{name: "IP đã khai", eku: server, san: "IP:192.168.1.10", ok: true},
		// Giới hạn tên cho cả tên miền con: khai may-siem.lan là cho luôn x.may-siem.lan.
		{name: "tên con của tên đã khai", eku: server, san: "DNS:x.may-siem.lan", ok: true},
		// Chứng chỉ client của syslog TLS chỉ có CN, mà Go không xét giới hạn tên trên CN (LLD 10 mục 3.3).
		{name: "chứng chỉ client chỉ có CN", eku: client, ok: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Cấp vào thư mục riêng, bằng một bản CA chép ra: openssl ghi tệp số serial cạnh khoá CA, hai lượt cùng lúc
			// sẽ giẫm nhau.
			work := t.TempDir()
			shell(t, `cp "$1/public/ca.crt" "$1/ca.key" "$2/"; . "$3"; certs_issue "$2" "$2/x" "/CN=web-01.lan" "$4" "$5"`,
				certs, work, repoRoot+"/scripts/certs.sh", tt.eku, tt.san)
			usage := x509.ExtKeyUsageServerAuth
			if tt.eku == client {
				usage = x509.ExtKeyUsageClientAuth
			}
			_, err := readCert(t, filepath.Join(work, "x.crt")).Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
			var invalid x509.CertificateInvalidError
			switch {
			case tt.ok && err != nil:
				t.Errorf("Verify: %v", err)
			case !tt.ok && (!errors.As(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName):
				t.Errorf("Verify = %v, muốn bị từ chối vì CA không được ký tên đó", err)
			}
		})
	}
}

// TestSetup_LeafRenewal giữ đường gia hạn mà hướng dẫn nói: xoá certs/ingest.crt rồi chạy lại setup.sh là có chứng
// chỉ mới, ký bằng CA cũ, nằm trong certs/public để container thấy. certs/ingest.crt giờ là liên kết, nên một bước
// "nối lại liên kết" đặt sai chỗ sẽ lặng lẽ trả bản cũ. CA thì ngược lại: mất liên kết certs/ca.crt không được làm
// ra CA khác.
func TestSetup_LeafRenewal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	setup := repoRoot + "/deploy/single/setup.sh"
	shell(t, `"$1" "$2"`, setup, dir)
	certs := filepath.Join(dir, "certs")
	ca := readCert(t, filepath.Join(certs, "public", "ca.crt"))
	first := readCert(t, filepath.Join(certs, "public", "ingest.crt"))

	shell(t, `rm "$2/certs/ingest.crt" "$2/certs/ca.crt"; "$1" "$2"`, setup, dir)

	renewed := readCert(t, filepath.Join(certs, "public", "ingest.crt"))
	if renewed.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Error("xoá certs/ingest.crt rồi chạy lại mà chứng chỉ vẫn là bản cũ")
	}
	if !readCert(t, filepath.Join(certs, "public", "ca.crt")).Equal(ca) {
		t.Fatal("mất liên kết certs/ca.crt làm sinh ra CA khác")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := renewed.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost"}); err != nil {
		t.Errorf("chứng chỉ mới: %v", err)
	}
	// Đường cũ (certs/…) phải trỏ đúng bản mới: lệnh của người vận hành và compose.yaml bản cũ đọc ở đó.
	for _, name := range []string{"ca.crt", "ingest.crt"} {
		if got, want := readCert(t, filepath.Join(certs, name)), readCert(t, filepath.Join(certs, "public", name)); !got.Equal(want) {
			t.Errorf("certs/%s không trỏ vào bản trong public", name)
		}
	}
}
