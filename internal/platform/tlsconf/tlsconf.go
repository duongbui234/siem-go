// Package tlsconf là một chỗ cho TLS phía máy chủ của mọi cổng nhận từ mạng: web và REST của api, cửa HTTP và cửa
// syslog của ingest (LLD 10 mục 3.3, 3.4). Gom về đây để ba cổng cùng mức TLS tối thiểu, cùng bộ mã và cùng cách đọc
// khoá; gói khác không tự dựng tls.Config phía máy chủ.
package tlsconf

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// LoadKeyPair đọc cặp chứng chỉ và khoá PEM của một cổng. Khoá mà nhóm hay người khác trên máy đọc được thì từ chối
// (T-21): kẻ đọc được khoá giả làm siem-go với mọi máy đã tin CA, và không có gì trong log cho thấy. Quyền 0600 hay
// 0400 đều được; 0400 là quyền của tệp bí mật Compose.
//
// Lỗi nêu đúng tệp hỏng và, với lỗi quyền, nói cách sửa, vì người đọc nó là người đang đứng trước một siem-go không
// khởi động được. Kết quả có sẵn Leaf để đọc hạn và tên mà không phân tích lại. Chặn theo tốc độ đĩa.
func LoadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	info, err := os.Stat(keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("private key: %w", explain(err))
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return tls.Certificate{}, fmt.Errorf("private key %s has mode %#o, so other accounts can read it; run chmod 600 on it", keyFile, mode)
	}
	certPEM, err := os.ReadFile(certFile) //nolint:gosec // G304: đường dẫn do người vận hành khai trong cấu hình
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate: %w", explain(err))
	}
	keyPEM, err := os.ReadFile(keyFile) //nolint:gosec // G304: như trên
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("private key: %w", explain(err))
	}
	// Lỗi của X509KeyPair không mang nội dung khoá, chỉ nói PEM hỏng hay khoá không khớp.
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate %s and private key %s: %w", certFile, keyFile, err)
	}
	return cert, nil
}

// explain thêm vào lỗi quyền đọc tài khoản đang chạy: trong container uid không phải của người gõ lệnh, và thiếu chi
// tiết đó thì người ta nhìn thấy tệp "đọc được" mà không hiểu vì sao bị từ chối. Lỗi khác giữ nguyên.
func explain(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w (this process runs as uid %d; give that account read access)", err, os.Getuid())
	}
	return err
}

// Server là cấu hình TLS chung của mọi cổng: TLS 1.2 trở lên và bộ mã "intermediate" của Mozilla. Cửa syslog dùng thẳng
// và thêm chứng chỉ client; cổng HTTP dùng HTTP. Mỗi lần gọi trả một giá trị mới, nên người gọi được sửa tiếp.
func Server(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// Chỉ áp cho TLS 1.2; bộ mã TLS 1.3 của Go đều thuộc danh sách intermediate.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

// HTTP là Server cho một cổng HTTP (web, REST, cửa nhận log): chỉ chào HTTP/1.1. Cửa nhận tính hạn đọc và trần kết
// nối cho một yêu cầu trên một kết nối, còn api đặt hạn ghi cho từng luồng tiến độ; HTTP/2 ghép nhiều yêu cầu trên một
// kết nối làm cả hai cách tính sai. Cửa syslog không dùng hàm này: client có chào giao thức khác thì bắt tay hỏng.
func HTTP(cert tls.Certificate) *tls.Config {
	c := Server(cert)
	c.NextProtos = []string{"http/1.1"}
	return c
}
