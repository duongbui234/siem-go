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
