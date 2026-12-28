//go:build !(linux && (amd64 || arm64))

package ingest

import (
	"errors"
	"net"
)

// Ngoài Linux amd64/arm64 không đọc được hai số này. siem-go chỉ chạy thật trên Linux; tệp này để phần còn lại vẫn biên
// dịch được, và cửa UDP cảnh báo lúc mở thay vì báo số sai.

// socketDrops trả hàm luôn báo không hỗ trợ.
func socketDrops(*net.UDPConn) func() (uint32, error) {
	return func() (uint32, error) { return 0, errors.ErrUnsupported }
}

// receiveBuffer luôn báo không hỗ trợ.
func receiveBuffer(*net.UDPConn) (int, error) { return 0, errors.ErrUnsupported }
