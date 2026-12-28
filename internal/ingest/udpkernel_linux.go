//go:build linux && (amd64 || arm64)

package ingest

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// Hai lời hỏi nhân mà thư viện chuẩn không có sẵn: số gói socket đã bỏ và cỡ thật của bộ đệm nhận.
const (
	// soMeminfo là SO_MEMINFO (include/uapi/asm-generic/socket.h, từ Linux 4.6); package syscall không khai nó.
	soMeminfo = 0x37
	// skMeminfoVars là số phần tử của mảng SO_MEMINFO trả, skMeminfoDrops là chỉ số của số gói bỏ (SK_MEMINFO_DROPS,
	// include/uapi/linux/sock_diag.h).
	skMeminfoVars  = 9
	skMeminfoDrops = 8
)

// socketDrops trả hàm đọc số gói nhân đã bỏ trên socket conn từ lúc mở (uint32, quay vòng). Đó là đúng bộ đếm của socket
// này, không phải số chung của máy như /proc/net/snmp. Hàm trả về lỗi trên nhân quá cũ.
//
// Dùng syscall trực tiếp vì GetsockoptString của thư viện chuẩn cắt kết quả ở byte 0; golang.org/x/sys có hàm trả cả
// mảng nhưng không có gì nữa mà ta cần.
func socketDrops(conn *net.UDPConn) func() (uint32, error) {
	return func() (uint32, error) {
		var vals [skMeminfoVars]uint32
		size := uint32(unsafe.Sizeof(vals))
		err := control(conn, func(fd int) error {
			_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(syscall.SOL_SOCKET), soMeminfo,
				uintptr(unsafe.Pointer(&vals[0])), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // G103: getsockopt cần con trỏ; vals và size sống suốt lời gọi
			if errno != 0 {
				return errno
			}
			return nil
		})
		if err != nil {
			return 0, fmt.Errorf("getsockopt SO_MEMINFO: %w", err)
		}
		if size < (skMeminfoDrops+1)*4 {
			return 0, fmt.Errorf("getsockopt SO_MEMINFO returned %d bytes: %w", size, errors.ErrUnsupported)
		}
		return vals[skMeminfoDrops], nil
	}
}

// receiveBuffer trả cỡ bộ đệm nhận nhân đang dành cho conn (SO_RCVBUF). Nhân nhân đôi số đã xin để tính cả phần quản lý
// của nó, nên xin 8 MiB và đủ quyền thì đọc ra 8 MiB khi rmem_max là 4 MiB.
func receiveBuffer(conn *net.UDPConn) (n int, err error) {
	err = control(conn, func(fd int) error {
		n, err = syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("getsockopt SO_RCVBUF: %w", err)
	}
	return n, nil
}

// control chạy fn trên file descriptor của conn, giữ descriptor sống trong lúc đó. Trả lỗi của fn, hay lỗi khi socket đã
// đóng.
func control(conn *net.UDPConn, fn func(fd int) error) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err := rc.Control(func(fd uintptr) { inner = fn(int(fd)) }); err != nil { //nolint:gosec // G115: descriptor nhỏ
		return err
	}
	return inner
}
