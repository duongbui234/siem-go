// Package errclass trả lời một câu hỏi cho mọi nơi phải quyết định thử lại, bỏ qua hay dừng:
// lỗi này thuộc nhóm nào (quy-tac-code mục 3, LLD 06-12 mục 3). Phân loại theo kiểu lỗi, không
// bao giờ theo chuỗi thông điệp, vì thông điệp đổi theo phiên bản thư viện và máy chủ.
package errclass

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Class là nhóm lỗi, quyết định hành vi của nơi gọi. Giá trị 0 nghĩa là không có lỗi.
// Thứ tự tăng dần theo mức nặng: errors.Join lấy nhóm nặng nhất.
type Class int

const (
	// Transient là lỗi tự hết: giữ dữ liệu, không tiến offset hay watermark, thử lại có backoff.
	Transient Class = iota + 1
	// Data là lỗi do chính bản ghi: cùng byte sẽ lỗi y hệt; xử lý riêng bản ghi đó rồi đi tiếp.
	Data
	// Bug là mọi lỗi không nhận ra. Dừng đơn vị việc, không tự bỏ qua.
	Bug
)

// String trả tên nhóm, dùng trong log.
func (c Class) String() string {
	switch c {
	case Transient:
		return "transient"
	case Data:
		return "data"
	case Bug:
		return "bug"
	default:
		return "none"
	}
}

// Classifier do kiểu lỗi của gói khác triển khai để tự khai nhóm. Gói platform không được import
// clickhouse-go (F-02), nên chquery.Error phân loại mã của ClickHouse rồi báo qua đây.
type Classifier interface {
	error
	Class() Class
}

// Of trả nhóm của err; nil trả 0. Lỗi không nhận ra là Bug, không phải Transient: thử lại vô hạn
// một lỗi lập trình sẽ che mất lỗi đó.
func Of(err error) Class {
	if err == nil {
		return 0
	}
	// errors.As chỉ tìm lỗi khớp đầu tiên của cây, nên errors.Join phải được xét từng nhánh.
	if j, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // cần đúng lớp ngoài cùng, không phải lớp bọc bên trong
		var worst Class
		for _, e := range j.Unwrap() {
			worst = max(worst, Of(e))
		}
		return worst
	}
	if c, ok := own(err); ok {
		return c
	}
	if inner := errors.Unwrap(err); inner != nil {
		return Of(inner)
	}
	return Bug
}

// own phân loại đúng err, không nhìn vào lỗi nó bọc; ok = false khi không nhận ra.
func own(err error) (c Class, ok bool) {
	switch e := err.(type) { //nolint:errorlint // Of tự đi từng lớp bọc, ở đây chỉ xét một lớp
	case Classifier:
		if e.Class() == 0 {
			return Bug, true // kiểu có khai mà không biết nhóm: coi như không nhận ra
		}
		return e.Class(), true
	case *pgconn.PgError:
		return sqlState(e.Code), true
	case *kerr.Error:
		if e.Retriable {
			return Transient, true
		}
		return Bug, true
	case syscall.Errno:
		// Xét trước net.Error: Errno có đủ phương thức Timeout và Temporary nên cũng khớp
		// net.Error, và ENOENT sẽ thành Transient.
		return errno(e), true
	case net.Error:
		return Transient, true
	}
	if slices.Contains(transient, err) {
		return Transient, true
	}
	return 0, false
}

// transient là các lỗi cố định của thư viện không có kiểu riêng. Là slice, không phải map: tra
// map bằng một lỗi không so sánh được (kiểu slice) sẽ panic.
var transient = []error{
	context.DeadlineExceeded,
	os.ErrDeadlineExceeded,
	net.ErrClosed,
	io.EOF,
	io.ErrUnexpectedEOF,
	kgo.ErrRecordTimeout,
	kgo.ErrRecordRetries,
}

// sqlState phân loại theo lớp SQLSTATE (hai ký tự đầu, phụ lục A của tài liệu PostgreSQL).
func sqlState(code string) Class {
	if len(code) != 5 {
		return Bug
	}
	switch code[:2] {
	case "08", // mất kết nối
		"40", // xung đột giao dịch, deadlock
		"53", // cạn tài nguyên
		"57", // máy chủ đang tắt, truy vấn bị huỷ
		"58": // lỗi hệ thống ngoài PostgreSQL
		return Transient
	case "22", // giá trị sai
		"54": // vượt giới hạn của máy chủ
		return Data
	default:
		return Bug
	}
}

func errno(e syscall.Errno) Class {
	switch e { //nolint:exhaustive // tập lỗi mạng; mã còn lại là lỗi hệ điều hành không tự hết
	case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE,
		syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH:
		return Transient
	default:
		return Bug
	}
}
