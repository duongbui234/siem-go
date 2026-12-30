package chquery

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/ClickHouse/ch-go/proto"
	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/column"
	chproto "github.com/ClickHouse/clickhouse-go/v2/lib/proto"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
)

// serverClass xếp mã lỗi của ClickHouse, của cả ghi lẫn đọc, vào nhóm. Mã không có ở đây là Bug, tức
// target dừng; Transient thì giữ việc và thử lại (LLD 02 mục 3.9, LLD 04 mục 3.2).
var serverClass = map[proto.Error]errclass.Class{
	// Giá trị của một dòng: thử lại vô ích, phải tìm và tách dòng đó ra.
	proto.ErrCannotParseText:                  errclass.Data,
	proto.ErrCannotParseInputAssertionFailed:  errclass.Data,
	proto.ErrCannotParseDate:                  errclass.Data,
	proto.ErrCannotParseDatetime:              errclass.Data,
	proto.ErrArgumentOutOfBound:               errclass.Data,
	proto.ErrCannotConvertType:                errclass.Data,
	proto.ErrCannotParseNumber:                errclass.Data,
	proto.ErrIncorrectData:                    errclass.Data,
	proto.ErrTooLargeArraySize:                errclass.Data,
	proto.ErrTooLargeStringSize:               errclass.Data,
	proto.ErrValueIsOutOfRangeOfDataType:      errclass.Data,
	proto.ErrCannotInsertNullInOrdinaryColumn: errclass.Data,
	proto.ErrCannotParseUUID:                  errclass.Data,
	proto.ErrCannotParseDomainValueFromString: errclass.Data,
	proto.ErrCannotParseBool:                  errclass.Data,
	proto.ErrViolatedConstraint:               errclass.Data,
	proto.ErrCannotParseIpv4:                  errclass.Data,
	proto.ErrCannotParseIpv6:                  errclass.Data,
	proto.ErrUnknownElementOfEnum:             errclass.Data,

	// Sai mật khẩu hay mất quyền là chuyện của vận hành, sửa ở máy chủ: dừng tiến trình chỉ thêm một
	// thứ phải khởi động lại. Giữ lô, thử lại, và metric theo tên mã kêu cho người trực.
	proto.ErrAuthenticationFailed: errclass.Transient,
	proto.ErrAccessDenied:         errclass.Transient,

	// Máy chủ hoặc đường mạng đang yếu: giữ lô, thử lại.
	proto.ErrUnexpectedEndOfFile:        errclass.Transient,
	proto.ErrAttemptToReadAfterEOF:      errclass.Transient,
	proto.ErrCannotReadAllData:          errclass.Transient,
	proto.ErrCannotReadFromSocket:       errclass.Transient,
	proto.ErrCannotWriteToSocket:        errclass.Transient,
	proto.ErrTimeoutExceeded:            errclass.Transient,
	proto.ErrCannotAllocateMemory:       errclass.Transient,
	proto.ErrDNSError:                   errclass.Transient,
	proto.ErrTooManySimultaneousQueries: errclass.Transient,
	proto.ErrNoFreeConnection:           errclass.Transient,
	proto.ErrSocketTimeout:              errclass.Transient,
	proto.ErrNetworkError:               errclass.Transient,
	proto.ErrNoZookeeper:                errclass.Transient,
	proto.ErrAborted:                    errclass.Transient,
	proto.ErrMemoryLimitExceeded:        errclass.Transient,
	proto.ErrTableIsReadOnly:            errclass.Transient,
	// Ba mã mà INSERT nhận trong lúc SYSTEM RESTART REPLICA dựng lại bảng (bước trong runbook mất
	// dữ liệu Keeper): bảng bị gỡ hẳn một lúc nên có cả UNKNOWN_TABLE. Coi là Bug thì sink đang
	// chạy sẽ thoát đúng lúc người vận hành sửa kho. Bảng thiếu thật thì event-sink đã từ chối lúc
	// khởi động; bị xoá lúc đang chạy thì nó chờ, /readyz báo lỗi, offset đứng yên.
	proto.ErrUnknownTable:                      errclass.Transient,
	proto.ErrNotInitialized:                    errclass.Transient,
	proto.ErrTableIsBeingRestarted:             errclass.Transient,
	proto.ErrNotEnoughSpace:                    errclass.Transient,
	proto.ErrTooManyParts:                      errclass.Transient,
	proto.ErrAllConnectionTriesFailed:          errclass.Transient,
	proto.ErrTooFewLiveReplicas:                errclass.Transient,
	proto.ErrUnsatisfiedQuorumForPreviousWrite: errclass.Transient,
	proto.ErrReplicaIsNotInQuorum:              errclass.Transient,
	proto.ErrUnknownStatusOfInsert:             errclass.Transient,
	proto.ErrQueryWasCancelled:                 errclass.Transient,
	proto.ErrSystemError:                       errclass.Transient,
	proto.ErrCannotScheduleTask:                errclass.Transient,
	proto.ErrDeadlockAvoided:                   errclass.Transient,
	proto.ErrS3Error:                           errclass.Transient,
	proto.ErrServerOverloaded:                  errclass.Transient,
	proto.ErrKeeperException:                   errclass.Transient,
	proto.ErrPocoException:                     errclass.Transient,
}

// clientError đổi lỗi của clickhouse-go thành *Error: không mang thông điệp của máy chủ (nó có thể
// chứa giá trị của dòng, T-17), và đã phân nhóm. nil ra nil.
func clientError(err error) error {
	if err == nil {
		return nil
	}
	if ex, ok := errors.AsType[*clickhouse.Exception](err); ok {
		e := serverError(ex.Code)
		// Chỉ giữ lại một điều rút ra từ thông điệp, không giữ thông điệp (T-17).
		e.missingDictionary = ex.Code == int32(proto.ErrBadArguments) &&
			strings.Contains(ex.Message, "Dictionary (") && strings.Contains(ex.Message, "not found")
		return e
	}
	// Lỗi Scan là kiểu Go không hợp kiểu cột: lỗi lập trình, đọc lại vẫn thế.
	if op, ok := errors.AsType[*clickhouse.OpError](err); ok && op.ColumnName != "" {
		return &Error{class: errclass.Bug, text: "driver could not scan column " + op.ColumnName}
	}
	// Đứng TRƯỚC driverBug: đường đứt giữa một khối kết quả cũng đến dưới dạng lỗi giải mã khối. Đọc
	// lại là được. Văn bản lỗi của khối không được dùng, vì nó có thể chứa giá trị.
	if brokenStream(err) {
		return &Error{class: errclass.Transient, kind: "network", text: "network: connection lost while reading", cause: io.ErrUnexpectedEOF}
	}
	if driverBug(err) {
		return &Error{class: errclass.Bug, text: "driver rejected data (" + reflect.TypeOf(err).String() + ")"}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return &Error{class: errclass.Transient, kind: "timeout", text: "timeout: " + err.Error(), cause: err}
	}
	// Còn lại là lỗi khi nói chuyện với máy chủ. Vài lỗi đứt kết nối của clickhouse-go là
	// errors.New không có kiểu ("attempted sending on closed connection"), nên errclass không nhận
	// ra; ở bước này, không phải exception và không phải driver từ chối dữ liệu thì chỉ có thể là
	// đường mạng.
	return &Error{class: errclass.Transient, kind: "network", text: "network: " + err.Error(), cause: err}
}

func serverError(code int32) *Error {
	c := proto.Error(code)
	e := &Error{Code: code, class: errclass.Bug, text: "server error (" + strconv.Itoa(int(code)) + ")"}
	if c.IsAError() {
		e.Name = c.String()
		e.text = e.Name + " (" + strconv.Itoa(int(code)) + ")"
	}
	if class, known := serverClass[c]; known {
		e.class, e.kind = class, strings.ToLower(e.Name)
	}
	return e
}

// brokenStream báo err là do đường mạng đứt giữa chừng: hết luồng khi còn đang đọc, hay lỗi của
// socket. Lô INSERT bị driver từ chối vì dữ liệu không mang những lỗi này.
func brokenStream(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	_, ok := errors.AsType[*net.OpError](err)
	return ok
}

// driverBug nhận ra lỗi do chính driver từ chối lô: cột không khớp bảng, kiểu Go không hợp kiểu
// cột. Văn bản của chúng có thể chứa giá trị nên không được đưa ra ngoài.
func driverBug(err error) bool {
	if _, ok := errors.AsType[*chproto.BlockError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*column.ColumnConverterError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*column.UnsupportedColumnTypeError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*column.Error](err); ok {
		return true
	}
	return errors.Is(err, clickhouse.ErrBatchInvalid)
}

// MissingDictionary báo err là do câu gọi một dictionary mà kho không có. Người chạy câu tra bảng dùng nó để quay về
// đường tra bằng Go: kho chưa được đưa bản đó xuống (vừa nâng cấp hay khôi phục), không phải câu sai.
func MissingDictionary(err error) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && e.missingDictionary
}
