package chquery

import (
	"context"
	"errors"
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

// serverClass xếp mã lỗi của ClickHouse mà INSERT nhận vào nhóm. Mã không có ở đây là Bug, tức
// event-sink dừng; Transient thì giữ lô và thử lại (LLD 02 mục 3.9).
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

// insertError đổi lỗi của clickhouse-go khi mở lô hoặc gửi lô thành *Error.
func insertError(err error) error {
	if ex, ok := errors.AsType[*clickhouse.Exception](err); ok {
		return serverError(ex.Code)
	}
	if driverBug(err) {
		return &Error{class: errclass.Bug, text: "driver rejected batch (" + reflect.TypeOf(err).String() + ")"}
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
