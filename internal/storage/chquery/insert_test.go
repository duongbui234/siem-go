package chquery_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/proto"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Từng mã trong bảng LLD 06-5 mục 3.2. Tên và số lấy từ danh sách ErrorCodes của ClickHouse
// (SELECT name, code FROM system.errors), nhóm lấy từ LLD.
func TestServerErrorClass(t *testing.T) {
	t.Parallel()
	tests := []struct {
		code  int32
		class errclass.Class
		kind  string
	}{
		{6, errclass.Data, "cannot_parse_text"},
		{27, errclass.Data, "cannot_parse_input_assertion_failed"},
		{38, errclass.Data, "cannot_parse_date"},
		{41, errclass.Data, "cannot_parse_datetime"},
		{69, errclass.Data, "argument_out_of_bound"},
		{70, errclass.Data, "cannot_convert_type"},
		{72, errclass.Data, "cannot_parse_number"},
		{117, errclass.Data, "incorrect_data"},
		{128, errclass.Data, "too_large_array_size"},
		{131, errclass.Data, "too_large_string_size"},
		{321, errclass.Data, "value_is_out_of_range_of_data_type"},
		{349, errclass.Data, "cannot_insert_null_in_ordinary_column"},
		{376, errclass.Data, "cannot_parse_uuid"},
		{441, errclass.Data, "cannot_parse_domain_value_from_string"},
		{467, errclass.Data, "cannot_parse_bool"},
		{469, errclass.Data, "violated_constraint"},
		{675, errclass.Data, "cannot_parse_ipv4"},
		{676, errclass.Data, "cannot_parse_ipv6"},
		{691, errclass.Data, "unknown_element_of_enum"},

		{3, errclass.Transient, "unexpected_end_of_file"},
		{32, errclass.Transient, "attempt_to_read_after_eof"},
		{33, errclass.Transient, "cannot_read_all_data"},
		{95, errclass.Transient, "cannot_read_from_socket"},
		{96, errclass.Transient, "cannot_write_to_socket"},
		{159, errclass.Transient, "timeout_exceeded"},
		{173, errclass.Transient, "cannot_allocate_memory"},
		{198, errclass.Transient, "dns_error"},
		{202, errclass.Transient, "too_many_simultaneous_queries"},
		{203, errclass.Transient, "no_free_connection"},
		{209, errclass.Transient, "socket_timeout"},
		{210, errclass.Transient, "network_error"},
		{225, errclass.Transient, "no_zookeeper"},
		{236, errclass.Transient, "aborted"},
		{241, errclass.Transient, "memory_limit_exceeded"},
		{242, errclass.Transient, "table_is_read_only"},
		{243, errclass.Transient, "not_enough_space"},
		{252, errclass.Transient, "too_many_parts"},
		{279, errclass.Transient, "all_connection_tries_failed"},
		{285, errclass.Transient, "too_few_live_replicas"},
		{286, errclass.Transient, "unsatisfied_quorum_for_previous_write"},
		{289, errclass.Transient, "replica_is_not_in_quorum"},
		{319, errclass.Transient, "unknown_status_of_insert"},
		{394, errclass.Transient, "query_was_cancelled"},
		{425, errclass.Transient, "system_error"},
		{439, errclass.Transient, "cannot_schedule_task"},
		{473, errclass.Transient, "deadlock_avoided"},
		{499, errclass.Transient, "s3_error"},
		// Bảng đang được SYSTEM RESTART REPLICA dựng lại, như trong runbook mất dữ liệu Keeper.
		{60, errclass.Transient, "unknown_table"},
		// Sai mật khẩu, mất quyền: vận hành sửa ở máy chủ, tiến trình không được dừng (nano 1).
		{497, errclass.Transient, "access_denied"},
		{516, errclass.Transient, "authentication_failed"},
		{667, errclass.Transient, "not_initialized"},
		{733, errclass.Transient, "table_is_being_restarted"},
		{745, errclass.Transient, "server_overloaded"},
		{999, errclass.Transient, "keeper_exception"},
		{1000, errclass.Transient, "poco_exception"},

		// Mã ngoài bảng gộp vào "other" để nhãn metric là tập đóng.
		{16, errclass.Bug, "other"},
		{47, errclass.Bug, "other"},
		{53, errclass.Bug, "other"},
		{62, errclass.Bug, "other"},
		{452, errclass.Bug, "other"},
		{99999, errclass.Bug, "other"},
	}
	for _, tt := range tests {
		t.Run(tt.kind, func(t *testing.T) {
			t.Parallel()
			err := chquery.ClientError(&clickhouse.Exception{Code: tt.code, Message: "row (acme, s3cret)"})
			var che *chquery.Error
			if !errors.As(err, &che) {
				t.Fatalf("mã %d ra %T, muốn *chquery.Error", tt.code, err)
			}
			if got := errclass.Of(err); got != tt.class {
				t.Errorf("mã %d thuộc nhóm %v, muốn %v", tt.code, got, tt.class)
			}
			if got := che.Kind(); got != tt.kind {
				t.Errorf("mã %d có Kind %q, muốn %q", tt.code, got, tt.kind)
			}
		})
	}
}

// Trần nào của máy chủ bị chạm: storage dựng query.LimitError từ đây (LLD 04 mục 3.2).
func TestServerError_Limit_INV10(t *testing.T) {
	t.Parallel()
	for code, want := range map[int32]chquery.Limit{
		158: chquery.LimitRows, 396: chquery.LimitRows, 159: chquery.LimitTime, 241: chquery.LimitMemory,
		60: chquery.LimitNone, 516: chquery.LimitNone, 47: chquery.LimitNone,
	} {
		var che *chquery.Error
		if err := chquery.ClientError(&clickhouse.Exception{Code: code}); !errors.As(err, &che) || che.Limit() != want {
			t.Errorf("mã %d: Limit = %v, muốn %v", code, che.Limit(), want)
		}
	}
}

// Thông điệp của máy chủ có thể chứa giá trị của dòng (T-17): lỗi chỉ mang tên và mã.
func TestServerErrorHidesMessage_T17(t *testing.T) {
	t.Parallel()
	err := chquery.ClientError(&clickhouse.Exception{Code: 469, Name: "DB::Exception", Message: "Constraint violated at row 1. Expression: (user_name = 's3cret')"})
	if got, want := err.Error(), "clickhouse: VIOLATED_CONSTRAINT (469)"; got != want {
		t.Errorf("lỗi = %q, muốn %q", got, want)
	}
}

// Đường đứt giữa lúc đọc một khối kết quả: driver báo bằng lỗi giải mã khối (BlockError) bọc lỗi đứt
// kết nối. Đó là chuyện đường mạng, thử lại được, không phải lỗi lập trình. Chuỗi lỗi này chép từ lỗi
// thật của clickhouse-go khi cắt proxy giữa lúc đọc (INV-06).
func TestClientError_CutWhileReadingBlock_INV06(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{io.ErrUnexpectedEOF, io.EOF, &net.OpError{Op: "read", Err: syscall.ECONNRESET}} {
		err := chquery.ClientError(fmt.Errorf("read data: failed to decode block (conn_id=1): %w",
			&proto.BlockError{Op: "Decode", ColumnName: "event_id", Err: fmt.Errorf("read full: %w", cause)}))
		var che *chquery.Error
		if !errors.As(err, &che) || che.Kind() != "network" || errclass.Of(err) != errclass.Transient {
			t.Errorf("đứt vì %v: %v (nhóm %v), muốn lỗi mạng tạm thời", cause, err, errclass.Of(err))
		}
	}
	// Lỗi giải mã không kèm đứt kết nối vẫn là lỗi lập trình, và văn bản của nó không được lọt ra.
	err := chquery.ClientError(&proto.BlockError{Op: "Append", ColumnName: "user_name", Err: errors.New("cannot convert s3cret")})
	if errclass.Of(err) != errclass.Bug || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("lỗi kiểu cột: %v (nhóm %v), muốn Bug không kèm giá trị", err, errclass.Of(err))
	}
}

// Sai cách gọi là lỗi lập trình, phát hiện trước khi gửi gì.
func TestInsert_RejectsBadCall(t *testing.T) {
	t.Parallel()
	ins, err := chquery.OpenInserter(chquery.Config{Addr: []string{"127.0.0.1:1"}, Database: "siem", Username: "siem_writer"})
	if err != nil {
		t.Fatalf("OpenInserter khi kho không tới được = %v, muốn nil vì chưa kết nối", err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	ok := []chquery.Column{{Name: "source_id", Values: []string{"web-01"}}}
	tests := []struct {
		name, table, token string
		cols               []chquery.Column
	}{
		{"tên bảng chèn SQL", "events; DROP TABLE x", "tok", ok},
		{"tên cột chèn SQL", "events", "tok", []chquery.Column{{Name: "a) VALUES", Values: []string{"x"}}}},
		{"thiếu token", "events", "", ok},
		{"không có cột", "events", "tok", nil},
		{"cột lệch số dòng", "events", "tok", []chquery.Column{{Name: "a", Values: []string{"x"}}, {Name: "b", Values: []uint8{1, 2}}}},
		{"cột không phải slice", "events", "tok", []chquery.Column{{Name: "a", Values: "x"}}},
		{"cột rỗng", "events", "tok", []chquery.Column{{Name: "a", Values: []string{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := errclass.Of(ins.Insert(t.Context(), tt.table, tt.token, tt.cols)); got != errclass.Bug {
				t.Errorf("nhóm lỗi = %v, muốn Bug", got)
			}
		})
	}
	// Gọi đúng nhưng kho chết: tạm thời, thử lại được.
	if err := ins.Insert(t.Context(), "events", "tok", ok); errclass.Of(err) != errclass.Transient {
		t.Errorf("Insert khi kho không tới được = %v (%v), muốn Transient", err, errclass.Of(err))
	}
	if _, err := chquery.OpenInserter(chquery.Config{}); !errors.Is(err, chquery.ErrNoAddr) {
		t.Errorf("OpenInserter không địa chỉ = %v, muốn ErrNoAddr", err)
	}
}

// TestStoreUp_TD32: jobs báo ClickHouse sống hay chết theo lỗi của câu thật. Máy chủ đã trả lời, dù bằng
// cách từ chối câu quá nặng, là còn sống; câu bị chính mình huỷ thì không nói lên gì.
func TestStoreUp_TD32(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		err       error
		up, known bool
	}{
		{name: "thành công", up: true, known: true},
		{name: "mất kết nối", err: syscall.ECONNREFUSED, known: true},
		{name: "đứt giữa lúc đọc", err: io.ErrUnexpectedEOF, known: true},
		{name: "hết giờ phía client", err: context.DeadlineExceeded, known: true},
		{name: "tự huỷ câu", err: context.Canceled},
		{name: "sai mật khẩu", err: &clickhouse.Exception{Code: 516}, known: true},
		{name: "máy chủ quá tải", err: &clickhouse.Exception{Code: 202}, known: true},
		{name: "câu quá trần thời gian", err: &clickhouse.Exception{Code: 159}, up: true, known: true},
		{name: "câu quá trần bộ nhớ", err: &clickhouse.Exception{Code: 241}, up: true, known: true},
		{name: "câu viết sai", err: &clickhouse.Exception{Code: 62}, up: true, known: true},
		{name: "kiểu Go không hợp cột", err: &clickhouse.OpError{Op: "Scan", ColumnName: "n", Err: errors.New("x")}},
	} {
		if up, known := chquery.StoreUp(chquery.ClientError(tt.err)); up != tt.up || known != tt.known {
			t.Errorf("%s: sống = %v, biết = %v; muốn %v, %v", tt.name, up, known, tt.up, tt.known)
		}
	}
}
