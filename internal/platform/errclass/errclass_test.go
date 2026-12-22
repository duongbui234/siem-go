package errclass_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/mini-siem/internal/platform/errclass"
)

// storeError đóng vai lỗi của một gói mà platform không được import (chquery.Error).
type storeError struct{ class errclass.Class }

func (storeError) Error() string           { return "store" }
func (e storeError) Class() errclass.Class { return e.class }

// rowErrors là kiểu lỗi không so sánh được (slice), như các gói kiểm dữ liệu hay trả.
type rowErrors []string

func (rowErrors) Error() string { return "rows" }

// Mỗi dòng là một mã thật trong tài liệu PostgreSQL (phụ lục A), Kafka (bảng error codes) hoặc
// một lỗi mạng của Go (quy-tac-code mục 3).
func TestOf(t *testing.T) {
	t.Parallel()
	pg := func(code string) error { return &pgconn.PgError{Code: code} }
	tests := []struct {
		name string
		err  error
		want errclass.Class
	}{
		{"không lỗi", nil, 0},

		{"08006 connection_failure", pg("08006"), errclass.Transient},
		{"40001 serialization_failure", pg("40001"), errclass.Transient},
		{"40P01 deadlock_detected", pg("40P01"), errclass.Transient},
		{"53300 too_many_connections", pg("53300"), errclass.Transient},
		{"57P01 admin_shutdown", pg("57P01"), errclass.Transient},
		{"58030 io_error", pg("58030"), errclass.Transient},
		{"22P02 invalid_text_representation", pg("22P02"), errclass.Data},
		{"22001 string_data_right_truncation", pg("22001"), errclass.Data},
		{"54000 program_limit_exceeded", pg("54000"), errclass.Data},
		{"23505 unique_violation", pg("23505"), errclass.Bug},
		{"42P01 undefined_table", pg("42P01"), errclass.Bug},
		{"42501 insufficient_privilege", pg("42501"), errclass.Bug},
		{"SQLSTATE rỗng", pg(""), errclass.Bug},

		{"kafka NOT_LEADER_FOR_PARTITION", kerr.NotLeaderForPartition, errclass.Transient},
		{"kafka NOT_ENOUGH_REPLICAS", kerr.NotEnoughReplicas, errclass.Transient},
		{"kafka COORDINATOR_LOAD_IN_PROGRESS", kerr.CoordinatorLoadInProgress, errclass.Transient},
		{"kafka MESSAGE_TOO_LARGE", kerr.MessageTooLarge, errclass.Bug},
		{"kafka TOPIC_AUTHORIZATION_FAILED", kerr.TopicAuthorizationFailed, errclass.Bug},
		{"franz-go hết hạn bản ghi", kgo.ErrRecordTimeout, errclass.Transient},
		{"franz-go hết lượt thử", kgo.ErrRecordRetries, errclass.Transient},
		{"franz-go client đã đóng", kgo.ErrClientClosed, errclass.Bug},

		{"deadline của lời gọi", context.DeadlineExceeded, errclass.Transient},
		{"os deadline", os.ErrDeadlineExceeded, errclass.Transient},
		{"từ chối kết nối", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, errclass.Transient},
		{"mất kết nối giữa chừng", syscall.ECONNRESET, errclass.Transient},
		{"ống vỡ", syscall.EPIPE, errclass.Transient},
		{"tệp không có (Errno cũng khớp net.Error)", syscall.ENOENT, errclass.Bug},
		{"EOF", io.EOF, errclass.Transient},
		{"EOF giữa bản tin", io.ErrUnexpectedEOF, errclass.Transient},
		{"kết nối đã đóng", net.ErrClosed, errclass.Transient},

		{"gói tự khai Data", storeError{errclass.Data}, errclass.Data},
		{"gói tự khai Transient", storeError{errclass.Transient}, errclass.Transient},
		{"gói khai giá trị 0", storeError{}, errclass.Bug},

		{"lỗi lạ", errors.New("boom"), errclass.Bug},
		{"lỗi lạ không so sánh được", rowErrors{"a"}, errclass.Bug},
		{"huỷ không phải timeout", context.Canceled, errclass.Bug},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := errclass.Of(tt.err); got != tt.want {
				t.Errorf("Of(%v) = %v, muốn %v", tt.err, got, tt.want)
			}
			if tt.err == nil {
				return
			}
			// Phân loại theo kiểu nên bọc thêm ngữ cảnh không đổi nhóm.
			wrapped := fmt.Errorf("insert batch: %w", tt.err)
			if got := errclass.Of(wrapped); got != tt.want {
				t.Errorf("Of(bọc %v) = %v, muốn %v", tt.err, got, tt.want)
			}
		})
	}
}

// Nhiều lỗi nối bằng errors.Join: nhóm nặng nhất thắng, để một lỗi lập trình không bị một
// timeout đi kèm che mất rồi thử lại vô hạn.
func TestOf_JoinedErrorsTakeTheWorst(t *testing.T) {
	t.Parallel()
	err := errors.Join(context.DeadlineExceeded, &pgconn.PgError{Code: "42P01"})
	if got := errclass.Of(err); got != errclass.Bug {
		t.Errorf("Of(timeout + undefined_table) = %v, muốn Bug", got)
	}
}

// Một sự cố 7 phút: mỗi lần lỗi là một lần thử lại, đúng một lần báo kéo dài khi quá 5 phút,
// một lần hồi phục kèm tổng thời lượng (quy-tac-code mục 4).
func TestOutageTracker(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	tr := errclass.NewOutageTracker(5 * time.Minute)

	if o, was := tr.Recovered(start); was {
		t.Errorf("Recovered khi chưa có sự cố = %+v, muốn không có gì để log", o)
	}
	steps := []struct {
		at        time.Duration
		prolonged bool
	}{
		{0, false},
		{4 * time.Minute, false},
		{5 * time.Minute, false}, // "quá 5 phút": đúng 5 phút chưa quá
		{5*time.Minute + time.Second, true},
		{6 * time.Minute, false}, // đã báo rồi
	}
	for i, s := range steps {
		o := tr.Failed(start.Add(s.at))
		if o.Failures != i+1 || o.Duration != s.at || o.Prolonged != s.prolonged {
			t.Errorf("Failed(+%v) = %+v, muốn {Failures:%d Duration:%v Prolonged:%v}", s.at, o, i+1, s.at, s.prolonged)
		}
	}
	o, was := tr.Recovered(start.Add(7 * time.Minute))
	if !was || o.Duration != 7*time.Minute || o.Failures != 5 {
		t.Errorf("Recovered(+7m) = %+v, %v, muốn 5 lần lỗi trong 7m", o, was)
	}

	// Sự cố sau đếm lại từ đầu, và lại được báo kéo dài một lần.
	second := start.Add(time.Hour)
	if o := tr.Failed(second); o.Failures != 1 || o.Duration != 0 {
		t.Errorf("Failed của sự cố thứ hai = %+v, muốn đếm lại từ 1", o)
	}
	if o := tr.Failed(second.Add(6 * time.Minute)); !o.Prolonged {
		t.Errorf("sự cố thứ hai quá 5 phút = %+v, muốn Prolonged", o)
	}
}
