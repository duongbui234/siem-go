//go:build integration

package chquery_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// inserter mở bộ ghi theo cfg và đóng nó khi test xong.
func inserter(t *testing.T, cfg chquery.Config) *chquery.Inserter {
	t.Helper()
	ins, err := chquery.OpenInserter(cfg)
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	return ins
}

// writerConfig là cấu hình nối tới db bằng tài khoản ghi, như event-sink.
func writerConfig(db string) chquery.Config { return chtest.Config(db, "siem_writer") }

// raw mở kết nối clickhouse-go thô (được phép trong cây chquery) để làm điều chquery cố ý không
// cho: chạy lệnh bất kỳ bằng một tài khoản, để thử quyền của nó.
func raw(t *testing.T, db, user string, pw logging.Secret) driver.Conn {
	t.Helper()
	c, err := clickhouse.Open(&clickhouse.Options{
		Addr: testkit.ClickHouseAddr(),
		Auth: clickhouse.Auth{Database: db, Username: user, Password: pw.Reveal()},
	})
	if err != nil {
		t.Fatalf("clickhouse.Open(%s): %v", user, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// count trả số ở cột duy nhất của dòng duy nhất mà sql trả về, hỏi bằng tài khoản quản trị.
func count(t *testing.T, sql string) string {
	t.Helper()
	return strings.TrimSpace(testkit.ClickHouseExec(t, sql))
}

// rows là lô n dòng nằm ở hai phân vùng (hai storage_class), như lô thật của nhiều lớp thời hạn.
// received_at lùi dần theo dòng: nửa sau của lô rơi vào ngày nhận before trước đó.
func rows(n int, user string, before time.Duration) []chquery.Column {
	now := time.Now().UTC()
	var (
		users, ids = make([]string, n), make([]string, n)
		classes    = make([]uint8, n)
		received   = make([]time.Time, n)
		expires    = make([]time.Time, n)
	)
	for i := range n {
		users[i] = user
		ids[i] = strings.Repeat(string(rune('a'+i)), 16)
		classes[i] = uint8(i % 2) //nolint:gosec // G115: 0 hoặc 1
		received[i] = now
		if i >= n/2 {
			received[i] = now.Add(-before)
		}
		expires[i] = now.Add(72 * time.Hour)
	}
	return []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "user_name", Values: users},
		{Name: "storage_class", Values: classes},
		{Name: "received_at", Values: received},
		{Name: "expires_at", Values: expires},
	}
}

// head cắt n dòng đầu của một lô, để dựng lại phần một INSERT đã kịp ghi trước khi sập.
func head(cols []chquery.Column, n int) []chquery.Column {
	out := make([]chquery.Column, len(cols))
	for i, c := range cols {
		switch v := c.Values.(type) {
		case []string:
			out[i] = chquery.Column{Name: c.Name, Values: v[:n]}
		case []uint8:
			out[i] = chquery.Column{Name: c.Name, Values: v[:n]}
		case []time.Time:
			out[i] = chquery.Column{Name: c.Name, Values: v[:n]}
		}
	}
	return out
}

// Ghi lại cùng token sau khi sập: bảng nhân bản bỏ khối đã nhận, kể cả khi nội dung khối giống hệt
// lần trước mà token khác thì vẫn ghi.
func TestInsert_SameTokenWritesOnce(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	ins := inserter(t, writerConfig(db))
	block := rows(6, "root", 0)
	total := func() string { return count(t, "SELECT count() FROM "+db+".events") }

	for range 3 {
		if err := ins.Insert(t.Context(), "events", "token-1", block); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	if got := total(); got != "6" {
		t.Errorf("sau ba lần ghi cùng token có %s dòng, muốn 6", got)
	}
	// Token khác là lô khác, dù nội dung y hệt.
	if err := ins.Insert(t.Context(), "events", "token-2", block); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if got := total(); got != "12" {
		t.Errorf("thêm một token khác thì có %s dòng, muốn 12", got)
	}
}

// Khối vắt hai ngày nhận: một INSERT tạo mỗi phân vùng một mảnh, và máy chủ có thể chết giữa chừng,
// mới ghi xong vài phân vùng. Gửi lại cả khối cùng token phải ghi đúng phần còn thiếu. Bài dựng
// cảnh đó bằng cách ghi trước riêng nửa đầu (phân vùng ngày hôm nay) rồi mới gửi cả khối.
func TestEvents_RetryAcrossMidnight_INV11(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	ins := inserter(t, writerConfig(db))
	block := rows(8, "root", 24*time.Hour)

	if err := ins.Insert(t.Context(), "events", "token", head(block, 4)); err != nil {
		t.Fatalf("Insert nửa đầu: %v", err)
	}
	for range 2 {
		if err := ins.Insert(t.Context(), "events", "token", block); err != nil {
			t.Fatalf("Insert cả khối: %v", err)
		}
	}
	if got := count(t, "SELECT count(), uniqExact(event_id), uniqExact(toDate(received_at)) FROM "+db+".events"); got != "8\t8\t2" {
		t.Errorf("dòng, event_id khác nhau, ngày = %q, muốn 8, 8, 2", got)
	}
}

// Hai tài khoản của kho (LLD 02 mục 4.1): một chỉ ghi, một chỉ đọc. Lộ mật khẩu nào cũng không cho
// phép làm việc của tài khoản kia, và không ai bỏ được trần thời gian của tài khoản đọc.
func TestStoreAccounts_T12(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	if err := inserter(t, writerConfig(db)).Insert(t.Context(), "events", "token", rows(2, "root", 0)); err != nil {
		t.Fatalf("siem_writer INSERT: %v", err)
	}
	writer := raw(t, db, "siem_writer", chtest.Password)
	reader := raw(t, db, "siem_reader", chtest.Password)

	// Mã lỗi của ClickHouse: từ chối phải vì đúng lý do, không phải vì câu SQL sai hay tệp không có.
	const (
		allowed    = 0
		denied     = 497 // ACCESS_DENIED
		readonly   = 164 // READONLY
		constraint = 452 // SETTING_CONSTRAINT_VIOLATION
	)
	tests := []struct {
		name string
		conn driver.Conn
		sql  string
		code int32
	}{
		{"ghi: đọc mã bản cài", writer, "SELECT count() FROM install", allowed},
		{"ghi: thấy cấu hình fsync của bảng", writer, "SELECT throwIf(count() = 0) FROM system.tables WHERE database = currentDatabase() AND name = 'events' AND engine_full LIKE '%fsync_after_insert = 1%'", allowed},
		{"ghi: không đọc sự kiện", writer, "SELECT count() FROM events", denied},
		{"ghi: không tạo bảng", writer, "CREATE TABLE x (a UInt8) ENGINE = Memory", denied},
		{"ghi: không làm trống", writer, "TRUNCATE TABLE events", denied},
		{"ghi: không xoá bảng mã", writer, "DROP TABLE install", denied},
		{"đọc: đọc sự kiện", reader, "SELECT count() FROM events", allowed},
		{"đọc: xin trần 60 giây", reader, "SELECT 1 SETTINGS max_execution_time = 60", allowed},
		{"đọc: không ghi", reader, "INSERT INTO events (event_id) VALUES ('aaaaaaaaaaaaaaaa')", denied},
		{"đọc: không đổi readonly", reader, "SELECT 1 SETTINGS readonly = 0", readonly},
		{"đọc: không bỏ trần thời gian", reader, "SELECT 1 SETTINGS max_execution_time = 0", constraint},
		{"đọc: không quá 60 giây", reader, "SELECT 1 SETTINGS max_execution_time = 61", constraint},
		{"đọc: không gọi url()", reader, "SELECT * FROM url('http://127.0.0.1:8123/ping', 'TSV', 'x String')", denied},
		{"đọc: không gọi file()", reader, "SELECT * FROM file('probe.tsv', 'TSV', 'x String')", denied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.conn.Exec(t.Context(), tt.sql)
			var code int32
			if ex, ok := errors.AsType[*clickhouse.Exception](err); ok {
				code = ex.Code
			}
			if code != tt.code || (err == nil) != (tt.code == allowed) {
				t.Errorf("%s: lỗi = %v (mã %d), muốn mã %d", tt.sql, err, code, tt.code)
			}
		})
	}
	if got := count(t, "SELECT count() FROM "+db+".events"); got != "2" {
		t.Errorf("sau các lần thử quyền bảng có %s dòng, muốn 2", got)
	}
}

// Lỗi thật của máy chủ ra đúng nhóm, và không lộ giá trị của dòng (T-17).
func TestInsert_ServerErrors(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	const secret = "s3cret-user"
	testkit.ClickHouseExec(t, "ALTER TABLE "+db+".events ADD CONSTRAINT no_secret CHECK user_name != '"+secret+"'")
	wrongPassword := writerConfig(db)
	wrongPassword.Password = "wrong"
	readOnly := writerConfig(db)
	readOnly.Username = "siem_reader"

	tests := []struct {
		name  string
		cfg   chquery.Config
		table string
		cols  []chquery.Column
		class errclass.Class
		code  int32
	}{
		{"dòng vi phạm ràng buộc", writerConfig(db), "events", rows(3, secret, 0), errclass.Data, 469},
		// Tạm thời vì bảng đang được dựng lại cũng ra đúng mã này (xem serverClass).
		{"bảng không có", writerConfig(db), "nope", rows(1, "root", 0), errclass.Transient, 60},
		{"cột không có", writerConfig(db), "events", []chquery.Column{{Name: "nope", Values: []string{"x"}}}, errclass.Bug, 16},
		{"kiểu Go sai", writerConfig(db), "events", []chquery.Column{{Name: "time", Values: []uint8{1}}}, errclass.Bug, 0},
		// Hai lỗi cấu hình mà vận hành sửa được ở máy chủ: giữ lô, không dừng.
		{"sai mật khẩu", wrongPassword, "events", rows(1, "root", 0), errclass.Transient, 516},
		{"tài khoản không có quyền ghi", readOnly, "events", rows(1, "root", 0), errclass.Transient, 497},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := inserter(t, tt.cfg).Insert(t.Context(), tt.table, "token", tt.cols)
			var che *chquery.Error
			if !errors.As(err, &che) || che.Code != tt.code || errclass.Of(err) != tt.class {
				t.Errorf("Insert = %v (nhóm %v), muốn mã %d nhóm %v", err, errclass.Of(err), tt.code, tt.class)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("lỗi lộ giá trị của dòng: %v", err)
			}
		})
	}
}

// ctx hết hạn là timeout của lời gọi, không phải lỗi lập trình.
func TestInsert_DeadlineIsTransient(t *testing.T) {
	t.Parallel()
	ins := inserter(t, writerConfig(chtest.Database(t)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	err := ins.Insert(ctx, "events", "token", rows(1, "root", 0))
	var che *chquery.Error
	if !errors.As(err, &che) || che.Kind() != "timeout" || errclass.Of(err) != errclass.Transient {
		t.Errorf("Insert quá hạn = %v, muốn *Error Transient, Kind timeout", err)
	}
	// Pool vẫn dùng được sau một lần quá hạn.
	if err := ins.Insert(t.Context(), "events", "token", rows(1, "root", 0)); err != nil {
		t.Errorf("Insert sau lần quá hạn: %v", err)
	}
}
