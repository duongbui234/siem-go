//go:build integration

package chquery_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/mini-siem/internal/platform/errclass"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
)

func inserter(t *testing.T, cfg chquery.Config) *chquery.Inserter {
	t.Helper()
	ins, err := chquery.OpenInserter(cfg)
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	return ins
}

func sinkConfig(db string) chquery.Config {
	return chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: "siem_sink", Password: labPassword}
}

// rows là lô n dòng nằm ở hai phân vùng (hai storage_class), như lô thật của nhiều gói lưu trữ.
func rows(n int, user string) []chquery.Column {
	now := time.Now().UTC()
	var (
		tenants, users = make([]string, n), make([]string, n)
		ids            = make([]string, n)
		classes        = make([]uint8, n)
		received       = make([]time.Time, n)
		expires        = make([]time.Time, n)
	)
	for i := range n {
		tenants[i], users[i] = "acme", user
		ids[i] = strings.Repeat(string(rune('a'+i)), 16)
		classes[i] = uint8(i % 2) //nolint:gosec // G115: 0 hoặc 1
		received[i], expires[i] = now, now.Add(24*time.Hour)
	}
	return []chquery.Column{
		{Name: "tenant_id", Values: tenants},
		{Name: "event_id", Values: ids},
		{Name: "user_name", Values: users},
		{Name: "storage_class", Values: classes},
		{Name: "received_at", Values: received},
		{Name: "expires_at", Values: expires},
	}
}

// Ghi lại cùng token sau khi sập (VM-7, 06-5 mục 3.4): dữ liệu đi qua bảng Null rồi MV, nên phải
// kiểm khử trùng ở bảng đích của MV chứ không chỉ ở bảng nhận INSERT.
func TestInsert_SameTokenWritesOnce(t *testing.T) {
	t.Parallel()
	db := migrated(t) // đã có 1 dòng của acme
	ins := inserter(t, sinkConfig(db))
	archive := raw(t, db, "siem_archive", labPassword)
	total := func() uint64 { return count(t, archive, "SELECT count() FROM events") }
	before := total()

	for range 3 {
		if err := ins.Insert(t.Context(), "events_raw_local", "token-1", rows(6, "root")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	if got := total() - before; got != 6 {
		t.Errorf("sau ba lần ghi cùng token có thêm %d dòng, muốn 6", got)
	}
	// Token khác là lô khác, dù nội dung y hệt.
	if err := ins.Insert(t.Context(), "events_raw_local", "token-2", rows(6, "root")); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if got := total() - before; got != 12 {
		t.Errorf("thêm một token khác có %d dòng mới, muốn 12", got)
	}
}

// Lỗi thật của máy chủ ra đúng nhóm, và không lộ giá trị của dòng (T-17).
func TestInsert_ServerErrors(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	const secret = "s3cret-user"
	testkit.ClickHouseExec(t, "ALTER TABLE "+db+".events_local ADD CONSTRAINT no_secret CHECK user_name != '"+secret+"'")
	wrongPassword := sinkConfig(db)
	wrongPassword.Password = "wrong"
	readOnly := sinkConfig(db)
	readOnly.Username = "siem_search"

	tests := []struct {
		name  string
		cfg   chquery.Config
		table string
		cols  []chquery.Column
		class errclass.Class
		code  int32
	}{
		{"dòng vi phạm ràng buộc", sinkConfig(db), "events_raw_local", rows(3, secret), errclass.Data, 469},
		{"bảng không có", sinkConfig(db), "nope", rows(1, "root"), errclass.Bug, 60},
		{"cột không có", sinkConfig(db), "events_raw_local", []chquery.Column{{Name: "nope", Values: []string{"x"}}}, errclass.Bug, 16},
		{"kiểu Go sai", sinkConfig(db), "events_raw_local", []chquery.Column{{Name: "time", Values: []uint8{1}}}, errclass.Bug, 0},
		{"sai mật khẩu", wrongPassword, "events_raw_local", rows(1, "root"), errclass.Bug, 516},
		{"tài khoản không có quyền ghi", readOnly, "events_raw_local", rows(1, "root"), errclass.Bug, 497},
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
	ins := inserter(t, sinkConfig(migrated(t)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	err := ins.Insert(ctx, "events_raw_local", "token", rows(1, "root"))
	var che *chquery.Error
	if !errors.As(err, &che) || che.Kind() != "timeout" || errclass.Of(err) != errclass.Transient {
		t.Errorf("Insert quá hạn = %v, muốn *Error Transient, Kind timeout", err)
	}
	// Pool vẫn dùng được sau một lần quá hạn.
	if err := ins.Insert(t.Context(), "events_raw_local", "token", rows(1, "root")); err != nil {
		t.Errorf("Insert sau lần quá hạn: %v", err)
	}
}
