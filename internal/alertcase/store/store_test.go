package store_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/mini-siem/internal/alertcase/store"
)

var (
	sqlVerb   = regexp.MustCompile(`(?i)\b(select|insert\s+into|update|delete\s+from)\b`)
	readBound = regexp.MustCompile(`(?i)\bwhere\s+tenant_id = \$1\b`)
	// INSERT không có WHERE: tenant_id phải là cột đầu và nhận đúng $1.
	insertBound = regexp.MustCompile(`(?is)insert\s+into\s+\S+(?:\s+as\s+\w+)?\s*\(\s*tenant_id\b.*?values\s*\(\s*\$1\b`)
)

// F-03: mọi câu SQL của gói buộc tenant_id ở $1. Quét mã nguồn chứ không kê tay từng câu, để câu
// thêm về sau mà quên tenant thì đỏ ngay ở `make test`, không cần lab.
func TestQueriesBindTenant_F03(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			sql, err := strconv.Unquote(lit.Value)
			// Chỉ xét chuỗi có cả động từ SQL lẫn tên schema: thông điệp lỗi "insert alert signal"
			// không phải câu SQL.
			if err != nil || !sqlVerb.MatchString(sql) || !strings.Contains(sql, "alertcase.") {
				return true
			}
			found++
			if !readBound.MatchString(sql) && !insertBound.MatchString(sql) {
				t.Errorf("%s: câu SQL không buộc tenant_id = $1:\n%s", fset.Position(lit.Pos()), sql)
			}
			return true
		})
	}
	if found < 3 {
		t.Errorf("chỉ thấy %d câu SQL trong gói; bộ quét hỏng hoặc SQL đã chuyển chỗ", found)
	}
}

// Mỗi dòng là một mã thật ở PostgreSQL Appendix A, hoặc một kiểu lỗi kết nối của pgx.
func TestClassify(t *testing.T) {
	t.Parallel()
	pg := func(code string) error { return fmt.Errorf("upsert alert: %w", &pgconn.PgError{Code: code}) }
	tests := []struct {
		name string
		err  error
		want store.Class
	}{
		{"08006 connection_failure", pg("08006"), store.Transient},
		{"40001 serialization_failure", pg("40001"), store.Transient},
		{"40P01 deadlock_detected", pg("40P01"), store.Transient},
		{"53300 too_many_connections", pg("53300"), store.Transient},
		{"57P01 admin_shutdown", pg("57P01"), store.Transient},
		{"57P03 cannot_connect_now", pg("57P03"), store.Transient},
		{"58030 io_error", pg("58030"), store.Transient},
		{"mất kết nối mạng", fmt.Errorf("begin: %w", &net.OpError{Op: "dial", Err: errors.New("refused")}), store.Transient},
		{"máy chủ đóng kết nối", fmt.Errorf("exec: %w", io.ErrUnexpectedEOF), store.Transient},
		{"hết hạn lời gọi", fmt.Errorf("exec: %w", context.DeadlineExceeded), store.Transient},
		{"22021 character_not_in_repertoire", pg("22021"), store.Data},
		{"22003 numeric_value_out_of_range", pg("22003"), store.Data},
		{"54000 program_limit_exceeded", pg("54000"), store.Data},
		{"42P01 undefined_table", pg("42P01"), store.Bug},
		{"42501 insufficient_privilege", pg("42501"), store.Bug},
		{"23502 not_null_violation", pg("23502"), store.Bug},
		{"mã lạ", pg("XX000"), store.Bug},
		{"lỗi lạ", errors.New("boom"), store.Bug},
		{"không có tenant", store.ErrNoTenant, store.Bug},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := store.Classify(tt.err); got != tt.want {
				t.Errorf("Classify(%v) = %v, muốn %v", tt.err, got, tt.want)
			}
		})
	}
}
