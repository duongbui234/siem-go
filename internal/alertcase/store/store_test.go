package store_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	sqlVerb   = regexp.MustCompile(`(?i)\b(select|insert\s+into|update|delete\s+from)\b`)
	readBound = regexp.MustCompile(`(?i)\bwhere\s+tenant_id = \$1\b`)
	// INSERT không có WHERE: tenant_id phải là cột đầu và nhận đúng $1.
	insertBound = regexp.MustCompile(`(?is)insert\s+into\s+\S+(?:\s+as\s+\w+)?\s*\(\s*tenant_id\b.*?values\s*\(\s*\$1\b`)
)

// TestQueriesBindTenant_F03: mọi câu SQL của gói buộc tenant_id ở $1. Quét mã nguồn chứ không kê tay từng câu, để câu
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
			if err != nil || !sqlVerb.MatchString(sql) || !strings.Contains(sql, "siem.") {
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
