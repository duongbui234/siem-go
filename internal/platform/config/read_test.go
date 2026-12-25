package config_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/config"
)

// fieldPaths trả đường tới mọi trường của t, dạng "Ingest.QueueBytes", đi vào các struct con của gói config.
func fieldPaths(t reflect.Type, prefix string) []string {
	var out []string
	for f := range t.Fields() {
		if f.Type.Kind() == reflect.Struct && f.Type.PkgPath() == t.PkgPath() {
			out = append(out, fieldPaths(f.Type, prefix+f.Name+".")...)
			continue
		}
		out = append(out, prefix+f.Name)
	}
	return out
}

// selectors trả mọi tên trường được đọc (x.Tên) trong mã sản phẩm, trừ hàm validate của chính gói config: kiểm một giá trị chưa phải là dùng nó.
func selectors(t *testing.T) map[string]bool {
	t.Helper()
	out, set := map[string]bool{}, token.NewFileSet()
	for _, root := range []string{"../../../internal", "../../../cmd"} {
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			own := strings.Contains(filepath.ToSlash(path), "platform/config/")
			for _, d := range f.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && own && (fn.Name.Name == "validate" || fn.Name.Name == "publicSecrets") {
					continue
				}
				ast.Inspect(d, func(n ast.Node) bool {
					if s, ok := n.(*ast.SelectorExpr); ok {
						out[s.Sel.Name] = true
					}
					return true
				})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestConfig_EveryKeyIsRead: khoá cấu hình nào cũng có chỗ dùng. Khoá mà mã nhận rồi bỏ qua thì tệ hơn khoá lạ: khoá lạ là lỗi lúc khởi động, còn khoá bị bỏ qua thì người vận hành tưởng nó đang có tác dụng. So theo tên trường, nên hai trường trùng tên ở hai mục che
// cho nhau được; đủ để bắt một khoá vừa thêm mà quên nối.
func TestConfig_EveryKeyIsRead(t *testing.T) {
	t.Parallel()
	read, paths := selectors(t), fieldPaths(reflect.TypeFor[config.Config](), "")
	if len(paths) < 40 {
		t.Fatalf("chỉ thấy %d trường: %v", len(paths), paths)
	}
	for _, path := range paths {
		if name := path[strings.LastIndexByte(path, '.')+1:]; !read[name] {
			t.Errorf("Config.%s được đọc từ tệp và biến môi trường mà không đâu dùng", path)
		}
	}
}
