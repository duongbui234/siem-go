package siemctl

import (
	"errors"
	"fmt"
	"io"

	"github.com/duongbui234/siem-go/internal/detect"
)

// defaultRulesDir là thư mục luật đi kèm repo, cùng giá trị mặc định với jobs.rules_dir.
const defaultRulesDir = "content/rules"

// runRule chạy `siemctl rule validate [dir]`; args là phần đứng sau "rule". Nó đọc bằng đúng hàm mà
// jobs dùng lúc khởi động, không đọc cấu hình và không nối tới kho nào, nên chạy được trong CI. Bộ
// luật sai là *UsageError (mã thoát 2) mang mọi chỗ sai, mỗi chỗ một dòng.
func runRule(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "validate" {
		return &UsageError{Err: errors.New(usage)}
	}
	dir := defaultRulesDir
	switch rest := args[1:]; {
	case len(rest) > 1:
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", rest[1], usage)}
	case len(rest) == 1:
		dir = rest[0]
	}
	rules, err := detect.LoadDir(dir)
	if err != nil {
		return &UsageError{Err: err}
	}
	for _, r := range rules {
		mode := "alert"
		if r.Paused {
			mode = "paused"
		}
		if _, err := fmt.Fprintf(out, "%s\tv%d\t%s\n", r.ID, r.Version, mode); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "valid rules: %d\n", len(rules))
	return err
}
