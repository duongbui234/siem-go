package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/duongbui234/siem-go/internal/detect"
)

// defaultRulesDir là thư mục luật đi kèm repo, cùng giá trị mặc định với jobs.rules_dir.
const defaultRulesDir = "content/rules"

// gapLimit là số khoảng hở mới nhất mà rule status in ra (LLD 04 mục 3.11).
const gapLimit = 20

// runRule chạy `siemctl rule validate [dir]` hay `siemctl rule status`; args là phần đứng sau "rule".
func runRule(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	switch {
	case len(args) > 0 && args[0] == "validate":
		return validateRules(args[1:], out)
	case len(args) == 1 && args[0] == "status":
		return ruleStatus(ctx, env, out, errOut)
	case len(args) > 1 && args[0] == "status":
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	default:
		return &UsageError{Err: errors.New(usage)}
	}
}

// validateRules đọc bộ luật bằng đúng hàm mà jobs dùng lúc khởi động. Không đọc cấu hình và không
// nối tới kho nào, nên chạy được trong CI. Bộ luật sai là *UsageError (mã thoát 2) mang mọi chỗ
// sai, mỗi chỗ một dòng.
func validateRules(args []string, out io.Writer) error {
	dir := defaultRulesDir
	switch {
	case len(args) > 1:
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	case len(args) == 1:
		dir = args[0]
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

// ruleStatus in mỗi luật đã đăng ký một dòng, rồi các khoảng hở mới nhất, bằng tài khoản quản trị
// PostgreSQL như mọi lệnh siemctl đọc bảng.
func ruleStatus(ctx context.Context, env []string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	rules, gaps, err := detect.Status(ctx, conn, gapLimit)
	if err != nil {
		return err
	}
	return printRuleStatus(out, rules, gaps)
}

// printRuleStatus in hai bảng. Mọi chuỗi từ database đi qua cell, để không ký tự nào điều khiển
// được terminal (T-42).
func printRuleStatus(out io.Writer, rules []detect.RuleStatus, gaps []detect.Gap) error {
	if len(rules) == 0 {
		_, err := fmt.Fprintln(out, "no rule has been registered: is the jobs target running?")
		return err
	}
	// at viết một giờ có thể chưa có; text viết một chuỗi có thể rỗng.
	at := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format(time.RFC3339)
	}
	text := func(s string) string {
		if s == "" {
			return "-"
		}
		return cell(s)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "RULE\tVERSION\tCOVERED_UNTIL\tAGE\tLAST_OK\tERROR\tDISABLED_AT\tOWNER")
	for _, r := range rules {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", text(r.ID), r.Version, at(r.Mark), r.Age.Round(time.Second),
			at(r.LastOK), text(r.LastError), at(r.Disabled), text(r.Owner))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(gaps) == 0 {
		return nil
	}
	_, _ = fmt.Fprintf(out, "\nnewest gaps (at most %d):\n", gapLimit)
	_, _ = fmt.Fprintln(w, "RULE\tKIND\tFROM\tTO\tREASON")
	for _, g := range gaps {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", text(g.RuleID), text(g.Kind), at(g.From), at(g.To), text(g.Reason))
	}
	return w.Flush()
}
