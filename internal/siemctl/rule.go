package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// defaultRulesDir là thư mục luật đi kèm repo, cùng giá trị mặc định với jobs.rules_dir.
const defaultRulesDir = "content/rules"

// gapLimit là số khoảng hở mới nhất mà rule status in ra (LLD 04 mục 3.11).
const gapLimit = 20

// runRule chạy `siemctl rule validate|test|diff|sync|release|status`; args là phần đứng sau "rule".
func runRule(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	switch {
	case len(args) > 0 && args[0] == "validate":
		return validateRules(args[1:], out)
	case len(args) > 0 && args[0] == "test":
		return testRules(args[1:], out)
	case len(args) > 0 && args[0] == "diff":
		return diffRules(ctx, args[1:], env, out, errOut)
	case len(args) > 0 && args[0] == "sync":
		return syncRules(ctx, args[1:], env, out, errOut)
	case len(args) == 2 && args[0] == "release":
		return releaseRule(ctx, args[1], env, out, errOut)
	case len(args) == 1 && args[0] == "status":
		return ruleStatus(ctx, env, out, errOut)
	case len(args) > 1 && args[0] == "status":
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	default:
		return &UsageError{Err: errors.New(usage)}
	}
}

// rulesDirArg trả thư mục luật của một lệnh nhận nhiều nhất một đối số; không có đối số là thư mục luật đi kèm.
func rulesDirArg(args []string) (string, error) {
	switch {
	case len(args) > 1:
		return "", &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	case len(args) == 1:
		return args[0], nil
	default:
		return defaultRulesDir, nil
	}
}

// validateRules kiểm thư mục luật bằng detect.Check: mọi điều jobs đòi, cộng mẫu. Không đọc cấu hình và không nối tới
// kho nào, nên chạy được trên máy người viết và trong CI. Bộ luật sai là *UsageError (mã thoát 2) mang mọi chỗ sai, mỗi
// chỗ một dòng, và số tệp sai trên tổng số tệp.
func validateRules(args []string, out io.Writer) error {
	dir, err := rulesDirArg(args)
	if err != nil {
		return err
	}
	rules, err := checkedRules(dir)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if _, err := fmt.Fprintf(out, "%s\tv%d\t%s\n", r.ID, r.Version, r.Mode); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "valid rules: %d\n", len(rules))
	return err
}

// checkedRules đọc thư mục dir bằng detect.Check, cho validate, diff và sync: ba lệnh nhận đúng cùng một bộ tệp. Lỗi là
// *UsageError nêu thư mục, mọi chỗ sai, và bao nhiêu trên bao nhiêu tệp sai.
func checkedRules(dir string) ([]detect.Rule, error) {
	results, err := detect.ScanDir(dir, detect.Check(rulesample.Runner()))
	if err != nil {
		return nil, &UsageError{Err: err}
	}
	rules, err := detect.Collect(results)
	if err != nil {
		invalid := 0
		for _, r := range results {
			if r.Err != nil {
				invalid++
			}
		}
		return nil, &UsageError{Err: fmt.Errorf("rules in %s:\n%w\nchecked %d files, %d invalid", dir, err, len(results), invalid)}
	}
	return rules, nil
}

// testRules chạy khoá tests của từng luật trong thư mục và in số mẫu đạt của mỗi bên, rồi từng mẫu trượt. Khác validate,
// nó không coi một mẫu trượt là tệp hỏng và không dừng ở đó: người đang viết luật cần thấy cả bảng. Có mẫu trượt thì trả
// lỗi thường (mã thoát 1), để CI đỏ; tệp không đọc được là *UsageError (mã 2) và không có bảng nào.
func testRules(args []string, out io.Writer) error {
	dir, err := rulesDirArg(args)
	if err != nil {
		return err
	}
	results, err := detect.ScanDir(dir, detect.ParseUntested)
	if err != nil {
		return &UsageError{Err: err}
	}
	rules, err := detect.Collect(results)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("rules in %s:\n%w", dir, err)}
	}
	var (
		failures []string
		passed   int
	)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "RULE\tMATCH\tNO_MATCH")
	for _, r := range rules {
		samples, err := detect.RunSamples(r, rulesample.Runner())
		if err != nil {
			// Chỗ sai của test_tables đã mang tên tệp và dòng.
			if _, located := errors.AsType[*detect.FieldError](err); !located {
				err = fmt.Errorf("%s: tests: %w", r.File, err)
			}
			return &UsageError{Err: err}
		}
		var ok, total [2]int // [0] là match, [1] là no_match
		for _, s := range samples {
			side := 0
			if !s.Match {
				side = 1
			}
			total[side]++
			if s.Err != nil {
				failures = append(failures, fmt.Sprintf("%s:%d: tests: %v", r.File, s.Line, s.Err))
				continue
			}
			ok[side]++
			passed++
		}
		_, _ = fmt.Fprintf(w, "%s\t%d/%d\t%d/%d\n", r.ID, ok[0], total[0], ok[1], total[1])
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, f := range failures {
		// Tên tệp và tên trường do người viết đặt: thoát ký tự điều khiển trước khi ra terminal (T-42).
		if _, err := fmt.Fprintln(out, cell(f)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "samples: %d passed, %d failed\n", passed, len(failures)); err != nil {
		return err
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d samples failed", len(failures))
	}
	return nil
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
