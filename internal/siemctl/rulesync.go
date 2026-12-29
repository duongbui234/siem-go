package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/textdiff"
)

// Giữ luật trong Git (LLD 11c mục 3.5): "siemctl rule diff|sync|release". Phép so và câu SQL ở internal/detect; ở đây
// còn việc đọc thư mục, giao dịch, dòng kiểm toán và cách in.

// Tên việc trong nhật ký kiểm toán. rule.create, rule.update và rule.mode trùng tên với việc cùng loại làm trên web.
const (
	actionRuleCreate  = "rule.create"
	actionRuleUpdate  = "rule.update"
	actionRuleMode    = "rule.mode"
	actionRuleManage  = "rule.manage"
	actionRuleRemove  = "rule.remove"
	actionRuleRelease = "rule.release"
)

// syncActions là tên kiểm toán của mỗi việc trong kế hoạch. Luật sống lại được ghi là tạo: từ phía người dùng, nó không
// tồn tại cho tới lúc này.
var syncActions = map[detect.SyncKind]string{
	detect.SyncAdd:     actionRuleCreate,
	detect.SyncRevive:  actionRuleCreate,
	detect.SyncManage:  actionRuleManage,
	detect.SyncUpdate:  actionRuleUpdate,
	detect.SyncMode:    actionRuleMode,
	detect.SyncRemove:  actionRuleRemove,
	detect.SyncRelease: actionRuleRelease,
}

// errSyncRefused là mã thoát 1 của diff khi sync sẽ không chịu làm; các chỗ bị từ chối đã in ra trước đó.
var errSyncRefused = errors.New("rule sync would refuse these files")

// syncInput đọc đối số, tệp luật và danh sách luật đi kèm cho diff và sync. Thư mục là đối số đầu, bắt buộc: không có
// giá trị mặc định cho một lệnh có thể gỡ luật. prune nil là lệnh không có cờ nào. Tệp sai là *UsageError, trước khi
// nối tới đâu.
func syncInput(command string, args []string, prune *bool) ([]detect.Rule, detect.SyncOptions, error) {
	var opts detect.SyncOptions
	if len(args) == 0 || args[0] == "" || args[0][0] == '-' {
		return nil, opts, &UsageError{Err: fmt.Errorf("%s needs a rules directory; %s", command, usage)}
	}
	flags := newFlags(command)
	if prune != nil {
		flags.BoolVar(prune, "prune", false, "remove Git-managed rules that no longer have a file")
	}
	if err := parseFlags(flags, args[1:], 0); err != nil {
		return nil, opts, err
	}
	rules, err := checkedRules(args[0])
	if err != nil {
		return nil, opts, err
	}
	if opts.Shipped, err = detect.Shipped(shipped.Rules, "rules"); err != nil {
		return nil, opts, err
	}
	return rules, opts, nil
}

// diffRules chạy `siemctl rule diff <dir>`: in việc "rule sync -prune" sẽ làm, kèm dòng khác nhau của từng luật, mà
// không ghi gì. Có chỗ sync sẽ từ chối thì in ra và trả lỗi (mã thoát 1).
func diffRules(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	rules, opts, err := syncInput("siemctl rule diff", args, nil)
	if err != nil {
		return err
	}
	// Hỏi cả phần sẽ gỡ: người xem cần biết -prune làm gì trước khi thêm nó.
	opts.Prune = true
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	plan, err := detect.DiffSync(ctx, conn, rules, opts)
	refused, isRefused := errors.AsType[*detect.RefusedError](err)
	if err != nil && !isRefused {
		return err
	}
	if err := printSyncPlan(out, plan, true); err != nil {
		return err
	}
	if isRefused {
		if _, err := fmt.Fprintf(out, "sync would refuse:\n%s\n", visibleLines(refused.Error())); err != nil {
			return err
		}
		return errSyncRefused
	}
	if len(plan.Changes) == 0 {
		_, err = fmt.Fprintln(out, "no changes")
	}
	return err
}

// syncRules chạy `siemctl rule sync <dir> [-prune]`: đưa thư mục vào bảng luật trong một giao dịch, mỗi luật đổi một dòng
// kiểm toán ở chính giao dịch đó. Không gì để đổi thì không có dòng nào và in "no changes".
func syncRules(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	var prune bool
	rules, opts, err := syncInput("siemctl rule sync", args, &prune)
	if err != nil {
		return err
	}
	opts.Prune = prune
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	var plan detect.SyncPlan
	actor := operator(env)
	// Một giao dịch cho cả lần sync. audit.Do ghi một dòng, là dòng cuối; các dòng trước được Append ngay trong nó.
	err = audit.Do(ctx, conn, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		if plan, err = detect.Sync(ctx, tx, rules, actor, opts); err != nil {
			return audit.Entry{}, err
		}
		if len(plan.Changes) == 0 {
			return audit.Entry{}, audit.ErrNoChange
		}
		for _, c := range plan.Changes[:len(plan.Changes)-1] {
			if err := audit.Append(ctx, tx, syncEntry(actor, c)); err != nil {
				return audit.Entry{}, err
			}
		}
		return syncEntry(actor, plan.Changes[len(plan.Changes)-1]), nil
	})
	if refused, ok := errors.AsType[*detect.RefusedError](err); ok {
		return fmt.Errorf("nothing was written:\n%s", visibleLines(refused.Error()))
	}
	if err != nil {
		return err
	}
	// plan chỉ được in sau khi COMMIT: in trước là báo đã làm một việc có thể bị huỷ.
	if err := printSyncPlan(out, plan, false); err != nil {
		return err
	}
	if len(plan.Changes) == 0 {
		_, err = fmt.Fprintln(out, "no changes")
	}
	return err
}

// syncEntry là dòng kiểm toán của một việc: số bản và chế độ trước, sau, và băm của tệp (T-13). Không mang nội dung luật.
func syncEntry(actor string, c detect.SyncChange) audit.Entry {
	detail := map[string]any{"from": c.PreviousVersion, "to": c.Version, "mode_to": c.Mode}
	if c.PreviousMode != "" {
		detail["mode_from"] = c.PreviousMode
	}
	if c.SHA256 != "" {
		detail["sha256"] = c.SHA256
	}
	return audit.Entry{Actor: actor, Action: syncActions[c.Kind], Object: c.ID, Result: audit.OK, Detail: detail}
}

// printSyncPlan in mỗi luật đổi một dòng ("+" thêm, "~" sửa, "-" gỡ hay trả về), rồi các luật được giữ. lines true thì
// in thêm các dòng khác nhau của tệp dưới mỗi luật sửa. Mọi chữ từ tệp và database đi qua cell (T-42).
func printSyncPlan(out io.Writer, plan detect.SyncPlan, lines bool) error {
	for _, c := range plan.Changes {
		mark, what := "~", fmt.Sprintf("v%d -> v%d %s", c.PreviousVersion, c.Version, c.Mode)
		switch c.Kind {
		case detect.SyncAdd:
			mark, what = "+", fmt.Sprintf("v%d %s", c.Version, c.Mode)
		case detect.SyncRemove:
			mark, what = "-", "no file"
		case detect.SyncRelease:
			mark, what = "-", "no file: ships with siem-go, so it goes back to the web instead of being removed"
		case detect.SyncMode:
			what = fmt.Sprintf("v%d -> v%d %s -> %s", c.PreviousVersion, c.Version, c.PreviousMode, c.Mode)
		case detect.SyncRevive, detect.SyncManage, detect.SyncUpdate:
		}
		if _, err := fmt.Fprintf(out, "%s %s\t%s\t%s\n", mark, cell(c.ID), c.Kind, what); err != nil {
			return err
		}
		if !lines || c.Previous == "" || c.Source == "" || c.Previous == c.Source {
			continue
		}
		for _, l := range textdiff.Lines(textdiff.Split(c.Previous), textdiff.Split(c.Source)) {
			if l.Mark == textdiff.Same {
				continue
			}
			if _, err := fmt.Fprintf(out, "    %s %s\n", l.Mark, cell(l.Text)); err != nil {
				return err
			}
		}
	}
	for _, id := range plan.Kept {
		if _, err := fmt.Fprintf(out, "kept %s: managed by Git but no file; add -prune to remove it\n", cell(id)); err != nil {
			return err
		}
	}
	return nil
}

// releaseRule chạy `siemctl rule release <id>`: trả một luật do Git quản về cho web, kèm một dòng kiểm toán. Luật vốn không
// do Git quản thì không đổi gì.
func releaseRule(ctx context.Context, id string, env []string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	released := false
	err = audited(ctx, conn, env, actionRuleRelease, id, func(tx pgx.Tx, _ *audit.Entry) error {
		var err error
		if released, err = detect.Release(ctx, tx, id); err == nil && !released {
			return audit.ErrNoChange
		}
		return err
	})
	if errors.Is(err, detect.ErrNoRule) {
		return &UsageError{Err: fmt.Errorf("%w: %q", err, id)}
	}
	if err != nil {
		return err
	}
	message := "released: the web can edit it again; the next \"rule sync\" takes it back"
	if !released {
		message = "not managed by Git: nothing to do"
	}
	_, err = fmt.Fprintln(out, message)
	return err
}

// visibleLines giữ các dòng của một thông báo nhiều chỗ sai mà thoát ký tự điều khiển trong từng dòng: tên tệp và giá trị
// trong đó do người viết tệp đặt (T-42).
func visibleLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = visible(lines[i])
	}
	return strings.Join(lines, "\n")
}
