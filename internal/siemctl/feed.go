package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
)

// `siemctl feed`: bật, tắt danh sách tải và đặt khoá của nguồn (LLD 12 mục 3.11.2, ADR-0056). Trang quản trị làm đúng
// những việc này, cùng tên việc kiểm toán.

// feedCommand là một lệnh feed đã đọc xong đối số.
type feedCommand struct {
	verb   string
	feed   lookup.Feed // zero với "list"
	accept bool        // enable: người gõ nói đã đọc điều khoản
	alert  bool        // enable: chuyển luật dùng danh sách này sang cảnh báo
}

// parseFeed đọc phần đứng sau `siemctl feed`. Mọi lỗi là dùng sai, trả trước khi mở kết nối nào.
func parseFeed(args []string, feeds []lookup.Feed) (feedCommand, error) {
	if len(args) == 0 {
		return feedCommand{}, errors.New(usage)
	}
	cmd, rest := feedCommand{verb: args[0]}, args[1:]
	switch cmd.verb {
	case "list":
		if len(rest) > 0 {
			return cmd, errors.New(usage)
		}
		return cmd, nil
	case "enable", "disable", "key":
	default:
		return cmd, errors.New(usage)
	}
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return cmd, fmt.Errorf("feed %s needs a list name; %s", cmd.verb, usage)
	}
	name := rest[0]
	i := slices.IndexFunc(feeds, func(f lookup.Feed) bool { return f.Name == name })
	if i < 0 {
		names := make([]string, len(feeds))
		for j, f := range feeds {
			names[j] = f.Name
		}
		return cmd, fmt.Errorf("there is no list %q; the lists are %s", name, strings.Join(names, ", "))
	}
	cmd.feed, rest = feeds[i], rest[1:]
	flags := newFlags("siemctl feed " + cmd.verb)
	if cmd.verb == "enable" {
		flags.BoolVar(&cmd.accept, "accept-terms", false, "you have read the terms of the list and accept them")
		flags.BoolVar(&cmd.alert, "alert", true, "switch the record-only rules that use this list to alert")
	}
	if err := parseFlags(flags, rest, 0); err != nil {
		return cmd, err
	}
	if cmd.verb == "key" && !cmd.feed.NeedsKey() {
		return cmd, fmt.Errorf("list %s needs no key", name)
	}
	return cmd, nil
}

// runFeed chạy `siemctl feed ...` bằng tài khoản quản trị. Bảng của list ra out; lời báo, điều khoản và câu hỏi ra
// errOut. Mỗi lần đổi ghi một dòng kiểm toán trong cùng giao dịch.
func runFeed(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	feeds, err := lookup.Feeds(shipped.Feeds)
	if err != nil {
		return err
	}
	cmd, err := parseFeed(args, feeds)
	if err != nil {
		return &UsageError{Err: err}
	}
	if cmd.verb == "enable" && !cmd.accept {
		printTerms(errOut, cmd.feed)
		return &UsageError{Err: errors.New("read the terms above, then add -accept-terms")}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	switch cmd.verb {
	case "enable":
		return enableFeed(ctx, conn, env, cmd, errOut)
	case "disable":
		return disableFeed(ctx, conn, env, cmd.feed.Name, errOut)
	case "key":
		return setFeedKey(ctx, conn, env, cmd.feed.Name, in, errOut)
	}
	return listFeeds(ctx, conn, feeds, out)
}

// printTerms in điều khoản và lời ghi công của f, để người bật đọc trước khi nhận.
func printTerms(errOut io.Writer, f lookup.Feed) {
	_, _ = fmt.Fprintf(errOut, "%s\n%s\nĐiều khoản: %s\nGhi công: %s\n", f.Title, f.Terms, f.TermsURL, f.Attribution)
}

// enableFeed bật danh sách, ghi ai nhận điều khoản nào, và chuyển luật dùng bảng của nó sang cảnh báo khi được yêu cầu.
// Cả việc nằm trong một giao dịch: không có chuyện danh sách bật mà luật chưa đổi, hay luật đổi mà kiểm toán thiếu.
func enableFeed(ctx context.Context, conn *pgx.Conn, env []string, cmd feedCommand, errOut io.Writer) error {
	var switched []detect.Switched
	var managed []string
	actor := operator(env)
	err := audited(ctx, conn, env, lookup.ActionFeedEnable, cmd.feed.Name, func(tx pgx.Tx, e *audit.Entry) error {
		store := lookup.NewStore(tx, nil)
		if err := store.EnableFeed(ctx, cmd.feed.Name, actor, cmd.feed.TermsDigest()); err != nil {
			return err
		}
		if cmd.alert {
			var err error
			if switched, managed, err = detect.SwitchToAlert(ctx, tx, cmd.feed.Table, actor); err != nil {
				return err
			}
		}
		e.Detail = map[string]any{"terms": cmd.feed.TermsDigest(), "alert": cmd.alert}
		for _, s := range switched {
			if err := audit.Append(ctx, tx, audit.Entry{
				Actor: actor, Action: actionRuleMode, Object: s.RuleID, Result: audit.OK,
				Detail: map[string]any{
					"from": s.Switch.Change.From, "to": s.Switch.Change.To, "mode_from": s.Switch.From, "mode_to": detect.ModeAlert,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "list %s is on; jobs downloads it within a minute. Check with siemctl feed list\n", cmd.feed.Name)
	for _, s := range switched {
		_, _ = fmt.Fprintf(errOut, "rule %s now raises alerts\n", s.RuleID)
	}
	for _, id := range managed {
		_, _ = fmt.Fprintf(errOut, "rule %s is managed by Git and stays record-only\n", id)
	}
	return nil
}

// disableFeed tắt danh sách name; dải của nó rời bảng ở lượt sau của jobs. Tắt một danh sách đang tắt không ghi gì.
func disableFeed(ctx context.Context, conn *pgx.Conn, env []string, name string, errOut io.Writer) error {
	changed := false
	err := audited(ctx, conn, env, lookup.ActionFeedDisable, name, func(tx pgx.Tx, _ *audit.Entry) error {
		var err error
		if changed, err = lookup.NewStore(tx, nil).DisableFeed(ctx, name); err == nil && !changed {
			return audit.ErrNoChange
		}
		return err
	})
	if err != nil {
		return err
	}
	if !changed {
		_, _ = fmt.Fprintf(errOut, "list %s is already off\n", name)
		return nil
	}
	_, _ = fmt.Fprintf(errOut, "list %s is off; its ranges leave the table within a minute\n", name)
	return nil
}

// setFeedKey hỏi khoá của nguồn, niêm bằng khoá bản cài và cất. Khoá không nhận trên dòng lệnh, không in ra, không vào
// kiểm toán (T-11).
func setFeedKey(ctx context.Context, conn *pgx.Conn, env []string, name string, in Stdin, errOut io.Writer) error {
	sealKey, err := installKey(ctx, conn, env)
	if err != nil {
		return err
	}
	secret, err := askSecret(ctx, in, errOut, "Key of list "+name)
	if err != nil {
		return err
	}
	if err := lookup.CheckKey(secret); err != nil {
		return &UsageError{Err: err}
	}
	sealed := sealKey.Seal([]byte(secret.Reveal()), lookup.FeedKeyBinding(name)...)
	err = audited(ctx, conn, env, lookup.ActionFeedKey, name, func(tx pgx.Tx, _ *audit.Entry) error {
		return lookup.NewStore(tx, nil).SetFeedKey(ctx, name, sealed)
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "key of list %s is stored\n", name)
	return nil
}

// listFeeds in mọi danh sách đi kèm: bật hay tắt, bản đang giữ và lần hỏng gần nhất.
func listFeeds(ctx context.Context, conn *pgx.Conn, feeds []lookup.Feed, out io.Writer) error {
	states, err := lookup.NewStore(conn, nil).FeedStates(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "LIST\tTABLE\tSTATE\tRANGES\tRECEIVED\tDATED\tPROBLEM")
	for _, f := range feeds {
		s := states[f.Name]
		state, ranges, received, dated, problem := "off", "-", "-", "-", "-"
		if s.Enabled {
			state = "on"
		}
		if !s.ReceivedAt.IsZero() {
			ranges, received = fmt.Sprint(s.Ranges), s.ReceivedAt.UTC().Format(time.RFC3339)
			dated = s.Stated.UTC().Format(time.DateOnly)
		}
		switch {
		case s.Rejected != "":
			problem = "rejected: " + string(s.Rejected)
		case s.Failures > 0:
			problem = fmt.Sprintf("download failed %d times", s.Failures)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", f.Name, f.Table, state, ranges, received, dated, problem)
	}
	return w.Flush()
}
