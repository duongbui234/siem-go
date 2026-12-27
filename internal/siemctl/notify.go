package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// `siemctl notify`: khai kênh gửi và xem hộp thư chờ (LLD 06 mục 3.7).

// testWithin là hạn chờ tin thử: một nhịp tìm tin của jobs, một lần gửi, và dư ra cho máy chủ thư chậm.
const testWithin = 40 * time.Second

// notifyCommand là một lệnh notify đã phân tích xong, chưa chạm kho.
type notifyCommand struct {
	verb, name string
	kind       notify.Kind
	target     string             // -target nguyên văn; với email nó là người nhận
	email      notify.EmailTarget // các cờ riêng của email đã gõ; ô rỗng là không gõ
	change     notify.Change      // Target do run điền, vì với update nó phải ghép với đích đang có
	askSecret  bool               // update: gõ -secret
}

// parseNotify đọc phần đứng sau `siemctl notify`. Mọi lỗi là dùng sai, trả trước khi mở kết nối nào.
func parseNotify(args []string) (notifyCommand, error) {
	if len(args) == 0 {
		return notifyCommand{}, errors.New(usage)
	}
	cmd, rest := notifyCommand{verb: args[0]}, args[1:]
	switch cmd.verb {
	case "list":
	case "add", "update", "test", "retry", "drop":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return cmd, fmt.Errorf("notify %s needs a channel name before its flags; %s", cmd.verb, usage)
		}
		cmd.name, rest = rest[0], rest[1:]
	default:
		return cmd, errors.New(usage)
	}
	if cmd.verb != "add" && cmd.verb != "update" {
		if len(rest) > 0 {
			return cmd, fmt.Errorf("unexpected argument %q; %s", rest[0], usage)
		}
		return cmd, nil
	}

	flags := newFlags("siemctl notify " + cmd.verb)
	if cmd.verb == "add" {
		flags.StringVar((*string)(&cmd.kind), "kind", "", "email, telegram, slack or webhook")
	} else {
		flags.BoolVar(&cmd.askSecret, "secret", false, "enter the secret again")
	}
	flags.StringVar(&cmd.target, "target", "", "where to send: a mail address or a Telegram chat id; slack and webhook ask for their address, because it is a secret")
	flags.StringVar(&cmd.email.Server, "server", "", "email only: mail server as host:port, for example smtp.gmail.com:587")
	flags.StringVar(&cmd.email.User, "user", "", "email only: login name on the mail server (default: the target)")
	flags.StringVar(&cmd.email.From, "from", "", "email only: sender address (default: the login name)")
	severity := flags.Int("min-severity", 1, "lowest alert severity to send, 1 to 5")
	urgent := flags.Bool("urgent-only", false, "only send urgent issues of siem-go itself")
	enabled := flags.Bool("enabled", true, "whether the channel is used")
	if err := parseFlags(flags, rest, 0); err != nil {
		return cmd, err
	}
	flags.Visit(func(f *flag.Flag) { // chỉ cờ người dùng đã gõ
		switch f.Name {
		case "min-severity":
			cmd.change.MinSeverity = severity
		case "urgent-only":
			cmd.change.UrgentOnly = urgent
		case "enabled":
			cmd.change.Enabled = enabled
		}
	})
	if cmd.verb == "update" {
		if cmd.target == "" && cmd.email == (notify.EmailTarget{}) && cmd.change == (notify.Change{}) && !cmd.askSecret {
			return cmd, fmt.Errorf("notify update has nothing to change; %s", usage)
		}
		return cmd, nil
	}
	kind, ok := channelKinds[cmd.kind]
	if !ok {
		return cmd, fmt.Errorf("notify add needs -kind email, telegram, slack or webhook; %s", usage)
	}
	if cmd.kind != notify.Email && cmd.email != (notify.EmailTarget{}) {
		return cmd, fmt.Errorf("-server, -user and -from are only for -kind email; %s", usage)
	}
	return cmd, kind.prepare(&cmd)
}

// channelKind là cách siemctl hỏi về một loại kênh.
type channelKind struct {
	// prepare kiểm các cờ của `notify add` và điền phần không gõ.
	prepare func(cmd *notifyCommand) error
	// ask hỏi bí mật của kênh gửi tới target, và trả đích đi với nó: với webhook, đích nằm ngay trong địa chỉ vừa nhập.
	ask func(ctx context.Context, in Stdin, errOut io.Writer, target string) (string, logging.Secret, error)
}

// channelKinds là mọi loại kênh mà siemctl khai được.
var channelKinds = map[notify.Kind]channelKind{
	notify.Email:    {prepare: prepareEmail, ask: askOne(mailboxPassword)},
	notify.Telegram: {prepare: prepareTelegram, ask: askOne(func(target string) string { return "Token of the bot that writes to chat " + target })},
	notify.Slack:    {prepare: prepareSlack, ask: askOne(func(string) string { return "Incoming webhook address from Slack, the whole https:// line" })},
	notify.Webhook:  {prepare: prepareWebhook, ask: askWebhook},
}

// prepareEmail ghép người nhận, máy chủ và tên đăng nhập thành một đích.
func prepareEmail(cmd *notifyCommand) error {
	if cmd.target == "" || cmd.email.Server == "" {
		return fmt.Errorf("notify add -kind email needs -target and -server; %s", usage)
	}
	cmd.email.To = cmd.target
	if cmd.email.User == "" {
		cmd.email.User = cmd.email.To
	}
	cmd.target = cmd.email.String()
	return notify.CheckTarget(notify.Email, cmd.target)
}

// prepareTelegram đặt hai mặc định riêng của điện thoại: kêu lúc ba giờ sáng thì phải đáng, nên không gõ gì thì chỉ nhận cảnh báo từ mức cao và sự cố gấp (G2-18).
func prepareTelegram(cmd *notifyCommand) error {
	if cmd.change.MinSeverity == nil {
		cmd.change.MinSeverity = new(4)
	}
	if cmd.change.UrgentOnly == nil {
		cmd.change.UrgentOnly = new(true)
	}
	return notify.CheckTarget(notify.Telegram, cmd.target)
}

// prepareSlack điền máy chủ duy nhất của Slack.
func prepareSlack(cmd *notifyCommand) error {
	if cmd.target == "" {
		cmd.target = notify.SlackHost
	}
	return notify.CheckTarget(notify.Slack, cmd.target)
}

// prepareWebhook từ chối -target: địa chỉ thường mang token, nên nó được hỏi như một bí mật chứ không nằm trên dòng lệnh.
func prepareWebhook(cmd *notifyCommand) error {
	if cmd.target != "" {
		return fmt.Errorf("notify add -kind webhook takes no -target: it asks for the address, which often carries a token; %s", usage)
	}
	return nil
}

// askOne trả hàm hỏi đúng một bí mật; what nói bí mật đó là gì.
func askOne(what func(target string) string) func(context.Context, Stdin, io.Writer, string) (string, logging.Secret, error) {
	return func(ctx context.Context, in Stdin, errOut io.Writer, target string) (string, logging.Secret, error) {
		secret, err := askSecret(ctx, in, errOut, what(target))
		return target, secret, err
	}
}

// mailboxPassword nói mật khẩu nào đang được hỏi.
func mailboxPassword(target string) string {
	if t, err := notify.ParseEmailTarget(target); err == nil {
		return "Password of " + t.User + " on " + t.Server
	}
	return "Password of the mailbox"
}

// askWebhook hỏi địa chỉ rồi khoá ký. Ở terminal là hai câu hỏi; từ script là một dòng stdin, "địa chỉ khoá", cách nhau một dấu cách.
func askWebhook(ctx context.Context, in Stdin, errOut io.Writer, _ string) (string, logging.Secret, error) {
	if in.Secret == nil {
		both, err := askSecret(ctx, in, errOut, "")
		if err != nil {
			return "", "", err
		}
		address, key, _ := strings.Cut(both.Reveal(), " ")
		return notify.WebhookSecret(logging.Secret(address), logging.Secret(strings.TrimSpace(key)))
	}
	address, err := askSecret(ctx, in, errOut, "Webhook address, the whole https:// line")
	if err != nil {
		return "", "", err
	}
	key, err := askSecret(ctx, in, errOut, "Signing key shared with that webhook")
	if err != nil {
		return "", "", err
	}
	return notify.WebhookSecret(address, key)
}

// runNotify chạy `siemctl notify ...`; args là phần đứng sau "notify". Bảng của list ra out; câu hỏi và lời báo ra errOut. Cần tài khoản quản trị PostgreSQL; add và update còn cần SIEM_INSTALL_KEY.
func runNotify(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	cmd, err := parseNotify(args)
	if err != nil {
		return &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	switch cmd.verb {
	case "add", "update":
		key, err := installKey(ctx, conn, env)
		if err != nil {
			return err
		}
		if cmd.verb == "add" {
			return cmd.add(ctx, conn, env, key, in, errOut)
		}
		return cmd.update(ctx, conn, env, key, in, errOut)
	case "test":
		start := time.Now()
		id, err := sendTest(ctx, conn, env, cmd.name, testWithin)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(errOut, "sent through %s in %s; the message carries the id %s\n", cmd.name, time.Since(start).Truncate(100*time.Millisecond), id)
	case "retry":
		var n int64
		// Kể cả khi không tin nào đang chờ, lệnh này vẫn bỏ quãng lùi của kênh, nên luôn ghi.
		err := audited(ctx, conn, env, "notify.retry", cmd.name, func(tx pgx.Tx, e *audit.Entry) (err error) {
			n, err = notify.Retry(ctx, tx, cmd.name)
			e.Detail = map[string]int64{"messages": n}
			return err
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(errOut, "%d waiting messages of %s will be tried again within seconds\n", n, cmd.name)
	case "drop":
		var n int64
		err := audited(ctx, conn, env, "notify.drop", cmd.name, func(tx pgx.Tx, e *audit.Entry) (err error) {
			if n, err = notify.Drop(ctx, tx, cmd.name); err != nil {
				return err
			}
			if n == 0 {
				return audit.ErrNoChange
			}
			e.Detail = map[string]int64{"messages": n}
			return nil
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(errOut, "%d waiting messages of %s dropped; they stay in siem.outbox\n", n, cmd.name)
	default: // "list": parseNotify không nhận từ nào khác
		return listChannels(ctx, conn, out)
	}
	return nil
}

// sendTest đưa một tin thử cho kênh name vào hộp chờ cùng dòng kiểm toán, rồi chờ jobs gửi nó tối đa within. Cho
// `notify test` và `smoke`. Kiểm toán ghi việc đã đưa tin vào, không phải tin có tới nơi không.
func sendTest(ctx context.Context, conn *pgx.Conn, env []string, name string, within time.Duration) (uuid.UUID, error) {
	var m notify.TestMessage
	err := audited(ctx, conn, env, "notify.test", name, func(tx pgx.Tx, e *audit.Entry) (err error) {
		m, err = notify.QueueTest(ctx, tx, name)
		e.Detail = map[string]string{"message": m.ID.String()}
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return m.ID, m.Await(ctx, conn, within)
}

// installKey đọc SIEM_INSTALL_KEY và đòi nó đúng là khoá của bản cài này. Khoá nhầm mà vẫn dùng thì bí mật vừa nhập không bao giờ mở ra được, và chỉ jobs biết điều đó, lúc có tin đầu tiên phải gửi.
func installKey(ctx context.Context, conn *pgx.Conn, env []string) (secretbox.Key, error) {
	raw := logging.Secret(envVars(env)["SIEM_INSTALL_KEY"])
	if raw == "" {
		return secretbox.Key{}, &UsageError{Err: errors.New("missing environment variables: SIEM_INSTALL_KEY")}
	}
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		return key, &UsageError{Err: fmt.Errorf("SIEM_INSTALL_KEY: %w", err)}
	}
	identity, found, err := install.Load(ctx, conn)
	if err != nil {
		return key, err
	}
	if !found {
		return key, errors.New("this database has no install id: run siemctl migrate up")
	}
	check, err := install.KeyCheck(ctx, conn)
	if err != nil {
		return key, err
	}
	return key, install.VerifyKey(check, identity.ID, key)
}

// add khai kênh rồi nói việc nên làm tiếp.
func (cmd notifyCommand) add(ctx context.Context, conn *pgx.Conn, env []string, key secretbox.Key, in Stdin, errOut io.Writer) error {
	c := notify.Channel{Name: cmd.name, Kind: cmd.kind, MinSeverity: 1, Enabled: true}
	if cmd.change.MinSeverity != nil {
		c.MinSeverity = *cmd.change.MinSeverity
	}
	if cmd.change.UrgentOnly != nil {
		c.UrgentOnly = *cmd.change.UrgentOnly
	}
	if cmd.change.Enabled != nil {
		c.Enabled = *cmd.change.Enabled
	}
	target, secret, err := channelKinds[c.Kind].ask(ctx, in, errOut, cmd.target)
	if err != nil {
		return channelUsage(err)
	}
	c.Target = target
	// Chi tiết không mang đích: địa chỉ của webhook và Slack là bí mật, và kiểm toán không ai xoá được.
	err = audited(ctx, conn, env, "notify.add", c.Name, func(tx pgx.Tx, e *audit.Entry) error {
		e.Detail = map[string]any{"kind": c.Kind, "min_severity": c.MinSeverity, "urgent_only": c.UrgentOnly, "enabled": c.Enabled}
		return notify.Add(ctx, tx, key, c, secret)
	})
	if err != nil {
		return channelUsage(err)
	}
	if !c.Enabled {
		_, _ = fmt.Fprintf(errOut, "channel %s added but not used; turn it on with `siemctl notify update %s -enabled`\n", cmd.name, cmd.name)
		return nil
	}
	_, _ = fmt.Fprintf(errOut, "channel %s added; try it with `siemctl notify test %s`\n", cmd.name, cmd.name)
	return nil
}

// update ghép phần đã gõ vào đích đang có rồi ghi. Đích đổi thì hỏi lại bí mật.
func (cmd notifyCommand) update(ctx context.Context, conn *pgx.Conn, env []string, key secretbox.Key, in Stdin, errOut io.Writer) error {
	old, err := notify.Find(ctx, conn, cmd.name)
	if err != nil {
		return err
	}
	target, err := cmd.newTarget(old)
	if err != nil {
		return &UsageError{Err: err}
	}
	change := cmd.change
	change.Target = &target
	if cmd.askSecret || target != old.Target {
		at, secret, err := channelKinds[old.Kind].ask(ctx, in, errOut, target)
		if err != nil {
			return channelUsage(err)
		}
		change.Target, change.Secret = &at, &secret
	}
	var debt notify.Debt
	err = audited(ctx, conn, env, "notify.update", cmd.name, func(tx pgx.Tx, e *audit.Entry) (err error) {
		if debt, err = notify.Update(ctx, tx, key, cmd.name, change); err != nil {
			return err
		}
		e.Detail = channelChangeDetail(old, change, debt)
		return nil
	})
	if err != nil {
		return channelUsage(err)
	}
	on := old.Enabled
	if change.Enabled != nil {
		on = *change.Enabled
	}
	switch {
	case on:
		_, _ = fmt.Fprintf(errOut, "channel %s updated; its waiting messages will be tried again within seconds\n", cmd.name)
	case debt.Kept > 0:
		_, _ = fmt.Fprintf(errOut, "channel %s updated and off; its %d waiting messages stay with it, because no other channel is on\n", cmd.name, debt.Kept)
	default:
		_, _ = fmt.Fprintf(errOut, "channel %s updated and off; %d waiting messages went to the other channels\n", cmd.name, debt.Moved)
	}
	return nil
}

// newTarget trả đích của kênh old sau khi ghép những cờ đã gõ. Email ghép từng phần: đổi người nhận thì máy chủ giữ nguyên. Đích của webhook chỉ đổi được bằng -secret, vì nó nằm trong địa chỉ.
func (cmd notifyCommand) newTarget(old notify.Channel) (string, error) {
	if old.Kind != notify.Email {
		if cmd.email != (notify.EmailTarget{}) {
			return "", fmt.Errorf("-server, -user and -from are only for email channels, %s is %s", old.Name, old.Kind)
		}
		target := old.Target
		if cmd.target != "" {
			if old.Kind == notify.Webhook {
				return "", fmt.Errorf("%s is a webhook: use -secret, which asks for the whole address again", old.Name)
			}
			target = cmd.target
		}
		return target, notify.CheckTarget(old.Kind, target)
	}
	t, err := notify.ParseEmailTarget(old.Target)
	if err != nil {
		return "", err
	}
	for _, f := range []struct{ old, typed *string }{
		{&t.To, &cmd.target}, {&t.Server, &cmd.email.Server}, {&t.User, &cmd.email.User}, {&t.From, &cmd.email.From},
	} {
		if *f.typed != "" {
			*f.old = *f.typed
		}
	}
	return t.String(), notify.CheckTarget(notify.Email, t.String())
}

// askSecret hỏi một bí mật: ở terminal thì không hiện chữ gõ ra, còn script thì đưa nó vào stdin. Không bao giờ nhận trên dòng lệnh, nơi `ps` và lịch sử của shell đều thấy.
func askSecret(ctx context.Context, in Stdin, errOut io.Writer, what string) (secret logging.Secret, err error) {
	switch {
	case in.Secret != nil:
		_, _ = fmt.Fprintf(errOut, "%s (not shown): ", what)
		secret, err = in.Secret(ctx)
		_, _ = fmt.Fprintln(errOut)
	case in.Reader != nil:
		var text string
		text, err = in.line(ctx)
		secret = logging.Secret(text)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if secret == "" {
		return "", &UsageError{Err: errors.New("no secret given: type it at the prompt, or feed it to stdin")}
	}
	return secret, nil
}

// channelUsage đổi lỗi "giá trị bị từ chối" thành UsageError (mã thoát 2).
func channelUsage(err error) error {
	if errors.Is(err, notify.ErrBadChannel) || errors.Is(err, notify.ErrSecretNeeded) {
		return &UsageError{Err: err}
	}
	return err
}

// listChannels in mỗi kênh một dòng: gửi tới đâu, nhận những gì, còn nợ bao nhiêu tin, và lần hỏng gần nhất. Không bao giờ in bí mật.
func listChannels(ctx context.Context, conn *pgx.Conn, out io.Writer) error {
	channels, err := notify.Channels(ctx, conn)
	if err != nil {
		return err
	}
	owed, err := notify.Backlogs(ctx, conn)
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		_, err := fmt.Fprintln(out, "Chưa có kênh nào: siem-go hỏng hay có cảnh báo thì không ai được báo. Thêm bằng siemctl notify add")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(w, "KÊNH\tLOẠI\tGỬI TỚI\tNHẬN\tCÒN NỢ\tLẦN CUỐI ĐƯỢC\tTÌNH TRẠNG")
	for _, c := range channels {
		gets := fmt.Sprintf("cảnh báo từ mức %d, mọi sự cố", c.MinSeverity)
		if c.UrgentOnly {
			gets = fmt.Sprintf("cảnh báo từ mức %d, sự cố gấp", c.MinSeverity)
		}
		debt, last, state := "0", "chưa lần nào", "tốt"
		if b := owed[c.ID]; b.Waiting > 0 {
			debt = fmt.Sprintf("%d, từ %s trước", b.Waiting, ago(time.Since(b.Oldest)))
		}
		if c.LastOK != nil {
			last = ago(time.Since(*c.LastOK)) + " trước"
		}
		switch {
		case !c.Enabled:
			state = "đã tắt"
		case c.Red() && c.LastError != nil:
			state = fmt.Sprintf("ĐỎ, hỏng %d lần liền: %s", c.Failures, *c.LastError)
		case c.Failures > 0 && c.LastError != nil:
			state = fmt.Sprintf("hỏng %d lần liền: %s", c.Failures, *c.LastError)
		case c.LastOK == nil:
			state = "chưa thử"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Name, c.Kind, cell(c.Target), gets, debt, last, state)
	}
	return w.Flush()
}

// channelChangeDetail là chi tiết kiểm toán của `notify update`: tên những phần đã đổi, giá trị của các phần không
// bí mật, và số tin đã chuyển đi hay còn lại. Đích và bí mật chỉ ghi là "đã đổi".
func channelChangeDetail(old notify.Channel, c notify.Change, debt notify.Debt) map[string]any {
	detail := map[string]any{}
	if c.Target != nil && *c.Target != old.Target {
		detail["target"] = "changed"
	}
	if c.Secret != nil {
		detail["secret"] = "changed"
	}
	if c.MinSeverity != nil {
		detail["min_severity"] = *c.MinSeverity
	}
	if c.UrgentOnly != nil {
		detail["urgent_only"] = *c.UrgentOnly
	}
	if c.Enabled != nil {
		detail["enabled"] = *c.Enabled
	}
	if debt.Moved != 0 || debt.Kept != 0 {
		detail["messages_moved"], detail["messages_kept"] = debt.Moved, debt.Kept
	}
	return detail
}
