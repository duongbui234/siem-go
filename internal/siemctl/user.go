package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Người và vai trò (LLD 07 mục 3.3, 3.5). Tới khi có trang quản trị (3A đợt 3), siemctl là chỗ duy nhất tạo người và
// đổi quyền. Mật khẩu không bao giờ nhận qua tham số dòng lệnh, vì ai trên máy cũng đọc được tham số bằng `ps`.

// maxPasswordInput là số byte đọc tối đa cho một mật khẩu từ -password-stdin: dài hơn mọi mật khẩu hợp lệ, nên phần bị
// cắt chỉ có thể làm nó bị từ chối vì quá dài.
const maxPasswordInput = 4096

// stringList là cờ lặp lại được: mỗi lần -source thêm một phần tử. Chưa đưa lần nào thì là nil.
type stringList []string

// String cài flag.Value; flag chỉ dùng nó để in giá trị mặc định.
func (l *stringList) String() string { return strings.Join(*l, ",") }

// Set cài flag.Value: thêm một giá trị. Chuỗi rỗng bị từ chối, vì gần như chắc là biến trong script chưa có giá trị.
func (l *stringList) Set(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	*l = append(*l, v)
	return nil
}

// runRole chạy `siemctl role create|update|list`; args là phần đứng sau "role". Lệnh đổi ghi một dòng kiểm toán cùng
// giao dịch; update không đổi gì thì không có dòng. Dùng sai là *UsageError và chưa mở kết nối nào.
func runRole(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	usageErr := &UsageError{Err: errors.New(usage)}
	if len(args) == 0 {
		return usageErr
	}
	var (
		verb, name, like string
		sources          stringList
		allSources       bool
	)
	verb = args[0]
	switch verb {
	case "list":
		if len(args) != 1 {
			return usageErr
		}
	case "create", "update":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return usageErr
		}
		name = args[1]
		flags := newFlags("siemctl role " + verb)
		flags.StringVar(&like, "like", "", "give it the permissions of this built-in role: viewer or analyst")
		flags.Var(&sources, "source", "limit it to this source; repeat for more")
		if verb == "update" {
			flags.BoolVar(&allSources, "all-sources", false, "remove the source limit")
		}
		if err := parseFlags(flags, args[2:], 0); err != nil {
			return err
		}
		if verb == "create" && like == "" {
			return &UsageError{Err: fmt.Errorf("role create needs -like viewer or -like analyst; %s", usage)}
		}
		if allSources && sources != nil {
			return &UsageError{Err: errors.New("give either -source or -all-sources, not both")}
		}
		if verb == "update" && like == "" && sources == nil && !allSources {
			return &UsageError{Err: fmt.Errorf("role update needs -like, -source or -all-sources; %s", usage)}
		}
	default:
		return usageErr
	}

	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	detail := map[string]any{}
	if like != "" {
		detail["like"] = like
	}
	switch {
	case sources != nil:
		detail["sources"] = []string(sources)
	case allSources || verb == "create":
		detail["sources"] = "all"
	}

	switch verb {
	case "list":
		roles, err := auth.NewStore(conn).Roles(ctx)
		if err != nil {
			return err
		}
		return printRoles(out, roles)
	case "create":
		err := audited(ctx, conn, env, "role.create", name, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = detail
			return auth.NewStore(tx).CreateRole(ctx, name, like, sources)
		})
		if err != nil {
			return roleError(name, err)
		}
		_, _ = fmt.Fprintf(errOut, "created role %s\n", name)
	default:
		var changed bool
		err := audited(ctx, conn, env, "role.update", name, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = detail
			change := auth.RoleChange{Like: like, Sources: sources, AllSources: allSources}
			var err error
			if changed, err = auth.NewStore(tx).UpdateRole(ctx, name, change); err != nil {
				return err
			}
			if !changed {
				return audit.ErrNoChange
			}
			return nil
		})
		if err != nil {
			return roleError(name, err)
		}
		if !changed {
			_, _ = fmt.Fprintf(errOut, "role %s already is that way; nothing changed\n", name)
			return nil
		}
		_, _ = fmt.Fprintf(errOut, "updated role %s; it applies to the next request of everyone who has it\n", name)
	}
	return nil
}

// roleError thêm vào lỗi của Store điều người vận hành làm tiếp được. Mã thoát vẫn theo lỗi gốc.
func roleError(name string, err error) error {
	switch {
	case errors.Is(err, auth.ErrExists):
		return fmt.Errorf("role %q: %w; to change it use `siemctl role update %s`", name, err, name)
	case errors.Is(err, auth.ErrUnknownSource):
		return fmt.Errorf("%w; `siemctl source list` shows the sources", err)
	}
	return err
}

// printRoles in mọi vai trò, cột thẳng hàng. SOURCES là "all" khi không giới hạn, "none" khi không thấy nguồn nào.
func printRoles(out io.Writer, roles []auth.Role) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ROLE\tBUILT-IN\tPERMISSIONS\tSOURCES")
	for _, r := range roles {
		builtin := "no"
		if r.Builtin {
			builtin = "yes"
		}
		perms := make([]string, 0, len(r.Permissions()))
		for _, p := range r.Permissions() {
			perms = append(perms, string(p))
		}
		sources := strings.Join(r.Scope.Sources(), ",")
		if r.Scope.All() {
			sources = "all"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", visible(r.ID), builtin, orNone(strings.Join(perms, ",")), visible(orNone(sources)))
	}
	return w.Flush()
}

// orNone trả "none" cho danh sách rỗng, để cột không trống.
func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// userCommand là một lệnh `siemctl user` đã đọc xong dòng lệnh.
type userCommand struct {
	verb      string
	login     string // đã chuẩn hoá; trống với list
	role      string // của create và role
	fromStdin bool   // -password-stdin
	emergency bool   // -emergency của create: tài khoản khẩn cấp
	reissue   bool   // -reissue của first-admin: cấp lại mật khẩu đầu chưa ai đổi
	subject   string // -subject của link: mã người ở nhà cung cấp
	config    string // -config của link: tệp cấu hình của api, để biết nhà cung cấp nào
}

// parseUser đọc phần đứng sau "user". Lỗi là *UsageError và chưa mở kết nối nào.
func parseUser(args []string) (userCommand, error) {
	usageErr := &UsageError{Err: errors.New(usage)}
	var cmd userCommand
	if len(args) == 0 {
		return cmd, usageErr
	}
	cmd.verb = args[0]
	switch cmd.verb {
	case "list":
		if len(args) != 1 {
			return cmd, usageErr
		}
		return cmd, nil
	case "create", "password", "disable", "enable", "unlock", "mfa-remove", "role", "link", "unlink", "first-admin":
	default:
		return cmd, usageErr
	}
	rest := args[1:]
	// `user create -emergency <tên>`: cờ đứng trước tên cũng nhận, vì đó là cách tài liệu viết.
	if cmd.verb == "create" && len(rest) > 0 && rest[0] == "-emergency" {
		cmd.emergency, rest = true, rest[1:]
	}
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return cmd, usageErr
	}
	cmd.login, rest = auth.NormaliseLogin(rest[0]), rest[1:]
	switch cmd.verb {
	case "create", "password":
		flags := newFlags("siemctl user " + cmd.verb)
		flags.BoolVar(&cmd.fromStdin, "password-stdin", false, "read the password from standard input, one line")
		if cmd.verb == "create" {
			flags.StringVar(&cmd.role, "role", "", "role of the new user")
			flags.BoolVar(&cmd.emergency, "emergency", cmd.emergency, "create the emergency account: everything is generated and printed once")
		}
		if err := parseFlags(flags, rest, 0); err != nil {
			return cmd, err
		}
		if cmd.verb == "create" {
			switch {
			case cmd.emergency && cmd.role != "":
				return cmd, &UsageError{Err: errors.New("user create -emergency takes no -role: the emergency account is always an admin")}
			case cmd.emergency && cmd.fromStdin:
				return cmd, &UsageError{Err: errors.New("user create -emergency takes no -password-stdin: the password is generated")}
			case !cmd.emergency && cmd.role == "":
				return cmd, &UsageError{Err: fmt.Errorf("user create needs -role; %s", usage)}
			}
			if err := auth.CheckLogin(cmd.login); err != nil {
				return cmd, &UsageError{Err: fmt.Errorf("login %q: %w", cmd.login, err)}
			}
		}
	case "first-admin":
		flags := newFlags("siemctl user first-admin")
		flags.BoolVar(&cmd.reissue, "reissue", false, "set a new first password if this administrator has not changed it yet")
		if err := parseFlags(flags, rest, 0); err != nil {
			return cmd, err
		}
		if err := auth.CheckLogin(cmd.login); err != nil {
			return cmd, &UsageError{Err: fmt.Errorf("login %q: %w", cmd.login, err)}
		}
	case "role":
		if len(rest) != 1 {
			return cmd, usageErr
		}
		cmd.role = rest[0]
	case "link":
		flags := newFlags("siemctl user link")
		flags.StringVar(&cmd.subject, "subject", "", "the sub of this person at the identity provider, from the audit row of a refused sign-in")
		flags.StringVar(&cmd.config, "config", "", "configuration file of api, which names the identity provider")
		if err := parseFlags(flags, rest, 0); err != nil {
			return cmd, err
		}
		if cmd.subject == "" {
			return cmd, &UsageError{Err: fmt.Errorf("user link needs -subject; %s", usage)}
		}
	default:
		if len(rest) != 0 {
			return cmd, usageErr
		}
	}
	return cmd, nil
}

// runUser chạy `siemctl user ...`; args là phần đứng sau "user". Mỗi thay đổi ghi một dòng kiểm toán cùng giao dịch,
// làm lại không đổi gì thì không có dòng.
//
// mfa-remove là đường của người mất điện thoại (LLD 10 mục 3.1): nó gỡ mã hai lớp mà không cần mã nào, nên chỉ có ở
// đây, nơi người chạy đã cầm tài khoản quản trị PostgreSQL. Gỡ xong người đó đăng nhập bằng mật khẩu; quản trị bị ép
// đăng ký lại ngay.
//
// Với create và password: kiểm những gì đọc được trước (người, vai trò), rồi mới hỏi mật khẩu, rồi băm, rồi mới mở
// giao dịch. Không hỏi ai trong lúc giao dịch đang mở, và không bắt gõ hai lần một mật khẩu cho lệnh chắc chắn hỏng.
func runUser(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	cmd, err := parseUser(args)
	if err != nil {
		return err
	}
	var issuer string
	if cmd.verb == "link" {
		// Nhà cung cấp lấy từ cấu hình chứ không gõ tay: gõ sai một ký tự là nối vào một danh tính không ai có.
		cfg, err := config.Load(env, cmd.config)
		if err != nil {
			return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
		}
		if issuer = cfg.OIDC.Issuer; issuer == "" {
			return &UsageError{Err: errors.New("oidc.issuer is not set: give -config, naming the configuration file of api")}
		}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	if cmd.emergency {
		return createEmergency(ctx, conn, env, cmd.login, out, errOut)
	}
	if cmd.verb == "first-admin" {
		return firstAdmin(ctx, conn, env, cmd.login, cmd.reissue, out, errOut)
	}
	store := auth.NewStore(conn)

	switch cmd.verb {
	case "list":
		users, err := store.Users(ctx)
		if err != nil {
			return err
		}
		return printUsers(out, users, time.Now())
	case "create":
		if _, err := store.Role(ctx, cmd.role); err != nil {
			return fmt.Errorf("%w; `siemctl role list` shows the roles", err)
		}
		if _, err := store.User(ctx, cmd.login); err == nil {
			return fmt.Errorf("user %q: %w", cmd.login, auth.ErrExists)
		} else if !errors.Is(err, auth.ErrNotFound) {
			return err
		}
	case "password":
		if _, err := store.User(ctx, cmd.login); err != nil {
			return err
		}
	}

	var hash auth.PasswordHash
	if cmd.verb == "create" || cmd.verb == "password" {
		password, err := newPassword(ctx, in, errOut, cmd.login, cmd.fromStdin)
		if err != nil {
			return err
		}
		if hash, err = auth.HashPassword(cmd.login, password); err != nil {
			return err
		}
	}

	changed := true
	action := "user." + cmd.verb // link và unlink ra đúng auth.ActionUserLink, auth.ActionUserUnlink
	if cmd.verb == "mfa-remove" {
		action = auth.ActionRemoveTOTP // cùng tên với gỡ ở /me, để tìm trong kiểm toán một lần là thấy cả hai
	}
	err = audited(ctx, conn, env, action, cmd.login, func(tx pgx.Tx, e *audit.Entry) error {
		store := auth.NewStore(tx)
		var err error
		switch cmd.verb {
		case "create":
			e.Detail = map[string]string{"role": cmd.role}
			_, err = store.CreateUser(ctx, cmd.login, cmd.role, hash)
		case "password":
			err = store.SetPassword(ctx, cmd.login, hash)
		case "role":
			var previous string
			previous, err = store.SetRole(ctx, cmd.login, cmd.role)
			e.Detail = map[string]string{"from": previous, "to": cmd.role}
			changed = previous != cmd.role
		case "disable", "enable":
			changed, err = store.SetDisabled(ctx, cmd.login, cmd.verb == "disable")
		case "unlock":
			changed, err = store.Unlock(ctx, cmd.login)
		case "mfa-remove":
			changed, err = store.RemoveTOTP(ctx, cmd.login)
		case "link":
			e.Detail = map[string]string{"issuer": issuer, "subject": cmd.subject}
			changed, err = store.LinkOIDC(ctx, cmd.login, issuer, cmd.subject)
		case "unlink":
			changed, err = store.UnlinkOIDC(ctx, cmd.login)
		}
		if err == nil && !changed {
			return audit.ErrNoChange
		}
		return err
	})
	switch {
	case errors.Is(err, auth.ErrLastAdmin):
		return fmt.Errorf("user %q: %w; make someone else an admin first", cmd.login, err)
	case errors.Is(err, auth.ErrEmergency) && cmd.verb == "mfa-remove":
		return fmt.Errorf("user %q: %w: its second factor cannot be removed; create another emergency account, then disable this one", cmd.login, err)
	case errors.Is(err, auth.ErrEmergency) && cmd.verb == "link":
		return fmt.Errorf("user %q: %w: it cannot be linked, because it has to work when the identity provider is down", cmd.login, err)
	case errors.Is(err, auth.ErrEmergency):
		return fmt.Errorf("user %q: %w: it is always an admin", cmd.login, err)
	}
	if err != nil {
		return err
	}
	if !changed {
		_, _ = fmt.Fprintf(errOut, "user %s already is that way; nothing changed\n", cmd.login)
		return nil
	}
	done := map[string]string{
		"create": "created", "password": "set the password of", "role": "changed the role of",
		"disable": "disabled", "enable": "enabled", "unlock": "unlocked", "mfa-remove": "removed the second factor of",
		"link": "linked", "unlink": "unlinked",
	}
	_, _ = fmt.Fprintf(errOut, "%s %s\n", done[cmd.verb], cmd.login)
	if cmd.verb == "unlink" {
		_, _ = fmt.Fprintln(errOut, "note: with oidc on, they cannot sign in until linked again; with oidc off, set a password "+
			"with siemctl user password")
	}
	return nil
}

// createEmergency chạy `siemctl user create -emergency <login>` (LLD 10 mục 3.2): sinh mật khẩu, khoá TOTP và mã khôi
// phục, ghi tài khoản cùng dòng kiểm toán, rồi in cả bộ ra out đúng một lần. Cần SIEM_INSTALL_KEY đúng của bản cài vì
// khoá TOTP được niêm bằng nó; khoá nhầm thì tài khoản khẩn cấp không bao giờ vào được, và chỉ lộ ra lúc cần nó nhất.
func createEmergency(ctx context.Context, conn *pgx.Conn, env []string, login string, out, errOut io.Writer) error {
	key, err := installKey(ctx, conn, env)
	if err != nil {
		return err
	}
	// Hỏi trước để tên trùng báo ngay, không tốn phép băm; ràng buộc ở database vẫn là chỗ chặn thật.
	if _, err := auth.NewStore(conn).User(ctx, login); err == nil {
		return fmt.Errorf("user %q: %w", login, auth.ErrExists)
	} else if !errors.Is(err, auth.ErrNotFound) {
		return err
	}
	kit, err := auth.NewEmergencyKit(login)
	if err != nil {
		return err
	}
	err = audited(ctx, conn, env, auth.ActionUserCreate, login, func(tx pgx.Tx, e *audit.Entry) error {
		e.Detail = map[string]any{"role": auth.RoleAdmin, "emergency": true}
		_, err := auth.NewStore(tx).CreateEmergency(ctx, login, kit, key)
		return err
	})
	if err != nil && !errors.Is(err, pgdb.ErrCommitUnknown) {
		return err
	}
	// Không biết đã ghi hay chưa thì vẫn in: nếu đã ghi mà không in thì không ai lấy lại được bộ này.
	var b strings.Builder
	fmt.Fprintf(&b, "login: %s\npassword: %s\ntotp key: %s\ntotp url: %s\nrecovery codes:\n",
		login, kit.Password.Reveal(), kit.TOTPKey.Reveal(), kit.URL.Reveal())
	for _, code := range kit.RecoveryCodes {
		b.WriteString(code.Reveal() + "\n")
	}
	_, werr := io.WriteString(out, b.String())
	switch {
	case err != nil:
		return fmt.Errorf("the emergency account may or may not exist, check `siemctl user list` before you keep or discard what was printed: %w", err)
	case werr != nil:
		return fmt.Errorf("the emergency account exists but printing it failed, so disable it and create another: %w", werr)
	}
	_, _ = fmt.Fprintf(errOut, "created the emergency account %s. What is above is shown only now: store it offline, then sign in once to check it. Every sign-in sends a message to every channel\n", login)
	return nil
}

// firstAdmin chạy `siemctl user first-admin <tên> [-reissue]`, bước 7 của `siemctl install` (LLD 11b mục 3.11).
//
// out chỉ nhận mật khẩu, đúng một dòng, và chỉ khi vừa đặt mật khẩu; không đổi gì thì out trống. Bộ cài đọc đúng điều
// đó để biết có gì cần in cho người cài, nên mọi lời cho người đọc đi vào errOut.
func firstAdmin(ctx context.Context, conn *pgx.Conn, env []string, login string, reissue bool, out, errOut io.Writer) error {
	password, hash, err := auth.NewFirstPassword(login)
	if err != nil {
		return err
	}
	var result auth.FirstAdminResult
	err = audited(ctx, conn, env, auth.ActionUserCreate, login, func(tx pgx.Tx, e *audit.Entry) error {
		var err error
		if result, err = auth.NewStore(tx).FirstAdmin(ctx, login, hash, reissue); err != nil {
			return err
		}
		switch result {
		case auth.FirstAdminKept:
			return audit.ErrNoChange
		case auth.FirstAdminCreated: // giữ tên việc user.create
		case auth.FirstAdminReissued:
			e.Action = auth.ActionChangePassword
		}
		e.Detail = map[string]any{"role": auth.RoleAdmin, "first": true}
		return nil
	})
	if err != nil && !errors.Is(err, pgdb.ErrCommitUnknown) {
		return err
	}
	if result == auth.FirstAdminKept {
		_, _ = fmt.Fprintln(errOut, "there is an administrator already; no password was set")
		return nil
	}
	// Không biết đã ghi hay chưa thì vẫn in: nếu đã ghi mà không in thì không ai lấy lại được mật khẩu này.
	_, werr := fmt.Fprintln(out, password.Reveal())
	switch {
	case err != nil:
		return fmt.Errorf("the password of %s may or may not have been set, try it before discarding it: %w", login, err)
	case werr != nil:
		return fmt.Errorf("the password of %s was set but could not be printed, set another with `siemctl user password %s`: %w", login, login, werr)
	}
	_, _ = fmt.Fprintf(errOut, "set the first password of %s; it must be changed at the first sign-in, within %d hours\n", login, int(auth.FirstPasswordLifetime.Hours()))
	return nil
}

// newPassword lấy mật khẩu mới cho login: từ một dòng của đầu vào khi fromStdin, không thì hỏi hai lần trên terminal
// mà không hiện chữ. Mật khẩu không đạt luật bị từ chối trước khi hỏi lần hai.
func newPassword(ctx context.Context, in Stdin, errOut io.Writer, login string, fromStdin bool) (logging.Secret, error) {
	if fromStdin {
		if in.Password != nil {
			// Đọc thẳng từ terminal thì chữ gõ hiện ra màn hình.
			return "", &UsageError{Err: errors.New("-password-stdin is for a pipe; at a terminal leave it out and you will be asked")}
		}
		if in.Reader == nil {
			return "", &UsageError{Err: errors.New("-password-stdin: there is no standard input")}
		}
		text, err := in.readLine(ctx, maxPasswordInput)
		if errors.Is(err, io.EOF) {
			return "", &UsageError{Err: errors.New("-password-stdin: standard input is empty")}
		}
		if err != nil {
			return "", fmt.Errorf("read the password: %w", err)
		}
		return logging.Secret(text), auth.CheckPassword(login, logging.Secret(text))
	}
	if in.Password == nil {
		return "", &UsageError{Err: errors.New("there is no terminal to type the password at; pass -password-stdin and send it on standard input")}
	}
	ask := func(prompt string) (logging.Secret, error) {
		_, _ = fmt.Fprint(errOut, prompt)
		password, err := in.Password(ctx)
		_, _ = fmt.Fprintln(errOut) // Enter của người gõ không hiện, nên tự xuống dòng
		return password, err
	}
	first, err := ask(fmt.Sprintf("New password for %s (%d characters or more): ", login, auth.MinPasswordLen))
	if err != nil {
		return "", err
	}
	if err := auth.CheckPassword(login, first); err != nil {
		return "", err
	}
	second, err := ask("Type it again: ")
	if err != nil {
		return "", err
	}
	if !auth.SamePassword(first, second) {
		return "", errors.New("the two passwords differ; nothing changed")
	}
	return first, nil
}

// printUsers in mọi người, cột thẳng hàng. WAIT-UNTIL chỉ hiện khi người đó còn đang phải chờ tại lúc now.
func printUsers(out io.Writer, users []auth.User, now time.Time) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "LOGIN\tROLE\tSTATUS\tFAILED\tWAIT-UNTIL\tCREATED")
	for _, u := range users {
		status, wait := "active", "-"
		if u.Disabled {
			status = "disabled"
		}
		if u.Emergency {
			status += ", emergency"
		}
		if u.Linked {
			status += ", linked"
		}
		if u.RetryAt.After(now) {
			wait = u.RetryAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", visible(u.Login), visible(u.Role), status, u.FailedLogins, wait,
			u.CreatedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}
