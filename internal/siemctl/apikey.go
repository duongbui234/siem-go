package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
)

// Khoá API cho script (LLD 08 mục 3.1). Khoá in ra stdout đúng một lần lúc tạo để script hứng được; kho chỉ giữ băm.

// lifetimeRe là dạng của -expires-in: một số rồi "h" (giờ) hay "d" (ngày). Năm chữ số là đủ cho mọi hạn được phép và
// không để số tràn khi nhân.
var lifetimeRe = regexp.MustCompile(`^([1-9][0-9]{0,4})(h|d)$`)

// apikeyCommand là một lệnh `siemctl apikey` đã đọc xong dòng lệnh.
type apikeyCommand struct {
	verb     string
	name     string // trống với list
	user     string // đã chuẩn hoá; trống với list không lọc
	perms    []auth.Permission
	lifetime time.Duration
}

// parseAPIKey đọc phần đứng sau "apikey". Lỗi là *UsageError và chưa mở kết nối nào.
func parseAPIKey(args []string) (apikeyCommand, error) {
	usageErr := &UsageError{Err: errors.New(usage)}
	var cmd apikeyCommand
	if len(args) == 0 {
		return cmd, usageErr
	}
	cmd.verb, args = args[0], args[1:]
	var (
		user, expires string
		perms         stringList
	)
	flags := newFlags("siemctl apikey " + cmd.verb)
	flags.StringVar(&user, "user", "", "login of the owner of the key")
	switch cmd.verb {
	case "list":
	case "create", "revoke":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return cmd, usageErr
		}
		cmd.name, args = strings.ToLower(args[0]), args[1:]
		if cmd.verb == "create" {
			flags.Var(&perms, "perm", "permission of the key; repeat for more")
			flags.StringVar(&expires, "expires-in", "", "how long the key lives, 1h to 365d")
		}
	default:
		return cmd, usageErr
	}
	if err := parseFlags(flags, args, 0); err != nil {
		return cmd, err
	}
	cmd.user = auth.NormaliseLogin(user)
	if cmd.verb != "list" && cmd.user == "" {
		return cmd, &UsageError{Err: fmt.Errorf("apikey %s needs -user; %s", cmd.verb, usage)}
	}
	if cmd.verb != "create" {
		return cmd, nil
	}
	if len(perms) == 0 || expires == "" {
		return cmd, &UsageError{Err: fmt.Errorf("apikey create needs at least one -perm, and -expires-in; %s", usage)}
	}
	for _, p := range perms {
		cmd.perms = append(cmd.perms, auth.Permission(p))
	}
	var err error
	if cmd.lifetime, err = parseLifetime(expires); err != nil {
		return cmd, &UsageError{Err: err}
	}
	return cmd, nil
}

// parseLifetime đổi "12h" hay "30d" thành thời lượng nằm trong hạn cho phép của khoá.
func parseLifetime(s string) (time.Duration, error) {
	bad := fmt.Errorf("-expires-in %q: want a number of hours or days, 1h to 365d", s)
	m := lifetimeRe.FindStringSubmatch(s)
	if m == nil {
		return 0, bad
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, bad
	}
	unit := time.Hour
	if m[2] == "d" {
		unit = 24 * time.Hour
	}
	d := time.Duration(n) * unit
	if d < auth.MinKeyLifetime || d > auth.MaxKeyLifetime {
		return 0, bad
	}
	return d, nil
}

// runAPIKey chạy `siemctl apikey create|list|revoke` bằng tài khoản quản trị; args là phần đứng sau "apikey". Mỗi lệnh
// đổi ghi một dòng kiểm toán cùng giao dịch, vật là "<người>/<tên khoá>". create in khoá ra out và lời báo ra errOut.
func runAPIKey(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	cmd, err := parseAPIKey(args)
	if err != nil {
		return err
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	object := cmd.user + "/" + cmd.name

	switch cmd.verb {
	case "list":
		keys, err := auth.NewStore(conn).Keys(ctx, cmd.user)
		if err != nil {
			return err
		}
		return printKeys(out, keys, time.Now())
	case "create":
		var token string
		var until time.Time
		err := audited(ctx, conn, env, "apikey.create", object, func(tx pgx.Tx, e *audit.Entry) error {
			secret, key, err := auth.NewStore(tx).CreateKey(ctx, cmd.user, cmd.name, cmd.perms, cmd.lifetime)
			if err != nil {
				return err
			}
			token, until = secret.Reveal(), key.ExpiresAt
			e.Detail = map[string]any{"permissions": key.Permissions, "expires_at": key.ExpiresAt.UTC().Format(time.RFC3339)}
			return nil
		})
		if errors.Is(err, auth.ErrEmergency) {
			return fmt.Errorf("%w: it cannot have API keys, which would let someone in without a message to the channels", err)
		}
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(errOut, "created key %s; it expires %s and is shown only now\n", object, until.UTC().Format(time.RFC3339))
		_, err = fmt.Fprintln(out, token)
		return err
	default:
		var changed bool
		err := audited(ctx, conn, env, "apikey.revoke", object, func(tx pgx.Tx, _ *audit.Entry) error {
			var err error
			if changed, err = auth.NewStore(tx).RevokeKey(ctx, cmd.user, cmd.name); err != nil {
				return err
			}
			if !changed {
				return audit.ErrNoChange
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !changed {
			_, _ = fmt.Fprintf(errOut, "key %s already is revoked; nothing changed\n", object)
			return nil
		}
		_, _ = fmt.Fprintf(errOut, "revoked key %s; it stops working with the next request\n", object)
	}
	return nil
}

// printKeys in các khoá, cột thẳng hàng. STATUS tính tại lúc now: thu hồi thắng hết hạn.
func printKeys(out io.Writer, keys []auth.APIKey, now time.Time) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tUSER\tPERMISSIONS\tSTATUS\tEXPIRES\tLAST-USED")
	for _, k := range keys {
		status, used := "active", "never"
		switch {
		case !k.RevokedAt.IsZero():
			status = "revoked"
		case !k.ExpiresAt.After(now):
			status = "expired"
		}
		if !k.LastUsedAt.IsZero() {
			used = k.LastUsedAt.UTC().Format(time.RFC3339)
		}
		perms := make([]string, 0, len(k.Permissions))
		for _, p := range k.Permissions {
			perms = append(perms, string(p))
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", visible(k.Name), visible(k.Owner), visible(strings.Join(perms, ",")),
			status, k.ExpiresAt.UTC().Format(time.RFC3339), used)
	}
	return w.Flush()
}
