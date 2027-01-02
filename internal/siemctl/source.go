package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/source"
)

// sourceCommand là một lệnh `siemctl source` đã phân tích xong, chưa chạm kho.
type sourceCommand struct {
	verb   string        // "create", "update", "limit", "list" hay "confirm"
	id     string        // tên nguồn; rỗng với list và confirm
	change source.Change // các cờ người dùng đã gõ; cờ không gõ là nil
}

// parseSourceCommand đọc phần đứng sau `siemctl source`. Mọi lỗi của nó là dùng sai, và được trả
// trước khi mở kết nối nào. Giá trị của cờ (parser có thật không, múi giờ, lớp) do source.Store kiểm.
func parseSourceCommand(args []string) (sourceCommand, error) {
	if len(args) == 0 {
		return sourceCommand{}, errors.New(usage)
	}
	cmd := sourceCommand{verb: args[0]}
	rest := args[1:]
	switch cmd.verb {
	case "list", "confirm":
		if len(rest) > 0 {
			return sourceCommand{}, fmt.Errorf("unexpected argument %q; %s", rest[0], usage)
		}
		return cmd, nil
	case "create", "update":
		// Gói flag dừng ở đối số đầu tiên không phải cờ, nên tên nguồn đứng trước phải lấy ra tay.
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return sourceCommand{}, fmt.Errorf("source %s needs a source name before its flags; %s", cmd.verb, usage)
		}
		cmd.id, rest = rest[0], rest[1:]
	case "limit":
		if len(rest) != 2 {
			return sourceCommand{}, fmt.Errorf("source limit needs a source name and a number of bytes per second; %s", usage)
		}
		// Chỉ số nguyên trần: "3M" là 3.000.000 hay 3.145.728 tuỳ người đọc, và sai lệch đó không ai thấy.
		limit, err := strconv.ParseInt(rest[1], 10, 64)
		if err != nil {
			return sourceCommand{}, fmt.Errorf("limit %q: want a whole number of bytes per second, for example 3000000; %s", rest[1], usage)
		}
		cmd.id, cmd.change.MaxBytesPerSecond = rest[0], &limit
		return cmd, nil
	default:
		return sourceCommand{}, errors.New(usage)
	}

	flags := newFlags("siemctl source " + cmd.verb)
	parser := flags.String("parser", "", "parser of the source")
	timezone := flags.String("tz", "", "IANA timezone of log lines without one")
	class := flags.Int("class", 0, "storage class")
	mask := flags.Bool("mask", true, "hide passwords and tokens before storing; -mask=false keeps them")
	silent := flags.String("silent-after", "", "open an issue when the source sends nothing for this long, for example 30m or 38h; empty stops watching it")
	if err := parseFlags(flags, rest, 0); err != nil {
		return sourceCommand{}, err
	}
	// Visit chỉ đi qua cờ người dùng đã gõ, nên phân biệt được "-class 0" với không gõ gì.
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "parser":
			cmd.change.Parser = parser
		case "tz":
			cmd.change.Timezone = timezone
		case "class":
			cmd.change.StorageClass = class
		case "silent-after":
			cmd.change.SilentAfter = new(*time.Duration)
		case "mask":
			cmd.change.Mask = mask
		}
	})
	// Cờ có gõ mà rỗng là "thôi canh", khác với "0 phút", vốn không phải một ngưỡng dùng được.
	if cmd.change.SilentAfter != nil && *silent != "" {
		d, err := time.ParseDuration(*silent)
		if err != nil {
			return sourceCommand{}, fmt.Errorf("-silent-after %q: want something like 30m or 38h, or an empty value to stop watching; %s", *silent, usage)
		}
		*cmd.change.SilentAfter = &d
	}
	switch {
	case cmd.verb == "create" && cmd.change.Parser == nil:
		return sourceCommand{}, fmt.Errorf("source create needs -parser; %s", usage)
	case cmd.verb == "update" && cmd.change == (source.Change{}):
		return sourceCommand{}, fmt.Errorf("source update has nothing to change; %s", usage)
	}
	return cmd, nil
}

// newSource dựng nguồn của `source create` từ các cờ: không gõ -tz là UTC, không gõ -class là lớp 0, không gõ -silent-after là ngưỡng mặc định.
func (c sourceCommand) newSource() source.Source {
	src := source.Source{ID: c.id, Parser: *c.change.Parser, Timezone: "UTC", SilentAfter: new(source.DefaultSilentAfter)}
	if c.change.SilentAfter != nil {
		src.SilentAfter = *c.change.SilentAfter
	}
	if c.change.Timezone != nil {
		src.Timezone = *c.change.Timezone
	}
	if c.change.StorageClass != nil {
		src.StorageClass = *c.change.StorageClass
	}
	if c.change.Mask != nil {
		src.NoMask = !*c.change.Mask
	}
	return src
}

// adminConn nối PostgreSQL bằng tài khoản quản trị (SIEM_POSTGRES_ADMIN_DSN) và trả kết nối cùng hàm
// đóng nó. Thiếu biến là lỗi dùng sai, trả trước khi nối.
func adminConn(ctx context.Context, env []string, errOut io.Writer) (*pgx.Conn, func(), error) {
	dsn := logging.Secret(envVars(env)[config.EnvPostgresAdminDSN])
	if dsn == "" {
		return nil, nil, &UsageError{Err: fmt.Errorf("missing environment variables: %s", config.EnvPostgresAdminDSN)}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	conn, err := connectAdmin(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	// WithoutCancel: Ctrl-C vẫn đóng kết nối tử tế.
	return conn, func() { _ = conn.Close(context.WithoutCancel(ctx)) }, nil
}

// runSource chạy `siemctl source ...` bằng tài khoản quản trị PostgreSQL. Dữ liệu (bảng của list) ra
// out; lời báo và cảnh báo ra errOut.
func runSource(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	// Chứng chỉ của nguồn là danh tính, đi cùng đường với token.
	if len(args) > 0 && args[0] == "cert" {
		return runIdentity(ctx, source.KindCert, args[1:], env, out, errOut)
	}
	if len(args) > 0 && args[0] == "health" {
		return sourceHealth(ctx, args[1:], env, out, errOut)
	}
	if len(args) > 0 && args[0] == "accept-format" {
		return acceptFormat(ctx, args[1:], env, errOut)
	}
	if len(args) > 0 && args[0] == "address" {
		return runAddress(ctx, args[1:], env, out, errOut)
	}
	cmd, err := parseSourceCommand(args)
	if err != nil {
		return &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	switch cmd.verb {
	case "create":
		src := cmd.newSource()
		err := audited(ctx, conn, env, source.ActionCreate, src.ID, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = source.CreateDetail(src)
			return sourceStore(tx).CreateSource(ctx, src)
		})
		if err != nil {
			return asUsage(err)
		}
		_, _ = fmt.Fprintf(errOut, "source %s created\n", cmd.id)
	case "update", "limit":
		done := " updated"
		if cmd.verb == "limit" {
			// 10 giây: nhịp đọc số phiên bản của bảng nguồn ở mỗi ingest, cộng lần đọc lại bảng.
			done = fmt.Sprintf(": limit %d bytes per second, in effect within 10 seconds", *cmd.change.MaxBytesPerSecond)
		}
		err := audited(ctx, conn, env, source.ActionUpdate, cmd.id, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = source.ChangeDetail(cmd.change)
			err := sourceStore(tx).UpdateSource(ctx, cmd.id, cmd.change)
			if errors.Is(err, source.ErrUnchanged) {
				done = " unchanged"
				return audit.ErrNoChange // chạy lại cùng một lệnh không để lại dòng thứ hai
			}
			return err
		})
		if err != nil {
			return asUsage(err)
		}
		_, _ = fmt.Fprintf(errOut, "source %s%s\n", cmd.id, done)
	case "confirm":
		return confirmSources(ctx, conn, env, errOut)
	default: // "list": parseSourceCommand không nhận từ nào khác
		sources, err := sourceStore(conn).Sources(ctx)
		if err != nil {
			return err
		}
		return printSources(out, sources)
	}
	return nil
}

// sourceStore trả Store trên db với mọi parser của binary. db là kết nối quản trị, hay giao dịch kiểm toán đang
// mở trên nó.
func sourceStore(db source.DB) *source.Store { return source.NewStore(db, normalize.ParserNames()) }

// confirmSources chạy `siemctl source confirm`: chấp nhận bảng hiện tại dù nó nhỏ hơn nhiều bản tiến
// trình đang giữ, và nói rõ đang chấp nhận bao nhiêu dòng.
func confirmSources(ctx context.Context, db pgdb.Beginner, env []string, errOut io.Writer) error {
	var c source.Counts
	err := audited(ctx, db, env, "source.confirm", "", func(tx pgx.Tx, e *audit.Entry) (err error) {
		c, err = sourceStore(tx).Confirm(ctx)
		e.Detail = map[string]any{"version": c.Version, "sources": c.Sources, "identities": c.Identities}
		return err
	})
	if err != nil {
		if errors.Is(err, source.ErrCommitUnknown) {
			_, _ = fmt.Fprintln(errOut, "warning: the connection was lost while confirming: run `siemctl source confirm` again")
		}
		return err
	}
	_, _ = fmt.Fprintf(errOut, "version %d confirmed: %d sources, %d identities; processes accept it within 10 seconds\n",
		c.Version, c.Sources, c.Identities)
	return nil
}

// asUsage đổi lỗi "giá trị bị từ chối" của kho thành UsageError (mã thoát 2). Lỗi khác, kể cả nguồn
// đã có hay không có, giữ mã 1.
func asUsage(err error) error {
	for _, rejected := range []error{source.ErrBadName, source.ErrUnknownParser, source.ErrBadTimezone, source.ErrUnknownClass, source.ErrBadSilence, source.ErrBadID, source.ErrBadRetention, source.ErrBadLimit} {
		if errors.Is(err, rejected) {
			return &UsageError{Err: err}
		}
	}
	return err
}

// printSources in bảng nguồn, cột thẳng hàng. Cột mới thêm ở cuối, để script cắt theo cột không vỡ. Ngưỡng im lặng nằm ở `source health`, cạnh con số để so nó. Lỗi trả về là lỗi ghi ra out.
func printSources(out io.Writer, sources []source.Source) error {
	// tabwriter giữ lại cả bảng rồi mới căn cột theo ô rộng nhất, nên lỗi ghi chỉ lộ ra ở Flush.
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "SOURCE\tPARSER\tTIMEZONE\tCLASS\tCREATED\tMASK\tLIMIT")
	for _, s := range sources {
		mask := "on"
		if s.NoMask {
			mask = "off"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%d\n", s.ID, s.Parser, s.Timezone, s.StorageClass,
			s.CreatedAt.UTC().Format(time.RFC3339), mask, s.ByteLimit())
	}
	return w.Flush()
}
