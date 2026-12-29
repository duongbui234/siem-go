package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// `siemctl install timezone <tên>`: múi giờ của bản cài để in giờ cho người đọc (ADR-0048, LLD 07 mục 3.8). Đây là
// chỗ duy nhất ghi siem.install.time_zone: tài khoản của các tiến trình chỉ đọc bảng đó.

// timezoneCmd là một lệnh `siemctl install timezone` đã phân tích xong, chưa chạm kho.
type timezoneCmd struct {
	name    string
	ifUnset bool // chỉ ghi khi chưa khai: up.sh chạy lại bao nhiêu lần cũng không đè lên lựa chọn của người vận hành
}

// parseTimezone đọc phần đứng sau `siemctl install`. Tên được kiểm ngay ở đây, trước khi mở kết nối nào, bằng đúng
// hàm mà các tiến trình dùng để đọc nó.
func parseTimezone(args []string) (timezoneCmd, error) {
	if len(args) < 2 || args[0] != "timezone" {
		return timezoneCmd{}, &UsageError{Err: errors.New(usage)}
	}
	cmd := timezoneCmd{name: args[1]}
	flags := newFlags("siemctl install timezone")
	flags.BoolVar(&cmd.ifUnset, "if-unset", false, "only when the installation has no time zone yet")
	if err := parseFlags(flags, args[2:], 0); err != nil {
		return timezoneCmd{}, err
	}
	if cmd.name == "" {
		return timezoneCmd{}, &UsageError{Err: localtime.ErrUnknownZone} // LoadLocation coi "" là UTC
	}
	if _, err := localtime.Load(cmd.name); err != nil {
		return timezoneCmd{}, &UsageError{Err: err}
	}
	return cmd, nil
}

// runTimezone chạy `siemctl install timezone <name> [-if-unset]` bằng tài khoản quản trị PostgreSQL. Đổi thật thì có
// một dòng kiểm toán "install.timezone" trong cùng giao dịch; giá trị đã đúng, hay -if-unset gặp giá trị đã khai,
// thì không ghi gì. Lời báo ra errOut.
func runTimezone(ctx context.Context, args, env []string, errOut io.Writer) error {
	cmd, err := parseTimezone(args)
	if err != nil {
		return err
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	var old string
	changed := false
	err = audited(ctx, conn, env, "install.timezone", "", func(tx pgx.Tx, e *audit.Entry) error {
		var id string
		err := tx.QueryRow(ctx, "SELECT install_id::text, coalesce(time_zone, '') FROM siem.install FOR UPDATE").Scan(&id, &old)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("this database has no installation yet: run `siemctl migrate up` first")
		}
		if err != nil {
			return fmt.Errorf("read the time zone: %w", err)
		}
		if old == cmd.name || cmd.ifUnset && old != "" {
			return audit.ErrNoChange
		}
		e.Object, e.Detail = id, map[string]string{"from": old, "to": cmd.name}
		if _, err := tx.Exec(ctx, "UPDATE siem.install SET time_zone = $1", cmd.name); err != nil {
			return fmt.Errorf("save the time zone: %w", err)
		}
		changed = true
		return nil
	})
	if err != nil {
		return err
	}
	if !changed {
		_, _ = fmt.Fprintf(errOut, "time zone stays %s; nothing changed\n", old)
		return nil
	}
	if old == "" {
		old = "UTC, not set"
	}
	_, _ = fmt.Fprintf(errOut, "time zone set to %s (was %s); pages and messages use it from the next one on\n", cmd.name, old)
	return nil
}
