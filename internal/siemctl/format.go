package siemctl

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/source"
)

// acceptFormat chạy `siemctl source accept-format <name>`: nhận định dạng log hiện tại của nguồn làm định dạng mới, khi
// sự cố format-drift là do ứng dụng đổi thật chứ không phải parser hỏng (LLD 11e mục 4.3). Nó xoá mốc và trạng thái đã đếm,
// nên lượt format-check sau đóng sự cố và dựng mốc lại. Ghi một dòng kiểm toán, vì người chiếm được quyền này làm im được
// một cảnh báo (T-83); không có gì để quên thì không ghi. Nguồn không khai là lỗi.
func acceptFormat(ctx context.Context, args, env []string, errOut io.Writer) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return &UsageError{Err: fmt.Errorf("source accept-format needs exactly one source name; %s", usage)}
	}
	id := args[0]
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	done := "current format accepted; an open format issue closes within 5 minutes and the baseline is rebuilt"
	err = audited(ctx, conn, env, source.ActionAcceptFormat, id, func(tx pgx.Tx, _ *audit.Entry) error {
		declared, err := sourceStore(tx).Sources(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(declared, func(s source.Source) bool { return s.ID == id }) {
			return fmt.Errorf("source %q: %w", id, source.ErrUnknownSource)
		}
		forgot, err := monitor.AcceptFormat(ctx, tx, id)
		if err == nil && !forgot {
			done = "nothing has been counted for it yet"
			return audit.ErrNoChange
		}
		return err
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "source %s: %s\n", id, done)
	return nil
}
