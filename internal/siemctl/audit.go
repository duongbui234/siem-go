package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Kiểm toán của siemctl (LLD 07 mục 3.6): mọi lệnh đổi dữ liệu trong PostgreSQL chạy qua audited, và
// `siemctl audit list|verify` đọc lại.

// audited chạy change trong một giao dịch trên db, rồi ghi một dòng kiểm toán vào chính giao dịch đó: thay
// đổi và dấu vết cùng có hay cùng không. Đây là đường duy nhất để một lệnh siemctl đổi dữ liệu; lệnh mới đi
// đường khác thì TestSiemctl_EveryMutationAudited đỏ. change điền e.Object và e.Detail khi biết, và trả
// audit.ErrNoChange khi không đổi gì. Detail không bao giờ được mang token, mật khẩu, khoá hay địa chỉ webhook.
//
// change chạy trong giao dịch đang mở, nên không được hỏi người vận hành hay chờ tiến trình khác ở đó.
func audited(ctx context.Context, db pgdb.Beginner, env []string, action, object string, change func(tx pgx.Tx, e *audit.Entry) error) error {
	actor := operator(env)
	return audit.Do(ctx, db, func(tx pgx.Tx) (audit.Entry, error) {
		e := audit.Entry{Actor: actor, Action: action, Object: object, Result: audit.OK}
		err := change(tx, &e)
		return e, err
	})
}

// operator trả người làm ghi vào kiểm toán: "cli:" cộng tên trong SIEM_OPERATOR, không có thì tên người dùng
// của hệ điều hành, không có nữa thì số của nó. Ai gõ lệnh sửa được biến này, và chấp nhận được: họ đang cầm mật
// khẩu quản trị, sửa được cả bảng.
func operator(env []string) string {
	name := envVars(env)[config.EnvOperator]
	if name == "" {
		if u, err := user.Current(); err == nil {
			name = u.Username
		}
	}
	if name == "" {
		name = "uid:" + strconv.Itoa(os.Getuid())
	}
	return "cli:" + strings.ToValidUTF8(name, "?")
}

// defaultAuditLines là số dòng `audit list` in khi không nói -last.
const defaultAuditLines = 50

// auditScope nói cho người vận hành điều `audit verify` không thấy được.
const auditScope = "This only compares the rows with each other. Rows removed from the end, or a chain rewritten as a whole with the\n" +
	"PostgreSQL admin account, cannot be seen without a copy kept elsewhere, and no copy is compared yet."

// runAudit chạy `siemctl audit list [-last <n>]` và `siemctl audit verify`; args là phần đứng sau "audit". Cả
// hai chỉ đọc. verify thoát mã 1 khi chuỗi gãy, và nêu số thứ tự đầu tiên bị gãy.
func runAudit(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "list" && args[0] != "verify" {
		return &UsageError{Err: errors.New(usage)}
	}
	flags := newFlags("siemctl audit " + args[0])
	last := defaultAuditLines
	if args[0] == "list" {
		flags.IntVar(&last, "last", defaultAuditLines, "how many of the newest rows to print")
	}
	if err := parseFlags(flags, args[1:], 0); err != nil {
		return err
	}
	if last < 1 {
		return &UsageError{Err: fmt.Errorf("-last %d: want 1 or more", last)}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	if args[0] == "list" {
		rows, err := audit.List(ctx, conn, last)
		if err != nil {
			return err
		}
		return printAuditRows(out, rows)
	}
	rep, err := audit.Verify(ctx, conn)
	if err != nil {
		return err
	}
	if rep.Broken != 0 {
		return fmt.Errorf("the audit log is broken at row %d: %s (intact rows before it: %d)", rep.Broken, rep.Reason, rep.Rows)
	}
	_, err = fmt.Fprintf(out, "the audit log is intact: %d rows\n%s\n", rep.Rows, auditScope)
	return err
}

// printAuditRows in các dòng kiểm toán, cột thẳng hàng. Mọi chữ đi qua visible: tên đối tượng và chi tiết có thể mang
// thứ người lạ đặt, và ký tự điều khiển in ra terminal thì làm được việc của nó.
func printAuditRows(out io.Writer, rows []audit.Row) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "SEQ\tAT\tACTOR\tACTION\tOBJECT\tRESULT\tFROM\tDETAIL")
	for _, r := range rows {
		from := r.ClientIP
		if from == "" {
			from = "-"
		}
		object := r.Object
		if object == "" {
			object = "-"
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Seq, r.At.UTC().Format(time.RFC3339), visible(r.Actor),
			visible(r.Action), visible(object), visible(string(r.Result)), visible(from), visible(r.Detail))
	}
	return w.Flush()
}
