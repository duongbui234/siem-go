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
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Kiểm toán của siemctl (LLD 07 mục 3.6, LLD 10 mục 3.13): mọi lệnh đổi dữ liệu trong PostgreSQL chạy qua audited, và
// `siemctl audit list|verify|restored` đọc lại, so với bản sao ngoài, và khai một lần khôi phục.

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

// maxCopyRows là số dòng chỉ còn ở bản sao mà một lần in ra; phần còn lại chỉ nói số lượng.
const maxCopyRows = 50

// runAudit chạy các lệnh `siemctl audit`; args là phần đứng sau "audit". list và verify chỉ đọc; restored ghi một dòng.
func runAudit(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return &UsageError{Err: errors.New(usage)}
	}
	switch args[0] {
	case "list":
		return listAudit(ctx, args[1:], env, out, errOut)
	case "verify":
		return verifyAudit(ctx, args[1:], env, out, errOut)
	case "restored":
		return declareRestored(ctx, args[1:], env, out, errOut)
	}
	return &UsageError{Err: errors.New(usage)}
}

// listAudit chạy `siemctl audit list [-last <n>]`: in các dòng mới nhất của nhật ký.
func listAudit(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl audit list")
	last := flags.Int("last", defaultAuditLines, "how many of the newest rows to print")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	if *last < 1 {
		return &UsageError{Err: fmt.Errorf("-last %d: want 1 or more", *last)}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	rows, err := audit.List(ctx, conn, *last)
	if err != nil {
		return err
	}
	return printAuditRows(out, rows)
}

// verifyAudit chạy `siemctl audit verify [-config path] [-chain-only]`: kiểm chuỗi băm trong PostgreSQL, rồi so nó với bản
// sao trong kho sự kiện (LLD 10 mục 3.13). Lỗi khi chuỗi gãy, khi hai bên khác nhau mà chưa ai khai, và cả khi không đọc
// được bản sao: "chưa so được" không phải là "khớp". -chain-only bỏ phần so, cho lúc ClickHouse chết hay chưa có.
func verifyAudit(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl audit verify")
	path := flags.String("config", "", "path to the YAML config file")
	chainOnly := flags.Bool("chain-only", false, "check the chain in PostgreSQL without comparing it with the copy")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	if *chainOnly {
		conn, closeConn, err := adminConn(ctx, env, errOut)
		if err != nil {
			return err
		}
		defer closeConn()
		rep, err := audit.Verify(ctx, conn)
		if err != nil {
			return err
		}
		if rep.Broken != 0 {
			return brokenChain(rep)
		}
		_, err = fmt.Fprintf(out, "%s dòng, chuỗi liền; CHƯA so với bản sao ngoài, nên chưa biết có ai cắt đuôi hay tính lại cả chuỗi không\n", dotted(rep.Rows))
		return err
	}
	c, err := compareAudit(ctx, env, *path, errOut, nil)
	if err != nil {
		return err
	}
	if err := printComparison(out, c); err != nil {
		return err
	}
	return comparisonError(c)
}

// declareRestored chạy `siemctl audit restored [-config path]`: khai rằng PostgreSQL vừa được khôi phục từ bản sao lưu, để
// những dòng đã mất theo nó thôi bị báo là bị xoá. Lời khai nêu đúng những dòng mất lúc này, nằm lại trong nhật ký, và
// việc chép của jobs kể nó ra mọi kênh (T-66). Không có gì khác nhau thì không ghi gì.
func declareRestored(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl audit restored")
	path := flags.String("config", "", "path to the YAML config file")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	_, err := compareAudit(ctx, env, *path, errOut, func(conn *pgx.Conn, c audit.Comparison) error {
		r, ok, err := c.Undeclared()
		if err != nil {
			return err
		}
		if !ok {
			_, err := fmt.Fprintln(out, "Nhật ký và bản sao ngoài không khác nhau: không có gì để khai.")
			return err
		}
		if err := audited(ctx, conn, env, audit.RestoredAction, "", func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = r
			return audit.Rejoin(ctx, tx, r)
		}); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "Đã khai: nhật ký kiểm toán lùi về dòng %s, và %s dòng chỉ còn ở bản sao ngoài:\n",
			dotted(r.AfterSeq), dotted(int64(len(c.Gone)))); err != nil {
			return err
		}
		if err := printCopyRows(out, c.Gone); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "jobs chép lời khai này ra ngoài và gửi một tin gấp cho mọi kênh, thường trong nửa phút.")
		return err
	})
	return err
}

// compareAudit đọc bản sao kiểm toán trong kho sự kiện rồi so nó với nhật ký trong PostgreSQL. then khác nil thì được gọi
// với kết quả khi kết nối quản trị còn mở. Bản sao phải được đọc trước (audit.Compare).
func compareAudit(ctx context.Context, env []string, path string, errOut io.Writer, then func(*pgx.Conn, audit.Comparison) error) (audit.Comparison, error) {
	var none audit.Comparison
	cfg, err := loadReaderConfig(env, path)
	if err != nil {
		return none, &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return none, err
	}
	defer closeConn()
	declared, err := source.NewStore(conn, nil).Retention(ctx)
	if err != nil {
		return none, err
	}
	const notCompared = "the audit log was not compared with its copy (audit verify -chain-only checks the chain alone): %w"
	client, err := chquery.Open(ctx, cfg)
	if err != nil {
		return none, fmt.Errorf(notCompared, err)
	}
	defer func() { _ = client.Close() }()
	var copies audit.Copies
	if err := storage.NewEvents(client).AuditCopies(ctx, copies.Add); err != nil {
		return none, fmt.Errorf(notCompared, err)
	}
	// Bản sao thuộc lớp 0, như mọi sự kiện siem-go tự sinh ra.
	c, err := audit.Compare(ctx, conn, &copies, time.Now(), time.Duration(declared[0].Days)*24*time.Hour)
	if err != nil {
		return none, err
	}
	if then != nil {
		return c, then(conn, c)
	}
	return c, nil
}

// brokenChain là lỗi của một chuỗi gãy ngay trong PostgreSQL.
func brokenChain(rep audit.Report) error {
	return fmt.Errorf("the audit log is broken at row %d: %s (intact rows before it: %d)", rep.Broken, rep.Reason, rep.Rows)
}

// comparisonError trả lỗi nêu chỗ khác nhau đầu tiên, nil khi hai bên nói cùng một chuyện hay mọi khác biệt đã được khai.
func comparisonError(c audit.Comparison) error {
	switch {
	case c.OK():
		return nil
	case c.Report.Broken != 0:
		return brokenChain(c.Report)
	case len(c.Gone) > 0:
		return fmt.Errorf("the audit log was rewritten or cut from row %d on: the copy holds rows the log no longer has. "+
			"If PostgreSQL was just restored from a backup, declare it with siemctl audit restored", c.Gone[0].Seq)
	case c.Stale:
		return fmt.Errorf("the audit log no longer has row %d, the last one copied out, so copying has stopped. "+
			"If PostgreSQL was just restored from a backup, declare it with siemctl audit restored", c.Exported)
	case len(c.Altered) > 0:
		return fmt.Errorf("the copy of audit row %d was altered in the event store", c.Altered[0])
	case len(c.Missing) > 0:
		return fmt.Errorf("audit row %d was marked as copied out but the copy does not have it", c.Missing[0])
	}
	return fmt.Errorf("%d rows of the audit copy cannot be read", c.Broken)
}

// printComparison in kết quả so, nói rõ phần nào đã so và phần nào chưa. Chuỗi gãy thì không in gì: chưa so được gì, và
// lỗi trả về nói đủ.
func printComparison(out io.Writer, c audit.Comparison) error {
	if c.Report.Broken != 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s dòng, chuỗi liền; ", dotted(c.Rows))
	if c.Matched == 0 {
		b.WriteString("chưa dòng nào có ở bản sao ngoài")
	} else {
		fmt.Fprintf(&b, "bản sao ngoài khớp tới dòng %s", dotted(c.Matched))
	}
	fmt.Fprintf(&b, ", %s dòng đang chờ xuất\n", dotted(max(c.Rows-c.Exported, 0)))
	if c.First > 1 {
		fmt.Fprintf(&b, "Kho chỉ còn giữ bản sao từ dòng %s; phần trước đó chỉ kiểm được chuỗi.\n", dotted(c.First))
	}
	for _, n := range []struct {
		rows []int64
		what string
	}{
		{c.Missing, "Đã xuất hơn một giờ mà kho không có"},
		{c.Altered, "Bản sao trong kho đã bị sửa"},
	} {
		if len(n.rows) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", n.what, rowNumbers(n.rows))
		}
	}
	if c.Broken > 0 {
		fmt.Fprintf(&b, "Không đọc được %d dòng của bản sao.\n", c.Broken)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}
	for _, d := range c.Restored {
		if _, err := fmt.Fprintf(out, "Đã khôi phục từ bản sao lưu (khai bởi %s lúc %s): nhật ký lùi về dòng %s, và các dòng này chỉ còn ở bản sao ngoài:\n",
			visible(d.By), d.At.UTC().Format(time.RFC3339), dotted(d.AfterSeq)); err != nil {
			return err
		}
		if err := printCopyRows(out, d.Rows); err != nil {
			return err
		}
	}
	if len(c.Gone) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(out, "BỊ SỬA HAY BỊ XOÁ khỏi PostgreSQL, chỉ còn ở bản sao ngoài:"); err != nil {
		return err
	}
	return printCopyRows(out, c.Gone)
}

// printCopyRows in các dòng chỉ còn ở bản sao, tối đa maxCopyRows. Bản sao mà phép so giữ không có chi tiết của dòng; tìm
// source_id=audit ở trang tìm kiếm thì thấy.
func printCopyRows(out io.Writer, rows []audit.Row) error {
	shown := rows[:min(len(rows), maxCopyRows)]
	if err := printAuditRows(out, shown); err != nil || len(shown) == len(rows) {
		return err
	}
	_, err := fmt.Fprintf(out, "… và %s dòng nữa, tới dòng %s. Tìm source_id=audit ở trang tìm kiếm để xem hết.\n",
		dotted(int64(len(rows)-len(shown))), dotted(rows[len(rows)-1].Seq))
	return err
}

// rowNumbers viết các số thứ tự cách nhau dấu phẩy, tối đa maxCopyRows số.
func rowNumbers(seqs []int64) string {
	var b strings.Builder
	for i, n := range seqs {
		if i == maxCopyRows {
			fmt.Fprintf(&b, " và %d dòng nữa", len(seqs)-i)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.FormatInt(n, 10))
	}
	return b.String()
}

// dotted viết n không âm với dấu chấm ngăn hàng nghìn: 1204 là "1.204".
func dotted(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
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
		detail := r.Detail
		if detail == "" { // dòng đọc từ bản sao không mang chi tiết
			detail = "-"
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Seq, r.At.UTC().Format(time.RFC3339), visible(r.Actor),
			visible(r.Action), visible(object), visible(string(r.Result)), visible(from), visible(detail))
	}
	return w.Flush()
}
