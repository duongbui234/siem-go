package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// `siemctl reconcile ...`: đối soát Kafka với kho sự kiện (LLD 05 mục 3.3, 3.4).

// runReconcile chạy `siemctl reconcile status|run|ack`; args là phần đứng sau "reconcile". Chỉ cần
// PostgreSQL: status đọc kết quả mà jobs đã ghi, run nhờ jobs làm rồi chờ, nên siemctl không phải cầm mật
// khẩu của Kafka hay của kho. ack thì tự ghi, vì chỉ tài khoản quản trị sửa được phần mất hẳn (T-46).
func runReconcile(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || !slices.Contains([]string{"status", "run", "ack"}, args[0]) {
		return &UsageError{Err: errors.New(usage)}
	}
	var asked reconcile.Request
	switch {
	case args[0] == "run":
		var err error
		if asked, err = parseReconcileRun(args[1:]); err != nil {
			return &UsageError{Err: err}
		}
	case len(args) > 1:
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	var s lease.Status
	switch args[0] {
	case "ack":
		var l reconcile.Losses
		err := audited(ctx, conn, env, "reconcile.ack", "", func(tx pgx.Tx, e *audit.Entry) (err error) {
			if l, err = reconcile.Ack(ctx, tx); err != nil {
				return err
			}
			if l.Events == 0 {
				return audit.ErrNoChange
			}
			e.Detail = map[string]int64{"ranges": l.Ranges, "events": l.Events}
			return nil
		})
		if err != nil {
			return err
		}
		return printAck(out, l)
	case "run":
		// Đặt yêu cầu cùng dòng kiểm toán, COMMIT, rồi mới chờ: jobs chỉ thấy yêu cầu sau COMMIT.
		var pending lease.Pending
		err := audited(ctx, conn, env, "reconcile.run", "", func(tx pgx.Tx, e *audit.Entry) (err error) {
			e.Detail = asked
			pending, err = lease.Submit(ctx, tx, reconcile.JobName, asked)
			return err
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(errOut, "Đã nhờ jobs đối soát, đang chờ kết quả…")
		if s, err = pending.Wait(ctx, conn); err != nil {
			return err
		}
	default:
		if s, err = lease.ReadStatus(ctx, conn, reconcile.JobName); err != nil && !errors.Is(err, lease.ErrUnknownJob) {
			return err
		}
	}
	// Đọc thẳng từ bảng chứ không từ báo cáo của jobs: vừa ack xong thì status phải thấy ngay.
	lost, err := reconcile.Unacked(ctx, conn)
	if err != nil {
		return err
	}
	return printReconcile(out, s, lost)
}

// parseReconcileRun đọc cờ của `siemctl reconcile run`. Không cờ nào thì là một lượt như thường. Nêu dải
// thì phải đủ cả ba cờ: thiếu một cờ mà tự điền là kiểm một dải khác điều người vận hành nghĩ.
func parseReconcileRun(args []string) (reconcile.Request, error) {
	flags := newFlags("siemctl reconcile run")
	partition := flags.Int("partition", 0, "partition of the range to check")
	from := flags.Int64("from", 0, "first offset of the range")
	to := flags.Int64("to", 0, "offset after the last one of the range")
	markLost := flags.Bool("mark-lost", false, "record what is gone from both the store and kafka as lost")
	if err := parseFlags(flags, args, 0); err != nil {
		return reconcile.Request{}, err
	}
	given := flags.NFlag()
	if *markLost {
		given--
	}
	switch {
	case given == 0 && !*markLost:
		return reconcile.Request{}, nil
	case given == 3:
	default:
		return reconcile.Request{}, fmt.Errorf("a range needs all of -partition, -from and -to; %s", usage)
	}
	if *partition < 0 || *partition > math.MaxInt32 || *from < 0 || *to <= *from {
		return reconcile.Request{}, fmt.Errorf("invalid range: partition %d, offsets %d to %d", *partition, *from, *to)
	}
	return reconcile.Request{Partition: int32(*partition), From: *from, To: *to, MarkLost: *markLost}, nil
}

// excusedNames là cách nói từng lý do với người vận hành.
var excusedNames = map[reconcile.Reason]string{
	reconcile.Lost:       "mất hẳn",
	reconcile.DeadLetter: "kho từ chối (bản gốc ở topic lỗi)",
	reconcile.Expired:    "đã quá hạn giữ",
	reconcile.NoRecord:   "Kafka không có bản ghi",
}

// printReconcile in kết quả lượt đối soát gần nhất: một dòng tổng, phần có lý do chia theo loại, mỗi dải
// thiếu một dòng, phần mất hẳn chưa ai xác nhận, rồi lượt đó chạy lúc nào và có lỗi gì từ đó tới giờ. Dòng
// tổng luôn nói "đang thiếu", kể cả khi là 0, để script tìm được. Lỗi trả về là lỗi ghi ra out.
func printReconcile(out io.Writer, s lease.Status, lost reconcile.Losses) error {
	p := &printer{w: out}
	if rep, ok := reconcile.ReadReport(s); ok {
		to := "chưa kiểm hết phần đã nhận"
		if !rep.CheckedTo.IsZero() {
			to = "đã kiểm tới " + rep.CheckedTo.UTC().Format(time.RFC3339)
		}
		p.printf("%s: %d partition, %s, đang thiếu %d, có lý do %d\n", rep.Topic, rep.Partitions, to, rep.Missing, rep.Excused)
		if rep.Excused > 0 {
			var parts []string
			for _, why := range reconcile.Reasons {
				if n := rep.ExcusedBy[why]; n > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", excusedNames[why], n))
				}
			}
			p.printf("  có lý do: %s\n", strings.Join(parts, ", "))
		}
		for _, g := range rep.Gaps {
			p.printf("  partition %d thiếu %s, %d sự kiện\n", g.Partition, g.Range, g.Len())
		}
		if len(rep.NotRead) > 0 {
			p.printf("  event-sink chưa đọc partition %v\n", rep.NotRead)
		}
		if lost.Events > 0 {
			p.printf("  mất hẳn, chưa ai xác nhận: %d sự kiện ở %d dải. Kho không có và Kafka đã xoá; xem rồi thì gõ: siemctl reconcile ack\n", lost.Events, lost.Ranges)
			p.losses(lost, rep.TopicID)
		}
		p.printf("\nLượt cuối xét %d sự kiện trong %s.", rep.Checked, rep.Took.Round(time.Millisecond))
		if rep.Refilled > 0 {
			p.printf(" Thiếu %d, đã bù %d từ Kafka.", rep.Refilled+rep.Missing, rep.Refilled)
		}
		if rep.Asked != nil {
			p.printf(" Dải đã nhờ, partition %d %s: xét thêm %d sự kiện.", rep.Asked.Partition, rep.Asked.Range, rep.Asked.Checked)
			if rep.Asked.Gone > 0 {
				p.printf(" Không kiểm được %d sự kiện của dải vì Kafka không còn giữ. Bản lưu vướng ở đó thì chạy lại với -mark-lost: phần nào kho cũng không có sẽ được ghi là mất hẳn.", rep.Asked.Gone)
			}
		}
		if rep.FullSweep > 0 {
			p.printf(" Nhiều hơn mức một lượt: phần cũ được xét lại mỗi %s.", rep.FullSweep)
		}
		p.printf("\n")
	}
	p.printf("Đối soát: %s\n", describeJob(s))
	return p.err
}

// printAck in những dải vừa được xác nhận. Người gõ lệnh phải thấy đúng thứ mình vừa đóng: có thể nhiều hơn
// thứ họ xem trước đó ở status.
func printAck(out io.Writer, l reconcile.Losses) error {
	p := &printer{w: out}
	if l.Events == 0 {
		p.printf("Không có phần mất hẳn nào chưa xác nhận.\n")
		return p.err
	}
	p.printf("Đã xác nhận %d sự kiện mất hẳn ở %d dải:\n", l.Events, l.Ranges)
	p.losses(l, l.First[0].TopicID)
	p.printf("Dữ liệu không quay lại; sự cố đóng ở lượt đối soát kế, trong khoảng 5 phút.\n")
	return p.err
}

// losses in từng dải mất hẳn. Dải của topic khác current thì nói rõ, vì offset của nó không dùng để tìm
// trong topic hiện tại được.
func (p *printer) losses(l reconcile.Losses, current uuid.UUID) {
	for _, one := range l.First {
		old := ""
		if one.TopicID != current {
			old = ", của topic cũ mang mã " + one.TopicID.String()
		}
		p.printf("  partition %d mất hẳn %s, %d sự kiện%s\n", one.Partition, one.Range, one.Len(), old)
	}
	if more := l.Ranges - int64(len(l.First)); more > 0 {
		p.printf("  và %d dải nữa\n", more)
	}
}

// printer in nhiều dòng và nhớ lỗi ghi đầu tiên, để người gọi chỉ phải xét lỗi một lần ở cuối.
type printer struct {
	w   io.Writer
	err error
}

// printf như fmt.Fprintf; sau lỗi đầu tiên thì không ghi gì nữa.
func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}
