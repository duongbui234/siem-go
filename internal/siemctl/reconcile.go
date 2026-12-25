package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// `siemctl reconcile ...`: đối soát Kafka với kho sự kiện (LLD 05 mục 3.3, 3.4).

// runReconcile chạy `siemctl reconcile status|run`; args là phần đứng sau "reconcile". Chỉ cần PostgreSQL:
// status đọc kết quả mà jobs đã ghi, run nhờ jobs làm rồi chờ, nên siemctl không phải cầm mật khẩu của
// Kafka hay của kho.
func runReconcile(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || (args[0] != "status" && args[0] != "run") {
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
	if args[0] == "run" {
		_, _ = fmt.Fprintln(errOut, "Đã nhờ jobs đối soát, đang chờ kết quả…")
		s, err := lease.Do(ctx, conn, reconcile.JobName, asked)
		if err != nil {
			return err
		}
		return printReconcile(out, s)
	}
	s, err := lease.ReadStatus(ctx, conn, reconcile.JobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	return printReconcile(out, s)
}

// parseReconcileRun đọc cờ của `siemctl reconcile run`. Không cờ nào thì là một lượt như thường. Nêu dải
// thì phải đủ cả ba cờ: thiếu một cờ mà tự điền là kiểm một dải khác điều người vận hành nghĩ.
func parseReconcileRun(args []string) (reconcile.Request, error) {
	flags := flag.NewFlagSet("siemctl reconcile run", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	partition := flags.Int("partition", 0, "partition of the range to check")
	from := flags.Int64("from", 0, "first offset of the range")
	to := flags.Int64("to", 0, "offset after the last one of the range")
	if err := flags.Parse(args); err != nil {
		return reconcile.Request{}, fmt.Errorf("%w; %s", err, usage)
	}
	if flags.NArg() > 0 {
		return reconcile.Request{}, fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)
	}
	switch flags.NFlag() {
	case 0:
		return reconcile.Request{}, nil
	case 3:
	default:
		return reconcile.Request{}, fmt.Errorf("a range needs all of -partition, -from and -to; %s", usage)
	}
	if *partition < 0 || *partition > math.MaxInt32 || *from < 0 || *to <= *from {
		return reconcile.Request{}, fmt.Errorf("invalid range: partition %d, offsets %d to %d", *partition, *from, *to)
	}
	return reconcile.Request{Partition: int32(*partition), From: *from, To: *to}, nil
}

// printReconcile in kết quả lượt đối soát gần nhất: một dòng tổng, mỗi dải thiếu một dòng, rồi lượt đó
// chạy lúc nào và có lỗi gì từ đó tới giờ. Dòng tổng luôn nói "đang thiếu", kể cả khi là 0, để script tìm
// được. Lỗi trả về là lỗi ghi ra out.
func printReconcile(out io.Writer, s lease.Status) error {
	p := &printer{w: out}
	if rep, ok := reconcile.ReadReport(s); ok {
		to := "chưa kiểm hết phần đã nhận"
		if !rep.CheckedTo.IsZero() {
			to = "đã kiểm tới " + rep.CheckedTo.UTC().Format(time.RFC3339)
		}
		p.printf("%s: %d partition, %s, đang thiếu %d, có lý do %d\n", rep.Topic, rep.Partitions, to, rep.Missing, rep.Excused)
		for _, g := range rep.Gaps {
			p.printf("  partition %d thiếu %s, %d sự kiện\n", g.Partition, g.Range, g.Len())
		}
		if len(rep.NotRead) > 0 {
			p.printf("  event-sink chưa đọc partition %v\n", rep.NotRead)
		}
		p.printf("\nLượt cuối xét %d sự kiện trong %s.", rep.Checked, rep.Took.Round(time.Millisecond))
		if rep.Refilled > 0 {
			p.printf(" Thiếu %d, đã bù %d từ Kafka.", rep.Refilled+rep.Missing, rep.Refilled)
		}
		if rep.Asked != nil {
			p.printf(" Dải đã nhờ, partition %d %s: xét thêm %d sự kiện.", rep.Asked.Partition, rep.Asked.Range, rep.Asked.Checked)
		}
		if rep.FullSweep > 0 {
			p.printf(" Nhiều hơn mức một lượt: phần cũ được xét lại mỗi %s.", rep.FullSweep)
		}
		p.printf("\n")
	}
	p.printf("Đối soát: %s\n", describeJob(s))
	return p.err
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
