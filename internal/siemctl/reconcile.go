package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// `siemctl reconcile ...`: đối soát Kafka với kho sự kiện (LLD 05 mục 3.3, 3.4).

// runReconcile chạy `siemctl reconcile status`; args là phần đứng sau "reconcile". Chỉ cần PostgreSQL:
// siemctl đọc kết quả mà jobs đã ghi, nên không phải cầm mật khẩu của Kafka hay của kho.
func runReconcile(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "status" {
		return &UsageError{Err: errors.New(usage)}
	}
	if len(args) > 1 {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	s, err := lease.ReadStatus(ctx, conn, reconcile.JobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	return printReconcile(out, s)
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
