package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// `siemctl issues`: siem-go đang hỏng gì (LLD 06 mục 3.1).

const (
	// recentIssues là khoảng mà -all nhìn lại.
	recentIssues = 7 * 24 * time.Hour
	// staleIssues là lúc danh sách không còn đáng tin: việc canh chạy 30 giây một lần, nên lỡ chừng này là nó đã dừng hay PostgreSQL vừa chết một lúc.
	staleIssues = 2 * time.Minute
)

// runIssues chạy `siemctl issues [-all]`; args là phần đứng sau "issues". Chỉ đọc PostgreSQL. Thoát lỗi khi việc canh không chạy: danh sách trống khi đó nghĩa là "không biết", và một script hỏi
// "có gì hỏng không" phải thấy khác với "không có gì". Có sự cố đang mở thì vẫn thoát 0: lệnh này để đọc.
func runIssues(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl issues")
	all := flags.Bool("all", false, "also list what was closed in the last 7 days")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	watch, err := lease.ReadStatus(ctx, conn, monitor.JobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	within := time.Duration(0)
	if *all {
		within = recentIssues
	}
	issues, err := monitor.Recent(ctx, conn, within)
	if err != nil {
		return err
	}
	return printIssues(out, watch, issues, time.Now())
}

// printIssues in các sự cố, đang mở trước rồi tới đã đóng, mỗi cái hai dòng. Trả lỗi khi việc canh, có trạng thái là watch, đã dừng.
func printIssues(out io.Writer, watch lease.Status, issues []monitor.Issue, now time.Time) error {
	p := &printer{w: out}
	open, urgent := 0, 0
	for _, i := range issues {
		if i.ClosedAt.IsZero() {
			open++
			if i.Urgent {
				urgent++
			}
		}
	}
	stopped := watch.LastOK.IsZero() || watch.Age > staleIssues || watch.Age < 0
	switch {
	case watch.LastOK.IsZero():
		p.printf("CHƯA BIẾT có gì hỏng không: việc canh sự cố chưa chạy lần nào. Target jobs có đang chạy không?\n")
	case watch.Age < 0:
		p.printf("CHƯA BIẾT có gì hỏng không: lần canh cuối nằm %s ở tương lai, tức đồng hồ máy vừa bị chỉnh lùi. Dưới đây là những gì nó thấy lần đó.\n", (-watch.Age).Truncate(time.Second))
	case stopped:
		p.printf("CHƯA BIẾT gì từ %s trước: việc canh sự cố đã dừng. Dưới đây là những gì nó thấy lần cuối.\n", watch.Age.Truncate(time.Second))
	}
	switch {
	case open > 0:
		p.printf("Đang mở %d sự cố, %d gấp\n", open, urgent)
	case !stopped:
		p.printf("Không có sự cố nào đang mở.\n")
	}
	for _, i := range issues {
		level := "nhẹ"
		if i.Urgent {
			level = "GẤP"
		}
		when := fmt.Sprintf("từ %s, đã %s", i.OpenedAt.UTC().Format(time.RFC3339), now.Sub(i.OpenedAt).Truncate(time.Minute))
		if !i.ClosedAt.IsZero() {
			level = "đã đóng"
			when = fmt.Sprintf("từ %s tới %s", i.OpenedAt.UTC().Format(time.RFC3339), i.ClosedAt.UTC().Format(time.RFC3339))
		}
		p.printf("%-7s  %s  %s  (việc %s thấy)\n         %s\n", level, i.Key, when, i.Origin, i.Summary)
	}
	if p.err != nil {
		return p.err
	}
	if stopped {
		return errors.New("the issue watch is not running, so an empty list does not mean that nothing is wrong")
	}
	return nil
}
