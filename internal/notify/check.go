package notify

import (
	"context"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// CheckJobName là tên việc canh kênh trong siem.job_state.
const CheckJobName = "channel-check"

// CheckJob là việc nền báo kênh đang đỏ, mỗi phút một lần. Kênh hỏng là một sự cố như mọi sự cố khác, nên nó đi qua cùng con đường: gói monitor mở nó, và các kênh còn tốt mang tin đi.
func CheckJob(db DB) lease.Job {
	return lease.Job{Name: CheckJobName, Period: time.Minute, Retry: time.Minute, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		all, err := Channels(ctx, db)
		if err != nil {
			return lease.Outcome{}, err
		}
		return lease.Outcome{Problems: channelProblems(all)}, nil
	}}
}

// channelProblems trả một sự cố gấp cho mỗi kênh đang bật mà đỏ. Câu báo nói có kênh nào nhận thay không: không còn kênh nào thì chính sự cố này cũng không tới được ai, và chuông canh ở ngoài là thứ còn lại.
func channelProblems(all []Channel) []lease.Problem {
	healthy := 0
	for _, c := range all {
		if c.Enabled && !c.Red() {
			healthy++
		}
	}
	instead := "các kênh khác đang nhận thay mọi tin của nó"
	if healthy == 0 {
		instead = "không còn kênh nào nhận thay"
	}
	var out []lease.Problem
	for _, c := range all {
		if !c.Enabled || !c.Red() {
			continue
		}
		reason := "không rõ"
		if c.LastError != nil {
			reason = *c.LastError
		}
		out = append(out, lease.Problem{Key: "channel-down:" + c.Name, Urgent: true, Text: fmt.Sprintf(
			"kênh %s không gửi được (%s); %s. Sửa rồi thử lại: siemctl notify update, siemctl notify test %s", c.Name, reason, instead, c.Name)})
	}
	return out
}
