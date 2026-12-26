package monitor

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestQueueProblems: 50% là nhẹ, 80% hay phải dừng là gấp, dự báo chạm ngưỡng trong 6 giờ là nhẹ dù mới đầy 10%. Không đo được quá năm phút là một sự cố gấp chung cho mọi hàng đợi, và số cũ của hàng đợi đó không được dùng nữa. Không biết thì sự cố của lượt trước đứng yên; biết là đã vơi thì nó mới hết (INV-06).
func TestQueueProblems_INV06(t *testing.T) {
	t.Parallel()
	filling := []lease.Problem{{Key: "queue-filling:ingest.raw", Urgent: true, Text: "đầy 95%"}, {Key: "queue-unmeasured"}, {Key: "queue-filling:da-bo"}}
	queues := []Queue{{Name: "ingest.raw"}, {Name: "events.norm"}}
	fine := kafkax.FillStatus{Measured: true, Ratio: 0.01, Usable: 100 * gigabyte}
	for _, tt := range []struct {
		name string
		raw  kafkax.FillStatus
		old  []lease.Problem
		want string // khoá, thêm "!" khi gấp; rỗng là không có gì
		text string // phải có trong câu
	}{
		{name: "gần trống", raw: fine},
		{name: "49%", raw: kafkax.FillStatus{Measured: true, Ratio: 0.499}},
		{name: "50%", raw: kafkax.FillStatus{Measured: true, Ratio: 0.5}, want: "queue-filling:ingest.raw", text: "đầy 50%"},
		{name: "79%", raw: kafkax.FillStatus{Measured: true, Ratio: 0.799}, want: "queue-filling:ingest.raw", text: "đầy 79%"},
		{name: "80%", raw: kafkax.FillStatus{Measured: true, Ratio: 0.8}, want: "queue-filling:ingest.raw!"},
		{name: "10% mà đầy trong 5 giờ", raw: kafkax.FillStatus{Measured: true, Ratio: 0.1, StopIn: 5 * time.Hour}, want: "queue-filling:ingest.raw", text: "5h0m0s nữa"},
		{name: "10% và đầy sau 7 giờ", raw: kafkax.FillStatus{Measured: true, Ratio: 0.1, StopIn: 7 * time.Hour}},
		{name: "phải dừng ở 70% vì còn đo thô", raw: kafkax.FillStatus{Measured: true, Ratio: 0.7, Stopped: true}, want: "queue-filling:ingest.raw!", text: "ngừng ghi thêm"},
		{name: "phải dừng vì ổ đĩa", raw: kafkax.FillStatus{Measured: true, Ratio: 0.02, Stopped: true, Usable: 4 * gigabyte}, want: "queue-filling:ingest.raw!", text: "ổ đĩa"},
		{name: "vừa bật, chưa đo", raw: kafkax.FillStatus{Age: 20 * time.Second}},
		{name: "không đo được từ lúc bật", raw: kafkax.FillStatus{Age: 6 * time.Minute}, want: "queue-unmeasured!", text: "ingest.raw quá"},
		{name: "mất số đo lúc đang 95%", raw: kafkax.FillStatus{Measured: true, Ratio: 0.95, Stopped: true, Age: 6 * time.Minute}, want: "queue-unmeasured!"},
		{name: "vừa bật lại, chưa đo, lượt trước đang đầy", raw: kafkax.FillStatus{Age: 20 * time.Second}, old: filling, want: "queue-filling:ingest.raw!", text: "đầy 95%"},
		{name: "Kafka chết lúc hàng đợi đang đầy", raw: kafkax.FillStatus{Measured: true, Age: 6 * time.Minute}, old: filling, want: "queue-filling:ingest.raw! queue-unmeasured!", text: "đầy 95%"},
		{name: "đo lại được và đã vơi", raw: fine, old: filling},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := queueProblems(queues, []kafkax.FillStatus{tt.raw, fine}, tt.old)
			if keys(got) != tt.want {
				t.Fatalf("sự cố = %q, muốn %q", keys(got), tt.want)
			}
			if tt.want != "" && !strings.Contains(got[0].Text, tt.text) {
				t.Errorf("câu %q, muốn có %q", got[0].Text, tt.text)
			}
		})
	}
	blind := kafkax.FillStatus{Age: time.Hour}
	if got := queueProblems(queues, []kafkax.FillStatus{blind, blind}, nil); keys(got) != "queue-unmeasured!" || !strings.Contains(got[0].Text, "ingest.raw, events.norm") {
		t.Errorf("Kafka chết: %+v, muốn một sự cố nêu cả hai", got)
	}
}

// keys viết gọn các sự cố: khoá cách nhau bằng dấu cách, thêm "!" khi gấp.
func keys(problems []lease.Problem) string {
	var out []string
	for _, p := range problems {
		k := p.Key
		if p.Urgent {
			k += "!"
		}
		out = append(out, k)
	}
	return strings.Join(out, " ")
}
