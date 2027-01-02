package monitor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestQuotaProblems_T03: mỗi nguồn đã chạm hạn mức là một sự cố mang tên nó; gấp khi và chỉ khi có gói UDP mất, và khi đó
// câu báo không được nói là chưa mất gì.
func TestQuotaProblems_T03(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		seen []QuotaSeen
		want string // khoá, thêm "!" khi gấp
		text []string
		not  string
	}{
		{name: "không ai chạm"},
		{name: "dòng toàn số 0", seen: []QuotaSeen{{Source: "fw-1", Limit: 2_000_000}}},
		{
			name: "HTTP", seen: []QuotaSeen{{Source: "web-01", Limit: 2_000_000, HTTP: 17}}, want: "quota:web-01",
			text: []string{"nguồn web-01 gửi quá hạn mức 2 MB mỗi giây", "HTTP 429", "chưa có log nào bị bỏ ở phía siem-go", "siemctl source limit web-01 "},
			not:  "KHÔNG",
		},
		{
			name: "UDP mất gói", seen: []QuotaSeen{{Source: "fw-1", Limit: 2_500_000, HTTP: 1, Dropped: 240}}, want: "quota:fw-1!",
			text: []string{"2,5 MB", "240 gói syslog UDP", "10 phút", "KHÔNG lấy lại được", "siemctl source limit fw-1 "},
			not:  "chưa có log nào bị bỏ",
		},
		{name: "chỉ syslog", seen: []QuotaSeen{{Source: "sw-1", Limit: 100_000, Syslog: 3}}, want: "quota:sw-1", text: []string{"100 KB"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := quotaProblems(tt.seen)
			if keys(got) != tt.want {
				t.Fatalf("sự cố = %q, muốn %q", keys(got), tt.want)
			}
			for _, text := range tt.text {
				if !strings.Contains(got[0].Text, text) {
					t.Errorf("câu %q, muốn có %q", got[0].Text, text)
				}
			}
			if tt.not != "" && strings.Contains(got[0].Text, tt.not) {
				t.Errorf("câu %q, không được có %q", got[0].Text, tt.not)
			}
		})
	}
}

// TestQuotaJob_INV06: việc hỏi đúng 10 phút, và đọc hỏng thì lượt hỏng để sự cố của lượt trước đứng yên.
func TestQuotaJob_INV06(t *testing.T) {
	t.Parallel()
	var asked time.Duration
	job := QuotaJob(func(_ context.Context, within time.Duration) ([]QuotaSeen, error) {
		asked = within
		return []QuotaSeen{{Source: "fw-1", Limit: 2_000_000, HTTP: 1}}, nil
	})
	out, err := job.Run(t.Context(), nil)
	if err != nil || keys(out.Problems) != "quota:fw-1" || asked != 10*time.Minute {
		t.Errorf("lượt = %q %v, hỏi %v", keys(out.Problems), err, asked)
	}
	broken := QuotaJob(func(context.Context, time.Duration) ([]QuotaSeen, error) { return nil, errors.New("down") })
	if _, err := broken.Run(t.Context(), nil); err == nil {
		t.Error("đọc hỏng mà lượt vẫn thành công: sự cố đang mở sẽ bị đóng")
	}
}
