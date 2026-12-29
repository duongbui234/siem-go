package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// fakeBounds đứng thay Kafka cho rawDLQCheck: trả đúng biên bài đặt và ghi lại mốc đã được hỏi.
type fakeBounds struct {
	bounds kafkax.Bounds
	err    error
	since  time.Time
}

// Bounds thực hiện dlqBounds.
func (f *fakeBounds) Bounds(_ context.Context, _ string, since time.Time) (kafkax.Bounds, error) {
	f.since = since
	return f.bounds, f.err
}

// TestRawDLQCheck_Ticket08 khoá báo động của dòng làm parser panic: topic lỗi nhận bản ghi trong 24 giờ qua thì có đúng
// một sự cố gấp mang tổng số trên mọi partition; không nhận gì thì không có; Kafka không trả lời thì lượt đó lỗi chứ
// không đóng sự cố.
func TestRawDLQCheck_Ticket08(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name     string
		bounds   kafkax.Bounds
		err      error
		problems int
		wantErr  bool
	}{
		{name: "không có gì mới", bounds: kafkax.Bounds{End: map[int32]int64{0: 7, 1: 0}, Since: map[int32]int64{0: 7, 1: 0}}},
		{name: "hai partition có bản ghi mới", bounds: kafkax.Bounds{End: map[int32]int64{0: 9, 1: 4}, Since: map[int32]int64{0: 7, 1: 3}}, problems: 1},
		{name: "Kafka không trả lời", err: errors.New("connection refused"), wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			kafka := &fakeBounds{bounds: tt.bounds, err: tt.err}
			out, err := rawDLQCheck(kafka, "ingest.raw.dlq", func() time.Time { return now }).Run(t.Context(), nil)
			if (err != nil) != tt.wantErr || len(out.Problems) != tt.problems {
				t.Fatalf("problems = %+v, err = %v; muốn %d sự cố, lỗi %v", out.Problems, err, tt.problems, tt.wantErr)
			}
			if want := now.Add(-24 * time.Hour); !kafka.since.Equal(want) {
				t.Errorf("hỏi từ %s, muốn %s", kafka.since, want)
			}
			if tt.problems == 1 {
				p := out.Problems[0]
				const want = "3 dòng log đã vào ingest.raw.dlq trong 24 giờ qua"
				if p.Key != "raw-dlq" || !p.Urgent || len(p.Text) < len(want) || p.Text[:len(want)] != want {
					t.Errorf("sự cố = %+v, muốn gấp, khoá raw-dlq, mở đầu %q", p, want)
				}
			}
		})
	}
}
