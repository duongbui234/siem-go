package detect_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
)

// fakeProgress trả offset đã commit và offset cuối mà bài đặt, theo topic.
type fakeProgress struct {
	committed, ends map[string]map[int32]int64
	err             error
}

// Committed cài detect.Progress.
func (f *fakeProgress) Committed(_ context.Context, _, topic string) (map[int32]int64, error) {
	return f.committed[topic], f.err
}

// Ends cài detect.Progress.
func (f *fakeProgress) Ends(_ context.Context, topic string) (map[int32]int64, error) {
	return f.ends[topic], f.err
}

// TestMatcherCheck_INV06: nhóm còn việc mà offset đứng năm phút là sự cố gấp, cho matcher lẫn cho bộ đọc alert của jobs.
// Nhóm rảnh, nhóm chậm mà vẫn tiến, partition chưa commit lần nào thì không. Quãng việc canh không chạy thì đếm lại.
func TestMatcherCheck_INV06(t *testing.T) {
	t.Parallel()
	kafka := &fakeProgress{
		committed: map[string]map[int32]int64{"norm": {0: 10}, "alert": {0: 5}},
		ends:      map[string]map[int32]int64{"norm": {0: 10, 1: 99}, "alert": {0: 5}},
	}
	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	job := detect.MatcherCheckJob(kafka, detect.Stream{Group: "matcher", Topic: "norm"}, detect.Stream{Group: "alerts", Topic: "alert"},
		func() time.Time { return now })
	// run chạy một lượt mỗi phút trong minutes phút, gọi step trước mỗi lượt, rồi trả khoá của lượt cuối.
	run := func(minutes int, step func()) []string {
		t.Helper()
		keys := []string{}
		for range minutes {
			now = now.Add(time.Minute)
			if step != nil {
				step()
			}
			out, err := job.Run(t.Context(), nil)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			keys = keys[:0]
			for _, p := range out.Problems {
				if !p.Urgent {
					t.Errorf("%s không gấp", p.Key)
				}
				keys = append(keys, p.Key)
			}
		}
		return keys
	}
	check := func(what string, got []string, want ...string) {
		t.Helper()
		if diff := cmp.Diff(append([]string{}, want...), got); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", what, diff)
		}
	}

	check("cả hai rảnh, lâu", run(20, nil))
	kafka.ends["norm"][0] = 1000
	check("matcher vừa có việc", run(1, nil))
	check("chậm mà vẫn tiến", run(10, func() { kafka.committed["norm"][0]++ }))
	check("đứng bốn phút", run(4, nil))
	check("đứng năm phút", run(1, nil), "matcher-stuck")
	kafka.ends["alert"][0] = 9
	check("cả bộ đọc alert", run(5, nil), "matcher-stuck", "alerts-stuck")
	kafka.committed["norm"][0], kafka.committed["alert"][0] = 1000, 9
	check("đọc hết", run(1, nil))

	kafka.ends["norm"][0] = 2000
	run(3, nil)
	now = now.Add(time.Hour) // việc canh không chạy một giờ
	check("sau quãng nghỉ thì đếm lại", run(5, nil))
	check("rồi mới kêu", run(1, nil), "matcher-stuck")

	kafka.err = errors.New("kafka không trả lời")
	if _, err := job.Run(t.Context(), nil); err == nil {
		t.Error("Kafka hỏng mà Run = nil")
	}
}
