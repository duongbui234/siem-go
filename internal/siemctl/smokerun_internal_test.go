package siemctl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestSmoke_StopsAtTheBrokenStage: phá lần lượt từng chặng của bảy, mỗi chặng theo ba kiểu: không bao giờ tới, hỏng hẳn, và không hỏi được. Kiểu nào thì lệnh cũng dừng đúng ở chặng đó, in các chặng trước là đạt, nói đang thiếu gì và nên xem gì, và không hỏi chặng nào sau nó. Chặng 2 và 5 không phá được bằng
// tiến trình thật trong bài E2E, nên chúng chỉ được kiểm ở đây.
func TestSmoke_StopsAtTheBrokenStage(t *testing.T) {
	t.Parallel()
	stages := (&smokeRun{}).stages(kafkax.NewNames("bai-thu."))
	if len(stages) != 7 {
		t.Fatalf("có %d chặng, muốn bảy", len(stages))
	}
	for kind, tt := range map[string]struct {
		answer answer
		err    error
		want   string // phải có trong dòng HỎNG
	}{
		"không bao giờ tới": {answer: answer{detail: "còn thiếu thứ này"}, want: "quá 4s: còn thiếu thứ này"},
		"hỏng hẳn":          {answer: answer{broken, "sai ở đây"}, want: "HỎNG   sai ở đây"},
		"không hỏi được":    {err: errors.New("connection refused"), want: "HỎNG   connection refused"},
	} {
		for bad := range stages {
			t.Run(fmt.Sprintf("%s, chặng %d", kind, bad+1), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					asked := make([]int, len(stages))
					fake := make([]stage, len(stages))
					for i, s := range stages {
						s.check = func(context.Context) (answer, error) {
							asked[i]++
							switch {
							case i == bad:
								return tt.answer, tt.err
							case asked[i] < 3: // chặng nào cũng cần hỏi vài lần mới tới
								return answer{detail: "chưa"}, nil
							}
							return answer{passed, "thấy rồi,"}, nil
						}
						fake[i] = s
					}
					var out strings.Builder
					err := runStages(t.Context(), &out, fake, 4*time.Second)
					if want := fmt.Sprintf("smoke test stopped at stage %d of 7", bad+1); err == nil || err.Error() != want {
						t.Errorf("runStages = %v, muốn %q", err, want)
					}
					text := out.String()
					if strings.Count(text, " đạt ") != bad || !strings.Contains(text, tt.want) || !strings.Contains(text, "Xem tiếp: "+stages[bad].hint) {
						t.Errorf("in ra:\n%s", text)
					}
					for i := bad + 1; i < len(asked); i++ {
						if asked[i] > 0 {
							t.Errorf("chặng %d vẫn được hỏi sau khi chặng %d hỏng", i+1, bad+1)
						}
					}
				})
			})
		}
	}
}

// TestSmoke_AllStagesPass: mọi chặng đạt thì trả nil, mỗi chặng một dòng. Câu trả lời tới đúng lúc hạn vừa hết vẫn được tin; người chạy bấm Ctrl-C thì không in "HỎNG" cho một chặng không hỏng.
func TestSmoke_AllStagesPass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		slow := stage{name: "chậm", limit: time.Second, check: func(ctx context.Context) (answer, error) {
			<-ctx.Done()
			return answer{passed, "vừa kịp,"}, nil
		}}
		var out strings.Builder
		if err := runStages(t.Context(), &out, []stage{slow, slow}, 0); err != nil || strings.Count(out.String(), "đạt    vừa kịp, sau") != 2 {
			t.Errorf("runStages = %v\n%s", err, out.String())
		}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(500*time.Millisecond, cancel)
		out.Reset()
		stuck := stage{name: "treo", limit: time.Minute, check: func(ctx context.Context) (answer, error) {
			<-ctx.Done()
			return answer{}, ctx.Err()
		}}
		if err := runStages(ctx, &out, []stage{stuck}, 0); !errors.Is(err, context.Canceled) || out.String() != "" {
			t.Errorf("Ctrl-C: %v\n%s", err, out.String())
		}
	})
}
