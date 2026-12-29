package app

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

// countingHandler đếm số dòng log, để bài kiểm rằng kho chết lâu không lấp log.
type countingHandler struct {
	slog.Handler
	lines *int
}

// Handle đếm một dòng rồi bỏ nó. Vòng kiểm chạy một goroutine nên không cần khoá.
func (h countingHandler) Handle(context.Context, slog.Record) error {
	*h.lines++
	return nil
}

// Enabled cho mọi mức đi tới Handle, kể cả khi handler bên dưới bỏ hết.
func (countingHandler) Enabled(context.Context, slog.Level) bool { return true }

// TestCheckStoreInstall: kho đúng thì vòng kiểm đứng chờ tới lúc tắt (trả về sớm là tắt cả tiến trình); kho trả lời mà
// sai hay trống thì dừng ngay, lỗi nêu cả hai mã; kho chưa trả lời thì không chặn gì, hỏi lại giãn dần và chỉ log
// một dòng.
func TestCheckStoreInstall(t *testing.T) {
	t.Parallel()
	own := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	other := uuid.MustParse("7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34")
	type reply struct {
		ids   []uuid.UUID
		found bool
		err   error
	}
	down := reply{err: errors.New("connection refused")}
	right := reply{ids: []uuid.UUID{own}, found: true}
	for _, tt := range []struct {
		name    string
		replies []reply // lần hỏi thứ n nhận phần tử n; hết thì lặp phần tử cuối
		// wantErr là các mẩu phải có trong lỗi; rỗng: vòng kiểm phải đứng chờ tới khi bị huỷ.
		wantErr  []string
		asks     int // số lần hỏi sau 10 phút đồng hồ giả
		logLines int
	}{
		{name: "đúng bản cài", replies: []reply{right}, asks: 1},
		{name: "kho chết rồi sống lại", replies: []reply{down, down, down, right}, asks: 4, logLines: 1},
		// 1, 2, 4, 8, 16 giây rồi cứ 30 giây một lần: sau 600 giây là lần hỏi ở 0, 1, 3, 7, 15, 31, 61, …, 571.
		{name: "kho chết mãi", replies: []reply{down}, asks: 24, logLines: 1},
		{
			name: "kho của bản cài khác", replies: []reply{{ids: []uuid.UUID{other}, found: true}}, asks: 1,
			wantErr: []string{"belongs to install", other.String(), own.String()},
		},
		{
			name: "kho bị hai bản cài ghi", replies: []reply{{ids: []uuid.UUID{own, other}, found: true}}, asks: 1,
			wantErr: []string{"belongs to install", other.String()},
		},
		{
			name: "bảng trống", replies: []reply{{found: true}}, asks: 1,
			wantErr: []string{"holds no install id", own.String(), "wrong volume or database"},
		},
		{
			name: "không có bảng", replies: []reply{{}}, asks: 1,
			wantErr: []string{"has no install table", own.String(), "wrong volume or database"},
		},
		{
			name: "kho chết rồi trả lời sai", replies: []reply{down, {}}, asks: 2, logLines: 1,
			wantErr: []string{"has no install table"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				asks, lines := 0, 0
				ask := func(context.Context) ([]uuid.UUID, bool, error) {
					r := tt.replies[min(asks, len(tt.replies)-1)]
					asks++
					return r.ids, r.found, r.err
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					done <- checkStoreInstall(ctx, ask, "siem", own,
						slog.New(countingHandler{slog.DiscardHandler, &lines}))
				}()
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if asks != tt.asks {
					t.Errorf("hỏi kho %d lần, muốn %d", asks, tt.asks)
				}
				if lines != tt.logLines {
					t.Errorf("log %d dòng, muốn %d", lines, tt.logLines)
				}
				select {
				case err := <-done:
					if len(tt.wantErr) == 0 {
						t.Fatalf("vòng kiểm trả về %v khi chưa ai huỷ; process.run sẽ coi đó là lúc tắt", err)
					}
					for _, want := range tt.wantErr {
						if err == nil || !strings.Contains(err.Error(), want) {
							t.Errorf("lỗi = %v, thiếu %q", err, want)
						}
					}
				default:
					if len(tt.wantErr) > 0 {
						t.Fatal("kho trả lời sai mà vòng kiểm vẫn chờ")
					}
					cancel()
					if err := <-done; err != nil {
						t.Errorf("huỷ ctx: lỗi = %v, muốn nil", err)
					}
				}
			})
		})
	}
}
