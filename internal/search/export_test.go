package search

import (
	"context"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
)

// Sweep chạy một lượt dọn ngay, cho bài không muốn chờ nhịp của Run.
func Sweep(ctx context.Context, s *Service) error { return s.sweep(ctx) }

// SetClock thay đồng hồ của Service, cho bài về hạn giữ. Gọi trước Run: trường này không có khoá.
func SetClock(s *Service, now func() time.Time) { s.now = now }

// NewForLogs dựng một Service chỉ đủ để thử các dòng log về kho, không nối kho nào.
func NewForLogs(log *slog.Logger) *Service {
	return &Service{cfg: Config{Log: log}, outage: errclass.NewOutageTracker(outageAfter)}
}

// Stored đưa cho vòng nhận một kết quả hỏi kho.
func Stored(ctx context.Context, s *Service, err error) { s.stored(ctx, err) }

// TidyFailed báo một lượt dọn hỏng.
func TidyFailed(ctx context.Context, s *Service, err error) { s.tidyFailed(ctx, err) }
