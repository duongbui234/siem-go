package search

import (
	"context"
	"time"
)

// Sweep chạy một lượt dọn ngay, cho bài không muốn chờ nhịp của Run.
func Sweep(ctx context.Context, s *Service) error { return s.sweep(ctx) }

// SetClock thay đồng hồ của Service, cho bài về hạn giữ. Gọi trước Run: trường này không có khoá.
func SetClock(s *Service, now func() time.Time) { s.now = now }
