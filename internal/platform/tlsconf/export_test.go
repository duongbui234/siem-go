package tlsconf

import (
	"context"
	"log/slog"
)

// Reload đọc lại tệp một lần ngay, cho bài không muốn chờ nhịp của Run.
func Reload(ctx context.Context, w *Watcher, log *slog.Logger) { w.reload(ctx, log) }
