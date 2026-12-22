// Lệnh siem-go là binary server duy nhất của siem-go; -target chọn container chạy
// trong tiến trình (ADR-0005). main chỉ nối tín hiệu với app.Run và chọn mã thoát
// (quy-tac-code mục 3): 0 thành công, 2 dùng sai cờ hay cấu hình, 1 lỗi khác.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/duongbui234/siem-go/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := app.Run(ctx, os.Args[1:], os.Environ(), os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "siem-go:", err)
	}
	os.Exit(app.ExitCode(err))
}
