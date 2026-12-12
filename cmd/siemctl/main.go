// Lệnh siemctl là CLI quản trị của mini-siem (quy-trinh-ky-thuat mục 3.1). main chỉ nối tín hiệu
// với siemctl.Run và chọn mã thoát (quy-tac-code mục 3): 0 thành công, 2 dùng sai, 1 lỗi khác.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/duongbui234/mini-siem/internal/siemctl"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := siemctl.Run(ctx, os.Args[1:], os.Environ(), os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "siemctl:", err)
	}
	os.Exit(siemctl.ExitCode(err))
}
