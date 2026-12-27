package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/source"
)

// `siemctl smoke`: sự kiện thử mà target jobs tự gửi (LLD 06 mục 3.3).

// runSmoke chạy `siemctl smoke setup|status`, hay cả bài thử khi không có từ nào (smokeThrough); args là phần đứng sau "smoke". Mọi lệnh dùng tài khoản quản trị PostgreSQL.
func runSmoke(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return smokeThrough(ctx, args, env, out, errOut)
	}
	if len(args) != 1 || args[0] != "setup" && args[0] != "status" {
		return &UsageError{Err: errors.New(usage)}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	if args[0] == "setup" {
		return smokeSetup(ctx, conn, env, out, errOut)
	}
	a, err := monitor.ReadAvailability(ctx, conn)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, a)
	return err
}

// smokeSetup tạo nguồn smoke nếu chưa có, cùng một token mới cho nó, trong một giao dịch và một dòng kiểm toán
// "smoke.setup", rồi in token ra out đúng một lần như `token create`. Chạy lại thì có thêm một token; cái cũ vẫn
// dùng được tới khi bị thu hồi, để đổi token mà không hở lúc nào.
func smokeSetup(ctx context.Context, db pgdb.Beginner, env []string, out, errOut io.Writer) error {
	ensure := func(store *source.Store) error { return store.EnsureSmoke(ctx, monitor.ProbeParser) }
	if err := createToken(ctx, db, env, "smoke.setup", source.Smoke, ensure, out, errOut); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(errOut, "give it to the jobs target as SIEM_PROBE_TOKEN, with SIEM_PROBE_URL naming the ingest door; tokens made earlier still work, see `siemctl token list`")
	return nil
}
