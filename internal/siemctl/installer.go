package siemctl

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/platform/buildinfo"
)

// `siemctl install`: cài một bản kiểu một máy. Thân nằm ở gói installer; tệp này chỉ đọc cờ và nối máy thật vào.

// runInstall chạy `siemctl install …`: từ đầu tiên là "timezone" thì khai múi giờ, không có từ con thì cài; args là
// phần đứng sau "install". Tiến độ ra out, lời báo của timezone ra errOut.
func runInstall(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) > 0 && args[0] == "timezone" {
		return runTimezone(ctx, args, env, errOut)
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return &UsageError{Err: errors.New(usage)}
	}
	opts, err := parseInstaller(args, buildinfo.Version())
	if err != nil {
		return err
	}
	// Môi trường của người gọi đi vào lệnh docker nguyên vẹn (DOCKER_HOST, context, HOME); bộ cài tự từ chối daemon ở
	// máy khác.
	return installer.New(opts, installer.Host{}, installer.CLI{Env: env}, out).Run(ctx)
}

// parseInstaller đọc cờ của `siemctl install`, điền mặc định và kiểm chúng, chưa nhìn tới máy. version là phiên bản
// của siemctl đang chạy: image mặc định mang đúng tên bản đó. Lỗi là *UsageError.
func parseInstaller(args []string, version string) (installer.Options, error) {
	o := installer.Options{Version: version}
	var names, ips stringList
	flags := newFlags("siemctl install")
	flags.StringVar(&o.Dir, "dir", "/etc/siem-go", "directory for the configuration and secrets")
	flags.StringVar(&o.Project, "project", "siem-go", "name of the Docker Compose project")
	flags.IntVar(&o.PortOffset, "port-offset", 0, "add this to every port")
	flags.StringVar(&o.Image, "image", "siem-go:"+version, "siem-go image to run")
	flags.StringVar(&o.PostgresImage, "postgres-image", "siem-go-postgres:local", "PostgreSQL image with pgBackRest")
	flags.Var(&names, "name", "host name other machines use for this one (repeatable)")
	flags.Var(&ips, "ip", "IP address other machines use for this one (repeatable)")
	if err := parseFlags(flags, args, 0); err != nil {
		return installer.Options{}, err
	}
	o.Names, o.IPs = names, ips
	if err := o.Validate(); err != nil {
		return installer.Options{}, &UsageError{Err: err}
	}
	return o, nil
}
