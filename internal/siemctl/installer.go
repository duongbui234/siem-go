package siemctl

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/platform/buildinfo"
)

// `siemctl install`, `siemctl upgrade` và `siemctl compose`: cài một bản kiểu một máy, đưa nó lên bản mới, rồi chạy
// lệnh quản trị trên nó. Thân nằm ở gói installer; tệp này chỉ đọc cờ và nối máy thật vào.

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
	if opts.Binary, err = os.Executable(); err != nil {
		return err
	}
	// Môi trường của người gọi đi vào lệnh docker nguyên vẹn (DOCKER_HOST, context, HOME); bộ cài tự từ chối daemon ở
	// máy khác.
	return installer.New(opts, env, installer.Host{}, installer.CLI{Env: env}, out).Run(ctx)
}

// defaultInstallDir là thư mục cài khi không gõ -dir; defaultDemoDir là của bản thử (-demo).
const (
	defaultInstallDir = "/etc/siem-go"
	defaultDemoDir    = "/etc/siem-go-demo"
)

// parseInstaller đọc cờ của `siemctl install` và kiểm chúng, chưa nhìn tới máy. Cờ không gõ để trống, để bộ cài lấy
// từ bản ghi của lần trước rồi mới tới mặc định. version là phiên bản của siemctl đang chạy. Lỗi là *UsageError.
func parseInstaller(args []string, version string) (installer.Options, error) {
	o := installer.Options{Version: version}
	var names, ips stringList
	var offset int
	flags := newFlags("siemctl install")
	flags.StringVar(&o.Dir, "dir", defaultInstallDir, "directory for the configuration and secrets")
	flags.StringVar(&o.Project, "project", "", "name of the Docker Compose project (default siem-go)")
	flags.StringVar(&o.Subnet, "subnet", "", "first three numbers of the Compose network's /24 (default 10.91.83)")
	flags.IntVar(&offset, "port-offset", 0, "add this to every port")
	flags.StringVar(&o.Image, "image", "", "siem-go image to run (default siem-go:<version of siemctl>)")
	flags.StringVar(&o.PostgresImage, "postgres-image", "", "PostgreSQL image with pgBackRest (default siem-go-postgres:local)")
	flags.Var(&names, "name", "host name other machines use for this one (repeatable)")
	flags.Var(&ips, "ip", "IP address other machines use for this one (repeatable)")
	flags.BoolVar(&o.NoGeoIPDownload, "no-geoip-download", false, "do not download the DB-IP GeoIP databases every month")
	flags.BoolVar(&o.Adopt, "adopt", false, "take over an installation made by deploy/single/setup.sh")
	flags.BoolVar(&o.WithoutBackup, "without-backup", false, "take over even though that installation has no off-host backup")
	flags.BoolVar(&o.Demo, "demo", false, "build a separate demo installation fed with fake logs (default -dir "+defaultDemoDir+")")
	if err := parseFlags(flags, args, 0); err != nil {
		return installer.Options{}, err
	}
	// "-port-offset 0" gõ tường minh khác với không gõ: nó được so với bản ghi.
	typedDir := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "port-offset":
			o.PortOffset = &offset
		case "dir":
			typedDir = true
		}
	})
	if o.Demo && !typedDir {
		o.Dir = defaultDemoDir
	}
	o.Names, o.IPs = names, ips
	if err := o.Validate(); err != nil {
		return installer.Options{}, &UsageError{Err: err}
	}
	return o, nil
}

// runUpgrade chạy `siemctl upgrade …`: đưa bản cài lên phiên bản của chính siemctl này (LLD 13 mục 3.8).
func runUpgrade(ctx context.Context, args, env []string, out io.Writer) error {
	opts, err := parseUpgrade(args, buildinfo.Version())
	if err != nil {
		return err
	}
	if opts.Binary, err = os.Executable(); err != nil {
		return err
	}
	return installer.New(opts, env, installer.Host{}, installer.CLI{Env: env}, out).Upgrade(ctx)
}

// parseUpgrade đọc cờ của `siemctl upgrade`. Lỗi là *UsageError.
func parseUpgrade(args []string, version string) (installer.Options, error) {
	o := installer.Options{Version: version}
	flags := newFlags("siemctl upgrade")
	flags.StringVar(&o.Dir, "dir", defaultInstallDir, "directory of the installation")
	flags.StringVar(&o.Image, "image", "", "siem-go image of the new version (default siem-go:<version of siemctl>)")
	flags.StringVar(&o.PostgresImage, "postgres-image", "", "PostgreSQL image (default: the one installed)")
	flags.BoolVar(&o.Stores, "stores", false, "allow this release to change the Kafka, ClickHouse or PostgreSQL image")
	if err := parseFlags(flags, args, 0); err != nil {
		return installer.Options{}, err
	}
	return o, nil
}

// runCompose chạy `siemctl compose [-dir d] <đối số của docker compose>…`. Cờ của siemctl đứng trước đối số đầu tiên
// không phải cờ; từ đó trở đi là của Compose, nguyên vẹn.
func runCompose(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	var dir string
	flags := newFlags("siemctl compose")
	flags.StringVar(&dir, "dir", defaultInstallDir, "directory of the installation")
	if err := flags.Parse(args); err != nil {
		return &UsageError{Err: err}
	}
	if flags.NArg() == 0 {
		return &UsageError{Err: errors.New("siemctl compose: give a docker compose command, like ps or logs")}
	}
	return installer.Passthrough(ctx, dir, flags.Args(), env, installer.CLI{Env: env}, in.Reader, out, errOut)
}
