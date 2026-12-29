// Package installer là thân của `siemctl install`: đi từ một máy Linux có Docker tới một bản siem-go kiểu một máy đang
// chạy (LLD 11b). Docker và phép đo máy đi qua hai interface Docker và Machine, nên mọi đường lỗi thử được mà không
// cần máy hỏng thật.
//
// Gói này không import storage, chmigrate hay pgx: tạo bảng, tạo người quản trị và gửi sự kiện thử chạy bằng siemctl
// BÊN TRONG image đang cài, nên lược đồ và luật luôn cùng bản với tiến trình sẽ chạy.
package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// Options là những gì người chạy gõ cho một lần cài. Trường để trống nghĩa là "không gõ": lấy từ bản ghi của lần
// trước, không có thì mặc định.
type Options struct {
	Dir           string   // thư mục cài, giữ cấu hình và bí mật
	Project       string   // tên dự án Compose; volume và container mang tiền tố này
	Subnet        string   // ba số đầu của dải /24 cho mạng Compose
	PortOffset    *int     // cộng vào mọi cổng, để dựng bản thứ hai trên cùng máy; nil: không gõ
	Image         string   // image siem-go sẽ chạy
	PostgresImage string   // image PostgreSQL có pgBackRest
	Names         []string // tên mà máy khác gọi tới bản cài (-name)
	IPs           []string // địa chỉ mà máy khác gọi tới bản cài (-ip)
	// NoGeoIPDownload (-no-geoip-download): siem.yaml mới sinh không bật việc tải dữ liệu GeoIP hằng tháng. Chỉ có tác
	// dụng lúc siem.yaml được sinh, vì tệp đó không bao giờ bị ghi đè.
	NoGeoIPDownload bool
	Version         string // phiên bản của siemctl đang chạy; image phải cùng bản
}

// Validate kiểm các cờ đã gõ, trước khi nhìn tới máy hay thư mục cài.
func (o Options) Validate() error {
	_, err := resolve(o, nil, false)
	if o.Dir == "" {
		return errors.Join(errors.New("-dir: empty"), err)
	}
	return err
}

// Installer cài một bản. Dùng một lần, trên một goroutine.
type Installer struct {
	opts    Options
	env     []string // môi trường của người chạy, gốc để dựng môi trường cho compose
	machine Machine
	docker  Docker
	out     io.Writer // tiến độ cho người đọc

	dir       string   // thư mục cài, đường tuyệt đối; có sau prepare
	set       settings // lựa chọn đã gộp; có sau prepare
	completed bool     // bản cài đã xong một lần trước lượt này (có tệp installed); có sau prepare
	// wroteConfig là lượt này đã sinh siem.yaml, nên bảng tổng kết nhắc lại chuyện GeoIP.
	wroteConfig bool

	// checkpoint chỉ test đặt: được gọi trước mỗi việc có tác dụng ra ngoài (ghi tệp, lệnh compose), và lỗi nó trả
	// thay cho việc đó. Nhờ vậy bài thử "bị giết ở bước này rồi chạy lại" không phải giết tiến trình thật.
	checkpoint func(step string) error
}

// New dựng Installer. env là môi trường của người chạy (os.Environ). out nhận tiến độ bằng tiếng Việt, không bao giờ
// nhận bí mật nào ngoài mật khẩu quản trị đầu tiên.
func New(opts Options, env []string, machine Machine, docker Docker, out io.Writer) *Installer {
	opts.Names, opts.IPs = slices.Clone(opts.Names), slices.Clone(opts.IPs)
	return &Installer{opts: opts, env: slices.Clone(env), machine: machine, docker: docker, out: out}
}

// Run chạy các bước của `siemctl install` theo thứ tự (LLD 11b mục 3.4). Chặn tới khi xong hay ctx huỷ. Chạy lại
// được sau mọi lỗi: mỗi bước chỉ làm phần còn thiếu. Trả nil chỉ khi một sự kiện thử đã đi hết đường.
func (in *Installer) Run(ctx context.Context) (err error) {
	defer func() {
		// Bị ngắt thì bước đang chạy trả lỗi của riêng nó ("exit status 130" của Docker, "sự kiện thử không đi được"),
		// nghe như hỏng thật. Nói trước rằng lệnh bị ngắt, giữ nguyên lỗi gốc phía sau.
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("interrupted (%w), run siemctl install again to finish: %w", ctx.Err(), err)
		}
	}()
	if err := in.prepare(); err != nil {
		return err
	}
	if err := in.preflight(ctx); err != nil {
		return err
	}
	if err := in.checkExisting(ctx); err != nil {
		return err
	}
	if err := in.writeConfig(); err != nil {
		return err
	}
	if err := in.startStores(ctx); err != nil {
		return err
	}
	if err := in.createTables(ctx); err != nil {
		return err
	}
	password, err := in.firstAdmin(ctx)
	if password != "" {
		// In lúc hàm trả về, kể cả khi một bước sau hỏng hay người chạy bấm Ctrl-C: mật khẩu đã đặt mà không in thì
		// không ai đăng nhập được.
		defer in.printPassword(password)
	}
	if err != nil {
		return err
	}
	if err := in.startSIEM(ctx); err != nil {
		return err
	}
	if err := in.smoke(ctx); err != nil {
		return err
	}
	if err := in.markInstalled(); err != nil {
		return err
	}
	in.summary()
	return nil
}

// prepare đọc thư mục cài và chốt lựa chọn, trước mọi phép đo. Không ghi gì. Thư mục của bản cài bằng script bị từ
// chối ngay ở đây: đo tiếp thì người chạy chỉ thấy "cổng bận" vì chính bản đó đang giữ cổng.
func (in *Installer) prepare() error {
	dir, err := filepath.Abs(in.opts.Dir)
	if err != nil {
		return err
	}
	// compose.yaml ghép đường dẫn này vào cú pháp volume "nguồn:đích".
	if strings.ContainsAny(dir, ":\n") {
		return fmt.Errorf("-dir %q: must not contain ':' or a line break", dir)
	}
	if root := gitRoot(dir); root != "" {
		return fmt.Errorf("%s is inside the git tree %s: secrets must never be committed, nothing was changed", dir, root)
	}
	script, err := scriptInstall(dir)
	if err != nil {
		return err
	}
	if script {
		return fmt.Errorf("%s was set up by deploy/single/setup.sh; taking it over is not built yet (ticket 48), nothing was changed", dir)
	}
	rec, err := readRecord(dir)
	if err != nil {
		return err
	}
	done, err := readInstalled(dir)
	if err != nil {
		return err
	}
	if done != "" && done != in.opts.Version {
		return fmt.Errorf("%s was installed with %s, this siemctl is %s: that is an upgrade, not an install, nothing was changed", dir, done, in.opts.Version)
	}
	set, err := resolve(in.opts, rec, done != "")
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	in.dir, in.set, in.completed = dir, set, done != ""
	return nil
}

// startStores là bước 5: ba kho chạy và khoẻ. Compose tự bỏ qua cái đã chạy đúng cấu hình.
func (in *Installer) startStores(ctx context.Context) error {
	in.say("Ba kho: Kafka, ClickHouse, PostgreSQL (lần đầu phải tải image)")
	if err := in.compose(ctx, in.out, "up", "-d", "--wait", "--wait-timeout", "300", serviceKafka, serviceClickHouse, servicePostgres); err != nil {
		return fmt.Errorf("start the stores: %w; look at: siemctl compose -dir %s logs", err, in.dir)
	}
	return nil
}

// createTables là bước 6: bảng, topic và mã bản cài, rồi múi giờ của máy. Cả hai chạy bằng siemctl trong image sắp
// chạy, và chạy lại được. `migrate up` từ chối khi mã bản cài ở cấu hình, PostgreSQL và ClickHouse lệch nhau.
func (in *Installer) createTables(ctx context.Context) error {
	in.say("Bảng, topic và mã bản cài")
	if err := in.compose(ctx, in.out, "run", "--rm", "-T", "siemctl", "migrate", "up", "-config", "/etc/siem-go/siem.yaml"); err != nil {
		return fmt.Errorf("create the tables: %w", err)
	}
	zone := in.machine.TimeZone()
	if zone == "" {
		return nil
	}
	// Chỉ là cách in giờ cho người đọc, nên hỏng thì đi tiếp.
	if err := in.compose(ctx, in.out, "run", "--rm", "-T", "siemctl", "install", "timezone", zone, "-if-unset"); err != nil {
		if ctx.Err() != nil {
			return err
		}
		in.say("  chú ý  chưa khai được múi giờ " + zone + ", giờ in theo UTC; khai tay: siemctl install timezone <tên>")
	}
	return nil
}

// say in một dòng tiến độ. Lỗi ghi ra terminal không đổi được kết quả cài nên bị bỏ qua.
func (in *Installer) say(line string) { _, _ = fmt.Fprintln(in.out, line) }
