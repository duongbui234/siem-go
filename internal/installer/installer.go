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
	// Stores (-stores): cho phép upgrade đổi image của Kafka, ClickHouse, PostgreSQL.
	Stores bool
	// Adopt (-adopt): cho phép install tiếp quản bản cài bằng script; WithoutBackup (-without-backup): tiếp quản cả khi
	// bản đó không khai sao lưu nào.
	Adopt         bool
	WithoutBackup bool
	// Demo (-demo): dựng bản thử riêng có loggen gửi log giả vào. Không bao giờ đè lên bản thật, và ngược lại (T-88).
	Demo bool
	// Binary là đường dẫn của siemctl đang chạy, để chép vào bin/ của bản cài. Rỗng thì không chép (test).
	Binary string
}

// Validate kiểm các cờ đã gõ, trước khi nhìn tới máy hay thư mục cài.
func (o Options) Validate() error {
	_, err := resolve(o, nil, false)
	if o.Demo && o.Adopt {
		err = errors.Join(err, errors.New("-demo, -adopt: a demo is a new installation, not one to take over"))
	}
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
	// unlock nhả khoá thư mục cài; khác nil sau khi lock thành công.
	unlock func()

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
// được sau mọi lỗi: mỗi bước chỉ làm phần còn thiếu. Trả nil chỉ khi một sự kiện thử đã đi hết đường. Thư mục của bản
// cài bằng script thì đi đường tiếp quản (LLD 13 mục 3.8), và không đổi gì khi thiếu -adopt.
func (in *Installer) Run(ctx context.Context) (err error) {
	defer func() {
		if in.unlock != nil {
			in.unlock()
		}
		// Bị ngắt thì bước đang chạy trả lỗi của riêng nó ("exit status 130" của Docker, "sự kiện thử không đi được"),
		// nghe như hỏng thật. Nói trước rằng lệnh bị ngắt, giữ nguyên lỗi gốc phía sau.
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("interrupted (%w), run siemctl install again to finish: %w", ctx.Err(), err)
		}
	}()
	dir, err := installDir(in.opts.Dir)
	if err != nil {
		return err
	}
	script, err := scriptInstall(dir)
	if err != nil {
		return err
	}
	if script {
		if in.opts.Demo {
			return fmt.Errorf("-demo: %s holds a real installation; a demo is a separate one, use another -dir; nothing was changed", dir)
		}
		return in.adopt(ctx, dir)
	}
	done, err := in.unfinished(dir)
	if err != nil || done {
		return err
	}
	if err := in.prepare(dir); err != nil {
		return err
	}
	if in.opts.Adopt && !in.completed {
		return fmt.Errorf("-adopt: %s holds no installation made by deploy/single/setup.sh, nothing was changed", dir)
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
	if in.set.demo() {
		if err := in.startDemo(ctx); err != nil {
			return err
		}
	}
	if err := in.writeHostFiles(); err != nil {
		return err
	}
	if err := in.markInstalled(); err != nil {
		return err
	}
	in.summary()
	return nil
}

// unfinished nhìn lần nâng cấp hay tiếp quản còn dở trước khi cài: tiếp quản đã thử đạt thì ghi nốt (done = true), nâng
// cấp đang đổi container thì chỉ `siemctl upgrade` được đụng. Dở ở bước chưa đổi gì thì cài như thường.
func (in *Installer) unfinished(dir string) (done bool, err error) {
	p, err := readProgress(dir)
	if err != nil || !p.Step.pending() {
		return false, err
	}
	switch {
	case p.Operation == opAdopt && p.Step == stepFinish:
		release, err := lockDir(dir)
		if err != nil {
			return false, err
		}
		in.dir, in.unlock = dir, release
		rec, err := readRecord(dir)
		if err != nil {
			return false, err
		}
		if in.set, err = resolve(Options{}, rec, false); err != nil {
			return false, err
		}
		in.say("Lần tiếp quản trước đã thử đạt mà chưa ghi xong: ghi nốt.")
		return true, in.finishAdopt(p)
	case p.Operation == opUpgrade && (p.Step.changed() || p.Step == stepFinish):
		return false, fmt.Errorf("an upgrade of %s is unfinished; run: siemctl upgrade -dir %s", dir, dir)
	}
	return false, nil
}

// installDir trả đường tuyệt đối của thư mục cài, từ chối đường dẫn không dùng được trước mọi việc khác.
func installDir(typed string) (string, error) {
	dir, err := filepath.Abs(typed)
	if err != nil {
		return "", err
	}
	// compose.yaml ghép đường dẫn này vào cú pháp volume "nguồn:đích".
	if strings.ContainsAny(dir, ":\n") {
		return "", fmt.Errorf("-dir %q: must not contain ':' or a line break", dir)
	}
	if root := gitRoot(dir); root != "" {
		return "", fmt.Errorf("%s is inside the git tree %s: secrets must never be committed, nothing was changed", dir, root)
	}
	return dir, nil
}

// prepare đọc thư mục cài và chốt lựa chọn, trước mọi phép đo. Không ghi gì.
func (in *Installer) prepare(dir string) error {
	rec, err := readRecord(dir)
	if err != nil {
		return err
	}
	if err := checkDemoRequest(dir, rec, in.opts.Demo); err != nil {
		return err
	}
	done, err := readInstalled(dir)
	if err != nil {
		return err
	}
	if done != "" && done != in.opts.Version {
		return fmt.Errorf("%s was installed with %s, this siemctl is %s: that is an upgrade, run: siemctl upgrade -dir %s; nothing was changed",
			dir, done, in.opts.Version, dir)
	}
	set, err := resolve(in.opts, rec, done != "")
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if err := checkDemoMark(dir, set); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	in.dir, in.set, in.completed = dir, set, done != ""
	return nil
}

// checkDemoRequest giữ bản thử và bản thật không đè nhau (T-88): thư mục đã có bản ghi thì -demo phải khớp với loại của
// nó. Chạy trước mọi việc ghi. Đòi người chạy gõ -demo cả lúc chạy lại, để một lệnh cài thường trỏ nhầm thư mục bản thử
// không lặng lẽ tiếp tục dựng bản thử đó.
func checkDemoRequest(dir string, rec map[string]string, demo bool) error {
	if rec == nil {
		return nil
	}
	recorded := slices.Contains(splitList(rec[keyProfiles]), profileDemo)
	switch {
	case demo && !recorded:
		return fmt.Errorf("-demo: %s holds a real installation; a demo is a separate one, use another -dir; nothing was changed", dir)
	case !demo && recorded:
		return fmt.Errorf("%s holds a demo installation; run: siemctl install -demo -dir %s; nothing was changed", dir, dir)
	}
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
