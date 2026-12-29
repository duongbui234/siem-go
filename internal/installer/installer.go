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
	"net/netip"
	"regexp"
	"slices"
)

// Cổng mặc định của bản cài, trước khi cộng Options.PortOffset (LLD 11b mục 3.3). PostgreSQL và ClickHouse lệch khỏi
// cổng quen dùng để không đụng bản đã cài sẵn trên máy.
const (
	portIngest         = 8444
	portSyslog         = 6514
	portWeb            = 8086
	portAdmin          = 9464
	portPostgres       = 5434
	portClickHouseHTTP = 8125
	portClickHouse     = 19002
)

// Tên ba service kho và service siem-go trong deploy/single/compose.yaml.
const (
	serviceKafka      = "kafka"
	serviceClickHouse = "clickhouse"
	servicePostgres   = "postgres"
	serviceSIEM       = "siem-go"
)

// Options là những gì người chạy chọn được cho một lần cài.
type Options struct {
	Dir           string   // thư mục cài, giữ cấu hình và bí mật
	Project       string   // tên dự án Compose; volume và container mang tiền tố này
	PortOffset    int      // cộng vào mọi cổng, để dựng bản thứ hai trên cùng máy
	Image         string   // image siem-go sẽ chạy
	PostgresImage string   // image PostgreSQL có pgBackRest
	Names         []string // tên mà máy khác gọi tới bản cài (-name)
	IPs           []string // địa chỉ mà máy khác gọi tới bản cài (-ip)
	Version       string   // phiên bản của siemctl đang chạy; image phải cùng bản
}

var (
	// projectName là luật tên dự án của Compose; tên đi vào tên volume, container và đối số lệnh docker.
	projectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	// hostName là tên máy viết đúng kiểu. Kiểm chặt vì tên đi vào chứng chỉ và giới hạn tên của CA.
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// Validate kiểm các lựa chọn trước khi nhìn tới máy. Trả mọi chỗ sai một lần, để người gõ sửa trong một lượt.
func (o Options) Validate() error {
	var errs []error
	if o.Dir == "" {
		errs = append(errs, errors.New("-dir: empty"))
	}
	if !projectName.MatchString(o.Project) {
		errs = append(errs, fmt.Errorf("-project %q: want lower-case letters, digits, - and _, starting with a letter or digit", o.Project))
	}
	if o.PortOffset < 0 || o.PortOffset > 65535-portClickHouse {
		errs = append(errs, fmt.Errorf("-port-offset %d: want 0 to %d", o.PortOffset, 65535-portClickHouse))
	}
	if o.Image == "" || o.PostgresImage == "" {
		errs = append(errs, errors.New("-image and -postgres-image: empty"))
	}
	for _, name := range o.Names {
		// Một địa chỉ gõ nhầm vào -name thì CA ghi nó thành tên máy, và không chứng chỉ nào khớp.
		if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 || !hostName.MatchString(name) {
			errs = append(errs, fmt.Errorf("-name %q: not a host name; an address goes to -ip", name))
		}
	}
	for _, ip := range o.IPs {
		if a, err := netip.ParseAddr(ip); err != nil || a.Zone() != "" {
			errs = append(errs, fmt.Errorf("-ip %q: not an IP address", ip))
		}
	}
	return errors.Join(errs...)
}

// exposed báo người chạy có khai tên hay địa chỉ cho máy khác không. Không khai thì mọi cổng chỉ nghe loopback
// (T-21).
func (o Options) exposed() bool { return len(o.Names) > 0 || len(o.IPs) > 0 }

// port là một cổng bản cài sẽ mở trên máy.
type port struct {
	label   string // tên cho người đọc
	service string // service Compose giữ cổng này
	number  int
	public  bool // nghe mọi địa chỉ khi bản cài mở cho máy khác; false: luôn chỉ loopback
}

// ports trả mọi cổng của bản cài, đã cộng PortOffset. Kafka không có mặt vì nó không mở cổng nào ra máy.
func (o Options) ports() []port {
	all := []port{
		{"ingest", serviceSIEM, portIngest, true},
		{"syslog TLS", serviceSIEM, portSyslog, true},
		{"web", serviceSIEM, portWeb, true},
		{"quản trị", serviceSIEM, portAdmin, false},
		{"PostgreSQL", servicePostgres, portPostgres, false},
		{"ClickHouse HTTP", serviceClickHouse, portClickHouseHTTP, false},
		{"ClickHouse", serviceClickHouse, portClickHouse, false},
	}
	for i := range all {
		all[i].number += o.PortOffset
	}
	return all
}

// Installer cài một bản. Dùng một lần, trên một goroutine.
type Installer struct {
	opts    Options
	machine Machine
	docker  Docker
	out     io.Writer // tiến độ cho người đọc
}

// New dựng Installer. opts phải đã qua Validate; out nhận tiến độ bằng tiếng Việt, không bao giờ nhận bí mật nào
// ngoài mật khẩu quản trị đầu tiên.
func New(opts Options, machine Machine, docker Docker, out io.Writer) *Installer {
	opts.Names, opts.IPs = slices.Clone(opts.Names), slices.Clone(opts.IPs)
	return &Installer{opts: opts, machine: machine, docker: docker, out: out}
}

// errRestNotBuilt là kết cục của một lần chạy đã qua mọi phép kiểm: các bước dựng chưa có trong bản này, và lệnh
// không được thoát 0 khi chưa cài gì.
var errRestNotBuilt = errors.New("the machine passed the checks; the remaining install steps are not built yet, nothing was changed")

// Run chạy các bước của `siemctl install` theo thứ tự: kiểm máy, rồi dò dữ liệu cũ. Không bước nào trong hai bước
// này ghi gì. Chặn tới khi xong hay ctx huỷ.
func (in *Installer) Run(ctx context.Context) error {
	if err := in.preflight(ctx); err != nil {
		return err
	}
	if err := in.checkExisting(ctx); err != nil {
		return err
	}
	return errRestNotBuilt
}

// say in một dòng tiến độ. Lỗi ghi ra terminal không đổi được kết quả cài nên bị bỏ qua.
func (in *Installer) say(line string) { _, _ = fmt.Fprintln(in.out, line) }
