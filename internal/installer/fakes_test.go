package installer

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// testVersion là phiên bản siemctl trong mọi bài.
const testVersion = "v1.2.3"

// fakeMachine là một máy giả; mọi trường đổi được để làm hỏng đúng một phép kiểm.
type fakeMachine struct {
	cpus     int
	memory   uint64
	free     uint64
	maxError time.Duration
	synced   bool
	busy     map[string]bool // địa chỉ đang bị chương trình khác giữ
	listened []string        // mọi địa chỉ đã bị hỏi, theo thứ tự
	hostname string
	zone     string

	// ready và metrics là câu trả lời của cổng quản trị: mã của /readyz, thân của /metrics.
	ready   int
	metrics string
	asked   []string // mọi URL đã hỏi
}

// goodMachine là máy đủ mọi điều kiện.
func goodMachine() *fakeMachine {
	return &fakeMachine{
		cpus: 8, memory: 16 * gib, free: 200 * gib, maxError: 500 * time.Millisecond, synced: true, busy: map[string]bool{},
		hostname: "may-thu", zone: "Asia/Ho_Chi_Minh",
		ready: 200, metrics: "# TYPE siem_build_info gauge\nsiem_build_info{target=\"all\",version=\"" + testVersion + "\"} 1\n",
	}
}

// HTTPGet trả câu trả lời đã đặt cho /readyz hay /metrics, và lỗi nối khi mã /readyz là 0.
func (m *fakeMachine) HTTPGet(_ context.Context, url string) (int, []byte, error) {
	m.asked = append(m.asked, url)
	if m.ready == 0 {
		return 0, nil, errors.New("connection refused")
	}
	if strings.HasSuffix(url, "/metrics") {
		return 200, []byte(m.metrics), nil
	}
	return m.ready, []byte(`{"status":"thu","clickhouse":"down"}`), nil
}

// CPUs trả số luồng đã đặt.
func (m *fakeMachine) CPUs() int { return m.cpus }

// Memory trả RAM đã đặt.
func (m *fakeMachine) Memory() (uint64, error) { return m.memory, nil }

// FreeDisk trả chỗ trống đã đặt, cho mọi thư mục.
func (m *fakeMachine) FreeDisk(string) (uint64, error) { return m.free, nil }

// Clock trả trạng thái đồng hồ đã đặt.
func (m *fakeMachine) Clock() (time.Duration, bool, error) { return m.maxError, m.synced, nil }

// CanListen ghi lại địa chỉ bị hỏi và từ chối địa chỉ nằm trong busy.
func (m *fakeMachine) CanListen(addr string) error {
	m.listened = append(m.listened, addr)
	if m.busy[addr] {
		return errors.New("address already in use")
	}
	return nil
}

// Hostname trả tên máy đã đặt.
func (m *fakeMachine) Hostname() (string, error) { return m.hostname, nil }

// TimeZone trả múi giờ đã đặt.
func (m *fakeMachine) TimeZone() string { return m.zone }

// fakeDocker là Docker giả giữ trạng thái trong bộ nhớ.
type fakeDocker struct {
	endpoint string
	engine   string
	compose  string
	images   map[string]string // image có trên máy → nhãn phiên bản
	volumes  []string
	running  []string
	down     error // khác nil: daemon không trả lời

	// admin, passwords, tokens là phần trạng thái của kho mà hai lệnh trả bí mật đụng tới.
	admin     bool
	passwords int // số mật khẩu đầu đã cấp
	tokens    int // số token sự kiện thử đã cấp
	// stale là container siem-go cũ: "up" không thay được nó.
	stale string
	image string // mã image của container siem-go đang chạy

	// noise: lệnh có từ này thì in thứ này ra stdout thay cho bí mật.
	noise map[string]string

	calls []Call // mọi lần gọi compose, theo thứ tự
	// fail, khi khác nil, quyết một lệnh compose có hỏng không; lệnh hỏng không có tác dụng gì.
	fail func(command []string) error
}

// command trả phần của Args sau các cờ chung mà composeArgs đặt trước: -p, -f, --env-file.
func command(c Call) []string { return c.Args[6:] }

// commands trả mọi lệnh compose đã chạy, mỗi lệnh một chuỗi.
func (d *fakeDocker) commands() []string {
	out := make([]string, len(d.calls))
	for i, c := range d.calls {
		out[i] = strings.Join(command(c), " ")
	}
	return out
}

// Compose ghi lại lời gọi. "up" làm service chạy và sinh volume của nó, như Docker thật, để lần chạy lại thấy dữ liệu
// của lần trước.
func (d *fakeDocker) Compose(_ context.Context, call Call) error {
	d.calls = append(d.calls, call)
	args := command(call)
	if d.fail != nil {
		if err := d.fail(args); err != nil {
			return err
		}
	}
	for word, text := range d.noise {
		if slices.Contains(args, word) {
			_, _ = io.WriteString(call.Stdout, text)
			return nil
		}
	}
	switch {
	case slices.Contains(args, "first-admin"):
		if !d.admin || slices.Contains(args, "-reissue") {
			d.admin = true
			d.passwords++
			_, _ = fmt.Fprintf(call.Stdout, "MATKHAUDAUTIEN%06d\n", d.passwords)
		}
	case slices.Contains(args, "setup"):
		d.tokens++
		_, _ = fmt.Fprintf(call.Stdout, "sgt_token-thu-%06d\n", d.tokens)
	}
	if args[0] != "up" {
		return nil
	}
	project := call.Args[1]
	for _, service := range []string{serviceKafka, serviceClickHouse, servicePostgres, serviceSIEM} {
		if !slices.Contains(args, service) {
			continue
		}
		if !slices.Contains(d.running, service) {
			d.running = append(d.running, service)
		}
		if service == serviceSIEM {
			d.image = cmp.Or(d.stale, "sha256:"+d.upImage(call))
		}
		if volume := project + "_" + service; service != serviceSIEM && !slices.Contains(d.volumes, volume) {
			d.volumes = append(d.volumes, volume)
		}
	}
	return nil
}

// upImage đọc SINGLE_IMAGE mà lời gọi mang theo, như compose.yaml đọc.
func (d *fakeDocker) upImage(call Call) string {
	for _, kv := range call.Env {
		if v, ok := strings.CutPrefix(kv, keyImage+"="); ok {
			return v
		}
	}
	return ""
}

// ImageID đặt mã image theo tên, đủ để phân biệt hai image.
func (d *fakeDocker) ImageID(_ context.Context, image string) (string, error) {
	return "sha256:" + image, nil
}

// RunningImage trả image của container siem-go, rỗng khi nó không chạy.
func (d *fakeDocker) RunningImage(context.Context, string, string) (string, error) {
	if !slices.Contains(d.running, serviceSIEM) {
		return "", nil
	}
	return d.image, nil
}

// goodDocker là Docker đủ mới, có sẵn hai image đúng phiên bản và chưa có volume nào.
func goodDocker() *fakeDocker {
	return &fakeDocker{
		endpoint: "unix:///var/run/docker.sock", engine: "29.10.2", compose: "5.8.1",
		images: map[string]string{"siem-go:" + testVersion: testVersion, "siem-go-postgres:local": ""},
	}
}

// Endpoint trả địa chỉ đã đặt.
func (d *fakeDocker) Endpoint(context.Context) (string, error) { return d.endpoint, nil }

// ServerVersion trả phiên bản Engine, hay lỗi khi daemon "chết".
func (d *fakeDocker) ServerVersion(context.Context) (string, error) { return d.engine, d.down }

// ComposeVersion trả phiên bản Compose đã đặt; rỗng là không có plugin.
func (d *fakeDocker) ComposeVersion(context.Context) (string, error) {
	if d.compose == "" {
		return "", errors.New("docker: 'compose' is not a docker command")
	}
	return d.compose, nil
}

// DataDir trả thư mục mặc định của Docker.
func (d *fakeDocker) DataDir(context.Context) (string, error) { return "/var/lib/docker", nil }

// ImageVersion tra bảng images.
func (d *fakeDocker) ImageVersion(_ context.Context, image string) (string, bool, error) {
	v, ok := d.images[image]
	return v, ok, nil
}

// Volumes trả bản sao của danh sách volume.
func (d *fakeDocker) Volumes(context.Context) ([]string, error) { return slices.Clone(d.volumes), nil }

// RunningServices trả các service "đang chạy", không phân biệt dự án.
func (d *fakeDocker) RunningServices(context.Context, string) ([]string, error) {
	return d.running, nil
}

// testOptions là một lần gõ `siemctl install -dir dir`, không cờ nào khác.
func testOptions(dir string) Options { return Options{Dir: dir, Version: testVersion} }

// testEnv là môi trường của người chạy trong mọi bài.
func testEnv() []string { return []string{"PATH=/usr/bin", "USER=nguoi-cai"} }

// run dựng Installer trên máy và Docker giả, chạy nó, và trả đầu ra cùng lỗi.
func run(t *testing.T, opts Options, m *fakeMachine, d *fakeDocker) (string, error) {
	t.Helper()
	if err := opts.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	var out bytes.Buffer
	err := New(opts, testEnv(), m, d, &out).Run(t.Context())
	return out.String(), err
}
