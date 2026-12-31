package installer

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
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
	total    uint64 // cỡ ổ; 0 thì gấp đôi free
	maxError time.Duration
	synced   bool
	busy     map[string]bool // địa chỉ đang bị chương trình khác giữ
	listened []string        // mọi địa chỉ đã bị hỏi, theo thứ tự
	hostname string
	zone     string

	// ready và metrics là câu trả lời của cổng quản trị: mã của /readyz, thân của /metrics.
	ready   int
	metrics string
	// readyBody là thân của /readyz; rỗng là thân mặc định.
	readyBody string
	asked     []string // mọi URL đã hỏi
	// follows, khi khác nil, làm /metrics khai phiên bản của image mà container siem-go giả đang chạy.
	follows *fakeDocker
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
		if m.follows != nil {
			version := m.follows.images[strings.TrimPrefix(m.follows.image, "sha256:")]
			return 200, []byte("siem_build_info{target=\"all\",version=\"" + version + "\"} 1\n"), nil
		}
		return 200, []byte(m.metrics), nil
	}
	return m.ready, []byte(cmp.Or(m.readyBody, `{"status":"thu","clickhouse":"down"}`)), nil
}

// CPUs trả số luồng đã đặt.
func (m *fakeMachine) CPUs() int { return m.cpus }

// Memory trả RAM đã đặt.
func (m *fakeMachine) Memory() (uint64, error) { return m.memory, nil }

// Disk trả chỗ trống và cỡ ổ đã đặt, cho mọi thư mục; chưa đặt cỡ thì ổ gấp đôi chỗ trống.
func (m *fakeMachine) Disk(string) (uint64, uint64, error) {
	return m.free, cmp.Or(m.total, 2*m.free), nil
}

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
	passwords int      // số mật khẩu đầu đã cấp
	tokens    int      // số token đã cấp
	sources   []string // nguồn đã tạo bằng `source create`
	// stale là container siem-go cũ: "up" không thay được nó.
	stale    string
	image    string // mã image của container siem-go đang chạy
	postgres string // mã image của container postgres đang chạy; rỗng là siem-go-postgres:local
	// containers là câu trả lời của Containers; containersErr làm nó hỏng.
	containers    []Container
	containersErr error
	// composeFiles là tệp mà nhãn của container siem-go nêu (bản cài script).
	composeFiles []string
	// unverified: psql trả lời rằng 48 giờ qua không có khôi phục thử nào đạt.
	unverified bool
	// dumps đếm số bản dump đã đọc lại được.
	dumps int

	// noise: lệnh có từ này thì in thứ này ra stdout thay cho bí mật.
	noise map[string]string

	calls []Call // mọi lần gọi compose, theo thứ tự
	// fail, khi khác nil, quyết một lệnh compose có hỏng không; lệnh hỏng không có tác dụng gì.
	fail func(command []string) error
}

// command trả phần của Args sau các cờ chung mà composeStack đặt trước: -p, -f, --env-file, --profile, mỗi cờ một giá
// trị.
func command(c Call) []string {
	i := 0
	for i+1 < len(c.Args) && slices.Contains([]string{"-p", "-f", "--env-file", "--profile", "--progress"}, c.Args[i]) {
		i += 2
	}
	return c.Args[i:]
}

// commands trả mọi lệnh compose đã chạy, mỗi lệnh một chuỗi.
func (d *fakeDocker) commands() []string {
	out := make([]string, len(d.calls))
	for i, c := range d.calls {
		out[i] = strings.Join(command(c), " ")
	}
	return out
}

// Compose ghi lại lời gọi. "up" làm service chạy và sinh volume của nó, như Docker thật, để lần chạy lại thấy dữ liệu
// của lần trước; "stop" và "rm" làm nó thôi chạy; "exec" trả lời thay pg_dump, pg_restore và psql. Context đã huỷ thì
// lệnh hỏng ngay như exec.CommandContext thật: thiếu điều này thì bài không bắt được việc quay lui dùng context của
// người gọi.
func (d *fakeDocker) Compose(ctx context.Context, call Call) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.calls = append(d.calls, call)
	args := command(call)
	if len(args) > 2 && args[0] == "--progress" {
		args = args[2:]
	}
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
	case args[0] == "exec":
		return d.exec(call, args)
	case args[0] == "stop" || args[0] == "rm":
		d.running = slices.DeleteFunc(d.running, func(s string) bool { return slices.Contains(args, s) })
		return nil
	case slices.Contains(args, "first-admin"):
		if !d.admin || slices.Contains(args, "-reissue") {
			d.admin = true
			d.passwords++
			_, _ = fmt.Fprintf(call.Stdout, "MATKHAUDAUTIEN%06d\n", d.passwords)
		}
	case slices.Contains(args, "setup"), slices.Contains(args, "token") && slices.Contains(args, "create"):
		d.tokens++
		_, _ = fmt.Fprintf(call.Stdout, "sgt_token-thu-%06d\n", d.tokens)
	case slices.Contains(args, "source") && slices.Contains(args, "create"):
		d.sources = append(d.sources, args[slices.Index(args, "create")+1])
	case slices.Contains(args, "source") && slices.Contains(args, "list"):
		_, _ = fmt.Fprintln(call.Stdout, "SOURCE  PARSER")
		for _, s := range d.sources {
			_, _ = fmt.Fprintln(call.Stdout, s+"  sshd")
		}
	}
	if args[0] != "up" {
		return nil
	}
	d.up(call, args)
	return nil
}

// up làm những service được nêu chạy; không nêu service nào là mọi service của bản cài, như Compose.
func (d *fakeDocker) up(call Call, args []string) {
	all := []string{serviceKafka, serviceClickHouse, servicePostgres, serviceSIEM, serviceVector, serviceLoggen}
	var named []string
	for _, service := range all {
		if slices.Contains(args, service) {
			named = append(named, service)
		}
	}
	if len(named) == 0 {
		named = all[:4]
		switch setting(call, "COMPOSE_PROFILES") {
		case profileDaily:
			named = append(named, serviceVector)
		case profileDemo:
			named = append(named, serviceLoggen)
		}
		// Bật cả hai profile (cách chạy bản script): loggen cũng lên.
		if slices.Contains(call.Args, profileDemo) {
			named = append(named, serviceLoggen)
		}
	}
	project := call.Args[1]
	for _, service := range named {
		if !slices.Contains(d.running, service) {
			d.running = append(d.running, service)
		}
		switch service {
		case serviceSIEM:
			d.image = cmp.Or(d.stale, "sha256:"+setting(call, keyImage))
		case servicePostgres:
			d.postgres = "sha256:" + setting(call, keyPostgresImage)
		}
		if volume := project + "_" + service; slices.Contains(storeServices, service) && !slices.Contains(d.volumes, volume) {
			d.volumes = append(d.volumes, volume)
		}
	}
}

// exec trả lời ba lệnh mà bộ cài chạy trong container postgres.
func (d *fakeDocker) exec(call Call, args []string) error {
	switch {
	case slices.Contains(args, "pg_dump"):
		_, err := io.WriteString(call.Stdout, "PGDMP ban dump thu")
		return err
	case slices.Contains(args, "pg_restore"):
		data, err := io.ReadAll(call.Stdin)
		if err != nil || !strings.HasPrefix(string(data), "PGDMP") {
			return errors.New("pg_restore: input file does not appear to be a valid archive")
		}
		d.dumps++
		return nil
	case strings.Contains(args[len(args)-1], "pg_database_size"):
		_, err := io.WriteString(call.Stdout, "12345678\n")
		return err
	case strings.Contains(args[len(args)-1], "restore-verify"):
		answer := "t\n"
		if d.unverified {
			answer = "f\n"
		}
		_, err := io.WriteString(call.Stdout, answer)
		return err
	}
	return fmt.Errorf("exec không biết: %v", args)
}

// setting đọc giá trị mà compose sẽ thấy: môi trường của tiến trình thắng, rồi tới các --env-file, tệp sau thắng.
func setting(call Call, key string) string {
	value := ""
	for i := 0; i+1 < len(call.Args); i++ {
		if call.Args[i] != "--env-file" {
			continue
		}
		data, err := os.ReadFile(call.Args[i+1])
		if err != nil {
			continue
		}
		if v, ok := toMap(parseEnvFile(data))[key]; ok {
			value = v
		}
	}
	for _, kv := range call.Env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			value = v
		}
	}
	return value
}

// ImageID đặt mã image theo tên, đủ để phân biệt hai image.
func (d *fakeDocker) ImageID(_ context.Context, image string) (string, error) {
	return "sha256:" + image, nil
}

// RunningImage trả image của container đang chạy của service, rỗng khi nó không chạy.
func (d *fakeDocker) RunningImage(_ context.Context, _, service string) (string, error) {
	switch {
	case !slices.Contains(d.running, service):
		return "", nil
	case service == serviceSIEM:
		return d.image, nil
	case service == servicePostgres:
		return cmp.Or(d.postgres, "sha256:siem-go-postgres:local"), nil
	}
	return "sha256:" + service, nil
}

// ComposeFiles trả nhãn đã đặt khi siem-go đang chạy.
func (d *fakeDocker) ComposeFiles(context.Context, string, string) ([]string, error) {
	if !slices.Contains(d.running, serviceSIEM) {
		return nil, nil
	}
	return slices.Clone(d.composeFiles), nil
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
	// Mã image của Docker giả là "sha256:" cộng tên, nên hỏi theo mã ra cùng nhãn.
	v, ok := d.images[strings.TrimPrefix(image, "sha256:")]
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

// Containers trả danh sách đã đặt.
func (d *fakeDocker) Containers(context.Context, string) ([]Container, error) {
	return d.containers, cmp.Or(d.containersErr, d.down)
}
