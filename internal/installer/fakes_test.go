package installer

import (
	"bytes"
	"context"
	"errors"
	"slices"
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
}

// goodMachine là máy đủ mọi điều kiện.
func goodMachine() *fakeMachine {
	return &fakeMachine{cpus: 8, memory: 16 * gib, free: 200 * gib, maxError: 500 * time.Millisecond, synced: true, busy: map[string]bool{}}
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

// fakeDocker là Docker giả giữ trạng thái trong bộ nhớ.
type fakeDocker struct {
	endpoint string
	engine   string
	compose  string
	images   map[string]string // image có trên máy → nhãn phiên bản
	volumes  []string
	running  []string
	down     error // khác nil: daemon không trả lời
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

// testOptions là lựa chọn mặc định của bài, với thư mục cài dir.
func testOptions(dir string) Options {
	return Options{Dir: dir, Project: "siem-go", Image: "siem-go:" + testVersion, PostgresImage: "siem-go-postgres:local", Version: testVersion}
}

// run dựng Installer trên máy và Docker giả, chạy nó, và trả đầu ra cùng lỗi.
func run(t *testing.T, opts Options, m *fakeMachine, d *fakeDocker) (string, error) {
	t.Helper()
	if err := opts.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	var out bytes.Buffer
	err := New(opts, m, d, &out).Run(t.Context())
	return out.String(), err
}
