package installer

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestPreflight_Refuses: mỗi điều kiện của bước 1 hỏng một mình thì lệnh cài từ chối, và dòng báo nêu số đo được cùng
// số cần. Đúng một phép kiểm hỏng, để một chỗ thiếu không kéo theo lỗi giả ở chỗ khác.
func TestPreflight_Refuses(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		damage func(*Options, *fakeMachine, *fakeDocker)
		want   []string // mẩu phải có trong dòng THIẾU
	}{
		{"ít CPU", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.cpus = 2 }, []string{"2 luồng", "ít nhất 4"}},
		{"thiếu RAM", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.memory = 4 * gib }, []string{"4.0 GiB", "7.5 GiB"}},
		{"đĩa đầy", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.free = 5 * gib }, []string{"/var/lib/docker", "5.0 GiB", "20.0 GiB"}},
		{"đồng hồ không đồng bộ", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.synced = false }, []string{"chưa đồng bộ", "16s"}},
		{"đồng hồ lệch", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.maxError = 20 * time.Second }, []string{"20s", "16s"}},
		{"cổng web bận", func(_ *Options, m *fakeMachine, _ *fakeDocker) { m.busy["127.0.0.1:8086"] = true }, []string{"cổng 8086", "web"}},
		{"cổng web bận khi mở cho mạng", func(o *Options, m *fakeMachine, _ *fakeDocker) {
			o.IPs = []string{"192.168.1.10"}
			m.busy[":8086"] = true
		}, []string{"cổng 8086"}},
		{"cổng lệch đang bận", func(o *Options, m *fakeMachine, _ *fakeDocker) {
			o.PortOffset = 10000
			m.busy["127.0.0.1:15434"] = true
		}, []string{"cổng 15434", "PostgreSQL"}},
		{"Docker cũ", func(_ *Options, _ *fakeMachine, d *fakeDocker) { d.engine = "27.5.1" }, []string{"27.5.1", "cần 28"}},
		{"Compose cũ", func(_ *Options, _ *fakeMachine, d *fakeDocker) { d.compose = "v2.23.3" }, []string{"v2.23.3", "2.24"}},
		{"không có Compose", func(_ *Options, _ *fakeMachine, d *fakeDocker) { d.compose = "" }, []string{"không có plugin", "2.24"}},
		{
			"thiếu image siem-go", func(_ *Options, _ *fakeMachine, d *fakeDocker) { delete(d.images, "siem-go:"+testVersion) },
			[]string{"chưa có trên máy", "make image"},
		},
		{
			"image khác phiên bản", func(_ *Options, _ *fakeMachine, d *fakeDocker) { d.images["siem-go:"+testVersion] = "v0.9.0" },
			[]string{"v0.9.0", testVersion},
		},
		{
			"thiếu image PostgreSQL", func(_ *Options, _ *fakeMachine, d *fakeDocker) { delete(d.images, "siem-go-postgres:local") },
			[]string{"make image-postgres"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, m, d := testOptions(t.TempDir()), goodMachine(), goodDocker()
			tt.damage(&o, m, d)
			out, err := run(t, o, m, d)
			if err == nil || !strings.Contains(err.Error(), "fails 1 of the install requirements") {
				t.Fatalf("lỗi = %v, muốn đúng một điều kiện hỏng; đầu ra:\n%s", err, out)
			}
			var missing []string
			for line := range strings.SplitSeq(out, "\n") {
				if strings.Contains(line, "THIẾU") {
					missing = append(missing, line)
				}
			}
			if len(missing) != 1 {
				t.Fatalf("muốn một dòng THIẾU, có %d:\n%s", len(missing), out)
			}
			for _, want := range tt.want {
				if !strings.Contains(missing[0], want) {
					t.Errorf("dòng %q thiếu %q", missing[0], want)
				}
			}
		})
	}
}

// TestPreflight_ReportsAllAtOnce: nhiều chỗ thiếu thì thấy hết trong một lượt, không phải sửa từng cái rồi chạy lại.
func TestPreflight_ReportsAllAtOnce(t *testing.T) {
	t.Parallel()
	m, d := goodMachine(), goodDocker()
	m.cpus, m.memory, m.free = 1, gib, gib
	m.busy["127.0.0.1:8444"], m.busy["127.0.0.1:8086"] = true, true
	d.images = map[string]string{}
	out, err := run(t, testOptions(t.TempDir()), m, d)
	if err == nil || !strings.Contains(err.Error(), "fails 7 of") {
		t.Fatalf("lỗi = %v, muốn 7 điều kiện hỏng:\n%s", err, out)
	}
}

// TestPreflight_DockerElsewhere_T69: daemon ở máy khác sẽ nhận mọi bí mật của bản cài và gắn tệp của máy nó, nên bị
// từ chối trước khi hỏi nó bất cứ điều gì.
func TestPreflight_DockerElsewhere_T69(t *testing.T) {
	t.Parallel()
	d := goodDocker()
	d.endpoint = "tcp://10.0.0.5:2375"
	d.down = errors.New("bài này không được hỏi tới daemon")
	out, err := run(t, testOptions(t.TempDir()), goodMachine(), d)
	if err == nil || !strings.Contains(out, "tcp://10.0.0.5:2375") || !strings.Contains(out, "trên chính máy này") {
		t.Fatalf("lỗi = %v, đầu ra:\n%s", err, out)
	}
	if strings.Contains(out, d.down.Error()) {
		t.Errorf("đã hỏi daemon ở máy khác:\n%s", out)
	}
}

// TestPreflight_DockerDown: không nối được Docker thì nói cách sửa, và các phép kiểm khác vẫn chạy.
func TestPreflight_DockerDown(t *testing.T) {
	t.Parallel()
	m, d := goodMachine(), goodDocker()
	m.cpus = 2
	d.down = errors.New("permission denied")
	out, err := run(t, testOptions(t.TempDir()), m, d)
	if err == nil || !strings.Contains(err.Error(), "fails 2 of") {
		t.Fatalf("lỗi = %v:\n%s", err, out)
	}
	for _, want := range []string{"nhóm docker", "permission denied", "2 luồng"} {
		if !strings.Contains(out, want) {
			t.Errorf("thiếu %q:\n%s", want, out)
		}
	}
}

// TestPreflight_Passes: máy đủ điều kiện thì đi tiếp; đĩa nhỏ chỉ bị nhắc, và cổng do service của chính dự án đang giữ
// không tính là bận, để chạy lại lệnh trên bản cài dở được.
func TestPreflight_Passes(t *testing.T) {
	t.Parallel()
	m, d := goodMachine(), goodDocker()
	m.free = 50 * gib
	d.running = []string{"postgres", "clickhouse"}
	for _, held := range []string{"127.0.0.1:5434", "127.0.0.1:8125", "127.0.0.1:19002"} {
		m.busy[held] = true
	}
	out, err := run(t, testOptions(t.TempDir()), m, d)
	if !errors.Is(err, errRestNotBuilt) {
		t.Fatalf("lỗi = %v, muốn qua hết phép kiểm:\n%s", err, out)
	}
	if !strings.Contains(out, "chú ý") || !strings.Contains(out, "ít ngày") {
		t.Errorf("đĩa 50 GiB phải được nhắc:\n%s", out)
	}
	if strings.Contains(out, "THIẾU") {
		t.Errorf("không phép kiểm nào được hỏng:\n%s", out)
	}
}

// TestPreflight_ListenAddresses_T21: không khai tên hay địa chỉ thì mọi cổng chỉ ở loopback; khai thì đúng ba cổng
// nhận (ingest, syslog TLS, web) mở cho mọi địa chỉ, còn quản trị và hai kho vẫn ở loopback.
func TestPreflight_ListenAddresses_T21(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		names []string
		want  []string
	}{
		{name: "mặc định", want: []string{
			"127.0.0.1:8444", "127.0.0.1:6514", "127.0.0.1:8086", "127.0.0.1:9464", "127.0.0.1:5434", "127.0.0.1:8125", "127.0.0.1:19002",
		}},
		{name: "mở cho máy khác", names: []string{"may-siem"}, want: []string{
			":8444", ":6514", ":8086", "127.0.0.1:9464", "127.0.0.1:5434", "127.0.0.1:8125", "127.0.0.1:19002",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, m := testOptions(t.TempDir()), goodMachine()
			o.Names = tt.names
			if out, err := run(t, o, m, goodDocker()); !errors.Is(err, errRestNotBuilt) {
				t.Fatalf("lỗi = %v:\n%s", err, out)
			}
			if !slices.Equal(m.listened, tt.want) {
				t.Errorf("thử các địa chỉ %v, muốn %v", m.listened, tt.want)
			}
		})
	}
}

// TestOptions_Validate: lựa chọn sai bị chặn trước khi nhìn tới máy; một địa chỉ gõ vào -name không thành tên máy
// trong chứng chỉ.
func TestOptions_Validate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		edit func(*Options)
		want string // rỗng: hợp lệ
	}{
		{name: "mặc định", edit: func(*Options) {}},
		{name: "tên và địa chỉ đúng", edit: func(o *Options) { o.Names, o.IPs = []string{"siem.nha.lan"}, []string{"10.0.0.2", "fd00::2"} }},
		{name: "thư mục rỗng", edit: func(o *Options) { o.Dir = "" }, want: "-dir"},
		{name: "tên dự án có chữ hoa", edit: func(o *Options) { o.Project = "SIEM" }, want: "-project"},
		{name: "tên dự án giống cờ", edit: func(o *Options) { o.Project = "-rm" }, want: "-project"},
		{name: "cổng tràn", edit: func(o *Options) { o.PortOffset = 50000 }, want: "-port-offset"},
		{name: "cổng âm", edit: func(o *Options) { o.PortOffset = -1 }, want: "-port-offset"},
		{name: "địa chỉ làm tên", edit: func(o *Options) { o.Names = []string{"10.0.0.2"} }, want: "-name"},
		{name: "tên có dấu phẩy", edit: func(o *Options) { o.Names = []string{"a,permitted;DNS:b"} }, want: "-name"},
		{name: "tên làm địa chỉ", edit: func(o *Options) { o.IPs = []string{"may-siem"} }, want: "-ip"},
		{name: "địa chỉ có vùng", edit: func(o *Options) { o.IPs = []string{"fe80::1%eth0"} }, want: "-ip"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := testOptions("/x")
			tt.edit(&o)
			err := o.Validate()
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("Validate = %v, muốn chứa %q", err, tt.want)
			}
		})
	}
}
