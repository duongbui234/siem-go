package installer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/platform/config"
)

// errKilled đứng cho việc tiến trình cài bị giết ở một bước.
var errKilled = errors.New("bị giết")

// attempt chạy lệnh cài một lần trên máy m và Docker d. Cổng của service mà d đang chạy thì m coi là bận, như thật.
// checkpoint nil là chạy trọn; lỗi nó trả đóng vai "bị giết": context của lệnh bị huỷ cùng lúc, như khi người ta
// bấm Ctrl-C, nên không bước nào được coi nó là lỗi bỏ qua được.
func attempt(t *testing.T, opts Options, m *fakeMachine, d *fakeDocker, checkpoint func(string) error) (string, error) {
	t.Helper()
	s, err := resolve(opts, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s.ports() {
		if slices.Contains(d.running, p.service) {
			m.busy["127.0.0.1:"+strconv.Itoa(p.number)] = true
		}
	}
	var out bytes.Buffer
	in := New(opts, testEnv(), m, d, &out)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if checkpoint != nil {
		in.checkpoint = func(step string) error {
			err := checkpoint(step)
			if err != nil {
				cancel()
			}
			return err
		}
	}
	err = in.Run(ctx)
	return out.String(), err
}

// files trả tên mọi tệp dưới dir, tính từ dir.
func files(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, f := range tree(t, dir) {
		name, _, _ := strings.Cut(f, "=")
		out = append(out, name)
	}
	return out
}

// readFile đọc một tệp của thư mục cài.
func readFile(t *testing.T, dir, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, rel)) //nolint:gosec // G304: tệp trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestInstall_Rerun: bị giết trước bất kỳ việc nào (tạo thư mục, ghi từng tệp, từng lệnh compose) rồi chạy lại thì
// ra đúng bản cài của một lần chạy trọn: cùng bộ tệp, cùng chuỗi lệnh, và không tệp nào đã ghi bị sinh lại. Lần
// chạy sau đó không đổi một byte nào.
func TestInstall_Rerun(t *testing.T) {
	t.Parallel()
	var steps []string
	straight := filepath.Join(t.TempDir(), "siem-go")
	d := goodDocker()
	if out, err := attempt(t, testOptions(straight), goodMachine(), d, func(step string) error {
		steps = append(steps, step)
		return nil
	}); err != nil {
		t.Fatalf("lần chạy trọn: %v\n%s", err, out)
	}
	wantFiles, wantCommands := files(t, straight), d.commands()
	for _, want := range []string{
		"write secrets/SIEM_INSTALL_KEY", "write certs/ca.key", "write siem.yaml", "write secrets/SINGLE_SMOKE_TOKEN", "write installed",
		"compose up -d --wait --wait-timeout 300 kafka clickhouse postgres", "compose up -d --no-deps --force-recreate siem-go",
		"compose run --rm -T siemctl smoke -config /etc/siem-go/siem.yaml -no-notify",
	} {
		if !slices.Contains(steps, want) {
			t.Fatalf("lần chạy trọn thiếu bước %q: %v", want, steps)
		}
	}

	for i, step := range steps {
		t.Run(strings.ReplaceAll(step, "/", "_"), func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "siem-go")
			m, d := goodMachine(), goodDocker()
			seen := 0
			out, err := attempt(t, testOptions(dir), m, d, func(string) error {
				if seen++; seen > i {
					return errKilled
				}
				return nil
			})
			if !errors.Is(err, errKilled) {
				t.Fatalf("lần bị giết: %v\n%s", err, out)
			}
			var before []string
			if _, err := os.Stat(dir); err == nil {
				before = tree(t, dir)
			}
			d.calls = nil
			want := wantCommands
			// Token sự kiện thử cất rồi thì lần sau không xin cái nữa.
			if _, err := os.Stat(filepath.Join(dir, "secrets", smokeTokenName)); err == nil {
				want = slices.DeleteFunc(slices.Clone(want), func(c string) bool { return strings.HasSuffix(c, "smoke setup") })
			}
			if out, err := attempt(t, testOptions(dir), m, d, nil); err != nil {
				t.Fatalf("chạy lại: %v\n%s", err, out)
			}
			after := tree(t, dir)
			for _, f := range before {
				if !slices.Contains(after, f) {
					name, _, _ := strings.Cut(f, "=")
					t.Errorf("tệp %s bị ghi lại khi chạy lại", name)
				}
			}
			if got := files(t, dir); !slices.Equal(got, wantFiles) {
				t.Errorf("bộ tệp %v, muốn %v", got, wantFiles)
			}
			if got := d.commands(); !slices.Equal(got, want) {
				t.Errorf("lệnh %q, muốn %q", got, want)
			}
			if out, err := attempt(t, testOptions(dir), m, d, nil); err != nil {
				t.Fatalf("lần thứ ba: %v\n%s", err, out)
			}
			if third := tree(t, dir); !slices.Equal(third, after) {
				t.Error("lần thứ ba đổi thư mục cài")
			}
		})
	}
}

// TestInstall_ComposeFails: Docker hỏng ở bước nào thì lệnh dừng ở đó, nói bước gì, và không chạy bước sau.
func TestInstall_ComposeFails(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		fail string // từ đầu tiên của lệnh hỏng, sau "siemctl" nếu là run
		want string // mẩu của lỗi
		ran  int    // số lệnh đã gọi
	}{
		{"ba kho không khoẻ", "up", "start the stores", 1},
		{"tạo bảng hỏng", "migrate", "create the tables", 2},
		{"tạo quản trị hỏng", "first-admin", "create the administrator", 4},
		{"tạo nguồn thử hỏng", "setup", "create the test event source", 5},
		{"bật siem-go hỏng", serviceSIEM, "start siem-go", 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := goodDocker()
			d.fail = func(args []string) error {
				if slices.Contains(args, tt.fail) {
					return errors.New("exit status 1")
				}
				return nil
			}
			out, err := attempt(t, testOptions(t.TempDir()), goodMachine(), d, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
			}
			if len(d.calls) != tt.ran {
				t.Errorf("đã chạy %v", d.commands())
			}
		})
	}
}

// TestInstall_TimeZone: múi giờ chỉ là cách in giờ, nên khai hỏng thì nói ra rồi đi tiếp; máy không đọc được múi giờ
// thì không gọi lệnh.
func TestInstall_TimeZone(t *testing.T) {
	t.Parallel()
	d := goodDocker()
	d.fail = func(args []string) error {
		if slices.Contains(args, "timezone") {
			return errors.New("exit status 1")
		}
		return nil
	}
	out, err := attempt(t, testOptions(t.TempDir()), goodMachine(), d, nil)
	if err != nil || !strings.Contains(out, "chưa khai được múi giờ Asia/Ho_Chi_Minh") {
		t.Errorf("lỗi = %v:\n%s", err, out)
	}
	m, d := goodMachine(), goodDocker()
	m.zone = ""
	if _, err := attempt(t, testOptions(t.TempDir()), m, d, nil); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(d.commands(), func(c string) bool { return strings.Contains(c, "timezone") }) {
		t.Errorf("vẫn khai múi giờ: %v", d.commands())
	}
}

// siemConfig đọc siem.yaml của dir bằng đúng bộ đọc mà siem-go dùng, với các biến bí mật compose đưa vào container.
func siemConfig(t *testing.T, dir string, env []string) config.Config {
	t.Helper()
	cfg, err := config.Load(env, filepath.Join(dir, "siem.yaml"))
	if err != nil {
		t.Fatalf("siem-go không đọc được siem.yaml đã sinh: %v", err)
	}
	if err := cfg.MissingInstall(true); err != nil {
		t.Fatalf("siem.yaml thiếu mục của bản cài: %v", err)
	}
	return cfg
}

// TestInstall_OnlyLoopback: ba kho chỉ mở cổng ở 127.0.0.1, Kafka không mở cổng nào; không khai -name, -ip thì mọi
// cổng của siem-go cũng chỉ ở loopback. Khai thì đúng ba cổng nhận mở ra mạng.
func TestInstall_OnlyLoopback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		ips  []string
		want string // tiền tố của ba địa chỉ nghe nhận log và web
	}{
		{"mặc định", nil, "127.0.0.1:"},
		{"mở cho mạng nhà", []string{"192.168.1.10"}, ":"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			o := testOptions(dir)
			o.IPs = tt.ips
			d := goodDocker()
			if out, err := attempt(t, o, goodMachine(), d, nil); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			var compose struct {
				Services map[string]struct {
					Ports       []string `yaml:"ports"`
					NetworkMode string   `yaml:"network_mode"`
				} `yaml:"services"`
			}
			if err := yaml.Unmarshal([]byte(readFile(t, dir, "stack/single/compose.yaml")), &compose); err != nil {
				t.Fatal(err)
			}
			for name, s := range compose.Services {
				for _, p := range s.Ports {
					if !strings.HasPrefix(p, "127.0.0.1:") {
						t.Errorf("service %s mở cổng %q ra ngoài loopback", name, p)
					}
				}
				if name == serviceKafka && len(s.Ports) != 0 {
					t.Errorf("Kafka mở cổng %v", s.Ports)
				}
			}
			cfg := siemConfig(t, dir, d.calls[0].Env)
			for what, addr := range map[string]string{
				"ingest": cfg.Ingest.HTTPAddr, "syslog TLS": cfg.Ingest.SyslogTLSAddr, "web": cfg.API.ListenAddr,
			} {
				if !strings.HasPrefix(addr, tt.want) {
					t.Errorf("%s nghe %q, muốn bắt đầu bằng %q", what, addr, tt.want)
				}
			}
			for what, addr := range map[string]string{"quản trị": cfg.Admin.Addr, "ClickHouse": cfg.ClickHouse.Addr[0]} {
				if !strings.HasPrefix(addr, "127.0.0.1:") {
					t.Errorf("%s ở %q, muốn loopback", what, addr)
				}
			}
			if cfg.Ingest.TLSCert == "" || cfg.API.TLSCert == "" {
				t.Error("cổng nhận hay web không chạy TLS")
			}
		})
	}
}

// TestInstall_NoSecretLeaks_T05: không bí mật nào xuất hiện trên dòng lệnh, trên đầu ra, hay trong một tệp người khác
// đọc được; chúng chỉ đi vào môi trường của docker compose. Tệp bí mật 0600 trong thư mục 0700.
func TestInstall_NoSecretLeaks_T05(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "siem-go")
	d := goodDocker()
	out, err := attempt(t, testOptions(dir), goodMachine(), d, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	secrets := map[string]string{}
	secrets[smokeTokenName] = readFile(t, dir, "secrets/"+smokeTokenName)
	for _, spec := range secretSpecs {
		v := readFile(t, dir, "secrets/"+spec.name)
		if len(v) != 2*spec.size {
			t.Errorf("%s dài %d ký tự, muốn %d", spec.name, len(v), 2*spec.size)
		}
		secrets[spec.name] = v
	}
	// Một dòng giữa của khoá đủ để nhận ra nó ở bất cứ đâu.
	for _, key := range []string{caKeyFile, leafKeyFile} {
		secrets[key] = strings.Split(readFile(t, dir, key), "\n")[1]
	}

	public := map[string]string{"đầu ra": out}
	for _, c := range d.calls {
		public["dòng lệnh"] += strings.Join(c.Args, " ") + "\n"
	}
	err = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		private := strings.HasPrefix(rel, "secrets") || strings.HasSuffix(rel, ".key")
		if private && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s có quyền %v, người khác đọc được", rel, info.Mode().Perm())
		}
		if !e.IsDir() && !private {
			public["tệp "+rel] = readFile(t, dir, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for where, text := range public {
		for name, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s có bí mật %s", where, name)
			}
		}
	}
	// Mật khẩu đầu chỉ được ở một chỗ: một lần trên đầu ra.
	const password = "MATKHAUDAUTIEN000001" //nolint:gosec // G101: chuỗi mồi của bài thử
	if n := strings.Count(out, password); n != 1 {
		t.Errorf("mật khẩu đầu in %d lần, muốn một:\n%s", n, out)
	}
	for where, text := range public {
		if where != "đầu ra" && strings.Contains(text, password) {
			t.Errorf("%s có mật khẩu quản trị", where)
		}
	}
	// Token sự kiện thử sinh giữa chừng nên chỉ có trong môi trường của các lệnh sau đó.
	env := strings.Join(d.calls[len(d.calls)-1].Env, "\n")
	for name, secret := range secrets {
		if name != caKeyFile && !strings.Contains(env, secret) {
			t.Errorf("môi trường của compose thiếu %s", name)
		}
	}
	if strings.Contains(env, secrets[caKeyFile]) {
		t.Error("khoá CA đi vào compose; không container nào cần nó")
	}
}

// TestInstall_ComposeEnvironment: biến của shell người chạy không lọt vào bản cài, kể cả khi trùng tên với bí mật; mọi
// giá trị mà compose.yaml có mặc định đều được đặt, nên không rơi về dự án và cổng của bản cài bằng script.
func TestInstall_ComposeEnvironment(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	o := testOptions(dir)
	o.Project, o.PortOffset = "thu", new(100)
	d := goodDocker()
	shell := []string{
		"PATH=/usr/bin", "USER=root", "SUDO_USER=nguoi-go", "SIEM_POSTGRES_DSN=postgres://lab", "SINGLE_PROJECT=siem-go-single",
		"SINGLE_DIR=/etc/siem-go", "COMPOSE_FILE=/x.yaml", "SIEM_API_KEY=sgk_nguoi_go",
	}
	var out bytes.Buffer
	if err := New(o, shell, goodMachine(), d, &out).Run(t.Context()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	env := map[string]string{}
	for _, kv := range d.calls[0].Env {
		k, v, _ := strings.Cut(kv, "=")
		if _, twice := env[k]; twice {
			t.Errorf("biến %s khai hai lần", k)
		}
		env[k] = v
	}
	for name, want := range map[string]string{
		"PATH": "/usr/bin", "COMPOSE_FILE": "", "SINGLE_PROJECT": "thu", "SINGLE_DIR": dir, "SINGLE_OPERATOR": "nguoi-go",
		"SINGLE_API_KEY": "sgk_nguoi_go", "SINGLE_INGEST_PORT": "8544", "SINGLE_POSTGRES_PORT": "5534", "SINGLE_NET": "10.91.83",
		"SIEM_POSTGRES_DSN": "postgres://siem_app:" + readFile(t, dir, "secrets/SIEM_PASSWORD_SIEM_APP") + "@127.0.0.1:5534/siem?sslmode=disable",
	} {
		if env[name] != want {
			t.Errorf("%s = %q, muốn %q", name, env[name], want)
		}
	}
	// Mọi biến mà compose.yaml dùng cho một bí mật hay một chỗ gắn đều phải có mặt, dù rỗng.
	var file struct {
		Secrets map[string]struct {
			Environment string `yaml:"environment"`
		} `yaml:"secrets"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, dir, "stack/single/compose.yaml")), &file); err != nil {
		t.Fatal(err)
	}
	for name, s := range file.Secrets {
		if _, ok := env[s.Environment]; !ok {
			t.Errorf("compose.yaml đòi biến %s cho bí mật %s mà môi trường không có", s.Environment, name)
		}
	}
	if args := d.calls[0].Args; !slices.Equal(args[:2], []string{"-p", "thu"}) {
		t.Errorf("tên dự án phải đi bằng -p: %v", args)
	}
}

// TestInstall_RefuseGitTree: thư mục cài nằm trong một cây git thì bí mật có thể bị commit, nên bị từ chối trước khi
// ghi gì.
func TestInstall_RefuseGitTree(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeFiles(t, repo, map[string]string{".git/HEAD": "ref: x\n"})
	dir := filepath.Join(repo, "deploy", "thu")
	out, err := attempt(t, testOptions(dir), goodMachine(), goodDocker(), nil)
	if err == nil || !strings.Contains(err.Error(), "inside the git tree") {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("đã tạo %s", dir)
	}
}

// TestInstall_CannotCreateDir: không tạo được thư mục cài thì lỗi đưa đúng lệnh sudo tạo nó một lần.
func TestInstall_CannotCreateDir(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ghi được mọi nơi")
	}
	parent := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "siem-go")
	out, err := attempt(t, testOptions(dir), goodMachine(), goodDocker(), nil)
	if err == nil || !strings.Contains(err.Error(), "sudo install -d -o ") || !strings.Contains(err.Error(), dir) {
		t.Errorf("lỗi = %v\n%s", err, out)
	}
}

// TestInstall_AnotherVersionAfterComplete: bản đã cài xong thì siemctl bản khác không được "cài" đè lên; đó là nâng
// cấp.
func TestInstall_AnotherVersionAfterComplete(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	installOnce(t, dir)
	writeFiles(t, dir, map[string]string{installedFile: "v0.9.0\n"})
	out, err := attempt(t, testOptions(dir), goodMachine(), goodDocker(), nil)
	if err == nil || !strings.Contains(err.Error(), "that is an upgrade") {
		t.Errorf("lỗi = %v\n%s", err, out)
	}
}

// TestPassthrough: `siemctl compose` chạy đúng lệnh người gõ trên đúng dự án và thư mục của bản cài, mang bí mật của
// nó, nối đầu vào đầu ra; thư mục không phải bản cài của siemctl thì từ chối.
func TestPassthrough(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	o := testOptions(dir)
	o.Project = "thu"
	d := goodDocker()
	if out, err := attempt(t, o, goodMachine(), d, nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	before := tree(t, dir)
	d.calls = nil
	stdin := strings.NewReader("")
	if err := Passthrough(t.Context(), dir, []string{"logs", "--tail", "5"}, testEnv(), d, stdin, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c := d.calls[0]
	want := []string{"-p", "thu", "-f", filepath.Join(dir, "stack/single/compose.yaml"), "--env-file", filepath.Join(dir, "compose.env"), "logs", "--tail", "5"}
	if !slices.Equal(c.Args, want) || c.Stdin != io.Reader(stdin) {
		t.Errorf("gọi %v, muốn %v", c.Args, want)
	}
	if !slices.Contains(c.Env, "SIEM_INSTALL_KEY="+readFile(t, dir, "secrets/SIEM_INSTALL_KEY")) {
		t.Error("thiếu bí mật của bản cài")
	}
	if !slices.Equal(before, tree(t, dir)) {
		t.Error("siemctl compose đã ghi vào thư mục cài")
	}

	script := t.TempDir()
	writeFiles(t, script, map[string]string{"compose.env": "SINGLE_PROJECT=siem-go-single\n", "secrets.env": "A=1\n"})
	for _, bad := range []string{script, t.TempDir()} {
		if err := Passthrough(context.Background(), bad, []string{"down"}, testEnv(), d, nil, io.Discard, io.Discard); err == nil {
			t.Errorf("Passthrough trên %s chạy được", bad)
		}
	}
	if len(d.calls) != 1 {
		t.Errorf("đã chạy compose trên thư mục không phải bản cài: %v", d.commands())
	}
}

// TestInstall_GeoIPDownload: bản cài mới bật việc tải GeoIP và nói rõ trước khi chạy gì; -no-geoip-download thì tắt. Gõ
// cờ ở lần chạy sau không đổi siem.yaml, và nói ra điều đó.
func TestInstall_GeoIPDownload(t *testing.T) {
	t.Parallel()
	for _, off := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "siem-go")
		o := testOptions(dir)
		o.NoGeoIPDownload = off
		out, err := run(t, o, goodMachine(), goodDocker())
		if err != nil {
			t.Fatalf("cờ %v: %v\n%s", off, err, out)
		}
		cfg := siemConfig(t, dir, nil)
		if cfg.Enrich.GeoIP.Download != !off {
			t.Errorf("cờ %v: download = %v", off, cfg.Enrich.GeoIP.Download)
		}
		said := "sẽ tải dữ liệu vị trí"
		if off {
			said = "GeoIP: không tải"
		}
		// Một lần lúc sinh siem.yaml, một lần ở bảng tổng kết.
		if n := strings.Count(out, said); n != 2 {
			t.Errorf("cờ %v: %q xuất hiện %d lần, muốn 2\n%s", off, said, n, out)
		}
		before := readFile(t, dir, "siem.yaml")
		o.NoGeoIPDownload = true
		out, err = run(t, o, goodMachine(), goodDocker())
		if err != nil {
			t.Fatalf("chạy lại: %v\n%s", err, out)
		}
		if readFile(t, dir, "siem.yaml") != before || !strings.Contains(out, "-no-geoip-download không đổi gì") {
			t.Errorf("chạy lại với cờ: siem.yaml đổi hay không nói ra\n%s", out)
		}
	}
}
