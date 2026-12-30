package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// scriptVersion là phiên bản của bản cài script trong các bài tiếp quản.
const scriptVersion = "v0.1.0"

// scriptSecrets là secrets.env của một bản cài script: đủ mọi dòng deploy/single/setup.sh ghi, thêm hai khoá người vận
// hành tự khai.
func scriptSecrets() string {
	var b strings.Builder
	line := func(k, v string) { _, _ = fmt.Fprintf(&b, "%s=%s\n", k, v) }
	b.WriteString("# Bí mật của bản cài\n")
	line("SIEM_CLICKHOUSE_ADMIN_PASSWORD", "ch-admin")
	line("SINGLE_POSTGRES_PASSWORD", "pg-admin")
	line("SIEM_POSTGRES_ADMIN_DSN", postgresDSN("siem_admin", "pg-admin", 5434))
	for _, k := range []string{"WRITER", "READER", "APP", "API", "SEARCH", "LOOKUP_SOURCE", "LOOKUP_WRITER"} {
		line("SIEM_PASSWORD_SIEM_"+k, "mk-"+strings.ToLower(k))
	}
	line("SIEM_API_CLICKHOUSE_PASSWORD", "mk-search")
	line("SIEM_SINK_CLICKHOUSE_PASSWORD", "mk-writer")
	line("SIEM_JOBS_CLICKHOUSE_PASSWORD", "mk-reader")
	line("SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD", "mk-lookup_writer")
	line("SIEM_JOBS_LOOKUP_SOURCE_PASSWORD", "mk-lookup_source")
	line("SIEM_POSTGRES_DSN", postgresDSN("siem_app", "mk-app", 5434))
	line("SIEM_API_POSTGRES_DSN", postgresDSN("siem_api", "mk-api", 5434))
	line("SIEM_INSTALL_KEY", strings.Repeat("ab", 32))
	line("SIEM_NOTIFY_HEARTBEAT_URL", `"https://hc-ping.com/khoa-thu"`)
	line("SINGLE_HEARTBEAT_API_KEY", "khoa-chuong")
	return b.String()
}

// scriptFixture dựng trên đĩa và trên Docker giả một bản cài script đang chạy bản hằng ngày: compose.env, secrets.env,
// tokens.env, siem.yaml, CA, một bản triển khai trong releases/ và symlink current, unit và lệnh bọc cũ.
func scriptFixture(t *testing.T) (dir string, m *fakeMachine, d *fakeDocker) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "siem-go")
	product, err := productStack()
	if err != nil {
		t.Fatal(err)
	}
	release := "releases/" + scriptVersion + "/deploy/single/"
	writeFiles(t, dir, map[string]string{
		"compose.env": "# Phần của deploy/single/compose.yaml\nSINGLE_PROJECT=siem-go-single\nSINGLE_IMAGE=siem-go:local\n" +
			"SINGLE_NET=10.91.84\nSINGLE_INGEST_PORT=8445\nSINGLE_POSTGRES_PORT=5434\nSINGLE_CLICKHOUSE_HTTP_PORT=8125\n" +
			"SINGLE_CLICKHOUSE_PORT=19002\nSINGLE_TIME_ZONE=Asia/Ho_Chi_Minh\nCOMPOSE_PROFILES=hang-ngay\n",
		"secrets.env": scriptSecrets(),
		"tokens.env":  "SINGLE_LAPTOP_TOKEN=tok-laptop\nSINGLE_SMOKE_TOKEN=tok-smoke\nSINGLE_LOGGEN_TOKEN=tok-loggen\n",
		"siem.yaml": "install:\n  id: 00000000-0000-4000-8000-000000000001\nadmin:\n  addr: 127.0.0.1:9465\ningest:\n" +
			"  http_addr: 127.0.0.1:8445\n  syslog_tls_addr: 127.0.0.1:6515\napi:\n  listen_addr: 127.0.0.1:8087\n",
		release + "compose.yaml": string(product["single/compose.yaml"]),
		release + "image.env":    "SINGLE_IMAGE=siem-go:" + scriptVersion + "\nSINGLE_POSTGRES_IMAGE=siem-go-postgres:local\n",
		"siem-go.service":        "unit cũ\n",
		"siemctl":                "#!/bin/sh\n# bọc cũ\n",
	})
	if err := os.Symlink("releases/"+scriptVersion+"/deploy", filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	m, d = goodMachine(), goodDocker()
	certs := &Installer{dir: dir, machine: m, out: io.Discard}
	if err := os.MkdirAll(filepath.Join(dir, "certs", "public"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := certs.makeCerts(); err != nil {
		t.Fatal(err)
	}
	d.images["siem-go:"+scriptVersion] = scriptVersion
	d.running = []string{serviceKafka, serviceClickHouse, servicePostgres, serviceSIEM, serviceVector, serviceLoggen}
	d.image = "sha256:siem-go:" + scriptVersion
	d.composeFiles = []string{filepath.Join(dir, release, "compose.yaml")}
	d.volumes = []string{"siem-go-single_kafka", "siem-go-single_clickhouse", "siem-go-single_postgres"}
	d.admin, m.follows = true, d
	return dir, m, d
}

// adoptOptions là `siemctl install -dir dir -adopt -without-backup`.
func adoptOptions(dir string) Options {
	o := testOptions(dir)
	o.Adopt, o.WithoutBackup = true, true
	return o
}

// install chạy `siemctl install` một lần, có chỗ đặt checkpoint như attempt nhưng không coi cổng là bận.
func install(t *testing.T, opts Options, m *fakeMachine, d *fakeDocker, checkpoint func(string) error) (string, error) {
	t.Helper()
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
	err := in.Run(ctx)
	return out.String(), err
}

// assertAdopted đòi bản cài script đã thành bản của siemctl trọn vẹn: bí mật giữ nguyên giá trị, cổng và dự án như cũ,
// loggen dừng, Vector chạy.
func assertAdopted(t *testing.T, dir string, d *fakeDocker) {
	t.Helper()
	for name, want := range toMap(parseEnvFile([]byte(scriptSecrets()))) {
		if got := readFile(t, dir, "secrets/"+name); got != want {
			t.Errorf("secrets/%s = %q, muốn %q", name, got, want)
		}
	}
	for name, want := range map[string]string{"SINGLE_LAPTOP_TOKEN": "tok-laptop", smokeTokenName: "tok-smoke", "SINGLE_LOGGEN_TOKEN": "tok-loggen"} { //nolint:gosec // G101: token giả của bài
		if got := readFile(t, dir, "secrets/"+name); got != want {
			t.Errorf("secrets/%s = %q, muốn %q", name, got, want)
		}
	}
	info, err := os.Stat(filepath.Join(dir, "secrets", "SINGLE_HEARTBEAT_API_KEY"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("khoá riêng của người vận hành: %v, %v", info, err)
	}
	record := readFile(t, dir, "compose.env")
	for _, line := range []string{
		composeEnvMark, "SINGLE_PROJECT=siem-go-single\n", "SINGLE_NET=10.91.84\n", "SINGLE_IMAGE=siem-go:" + testVersion + "\n",
		"SINGLE_INGEST_PORT=8445\n", "SINGLE_SYSLOG_PORT=6515\n", "SINGLE_WEB_PORT=8087\n", "SINGLE_ADMIN_PORT=9465\n",
		"COMPOSE_PROFILES=hang-ngay\n", "SINGLE_TIME_ZONE=Asia/Ho_Chi_Minh\n",
	} {
		if !strings.Contains(record, line) {
			t.Errorf("compose.env thiếu %q:\n%s", line, record)
		}
	}
	for _, gone := range []string{"secrets.env", "tokens.env", "stack.new"} {
		if exists(filepath.Join(dir, gone)) {
			t.Errorf("còn %s", gone)
		}
	}
	if got := readFile(t, dir, "secrets.env"+preAdoptSuffix); got != scriptSecrets() {
		t.Error("secrets.env.pre-adopt không phải bản gốc")
	}
	if got := readFile(t, dir, "siem-go.service"+preAdoptSuffix); got != "unit cũ\n" {
		t.Errorf("unit cũ không được giữ: %q", got)
	}
	if got := readFile(t, dir, "siemctl"+preAdoptSuffix); got != "#!/bin/sh\n# bọc cũ\n" {
		t.Errorf("lệnh bọc cũ không được giữ: %q", got)
	}
	if got := readFile(t, dir, "siem-go.service"); !strings.Contains(got, "ExecStart="+dir+"/siemctl compose up --detach") {
		t.Errorf("unit mới:\n%s", got)
	}
	if v, err := readInstalled(dir); err != nil || v != testVersion {
		t.Errorf("installed = %q, %v", v, err)
	}
	if d.image != "sha256:siem-go:"+testVersion || slices.Contains(d.running, serviceLoggen) || !slices.Contains(d.running, serviceVector) {
		t.Errorf("đang chạy %s: %v", d.image, d.running)
	}
	if got := stepOf(t, dir); got != stepDone {
		t.Errorf("bước = %q", got)
	}
	if !exists(filepath.Join(dir, "releases", scriptVersion, "deploy", "single", "compose.yaml")) || !exists(filepath.Join(dir, "current")) {
		t.Error("releases/ hay current bị đụng")
	}
}

// TestInstall_AdoptsScriptInstall: không có -adopt thì chỉ kiểm và in việc sẽ làm, không đổi gì; có -adopt thì tiếp
// quản, giữ token và khoá; chạy lại `install` sau đó không đổi một byte nào.
func TestInstall_AdoptsScriptInstall(t *testing.T) {
	t.Parallel()
	dir, m, d := scriptFixture(t)
	before := tree(t, dir)
	opts := adoptOptions(dir)
	opts.Adopt = false
	out, err := install(t, opts, m, d, nil)
	if err == nil || !strings.Contains(err.Error(), "run again with -adopt") || !strings.Contains(out, "Tiếp quản sẽ") {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	if !slices.Equal(tree(t, dir), before) {
		t.Error("lần chỉ xem đã đổi thư mục")
	}
	for _, c := range d.commands() {
		if !strings.Contains(c, "psql") {
			t.Errorf("lần chỉ xem đã chạy %q", c)
		}
	}

	d.calls = nil
	out, err = install(t, adoptOptions(dir), m, d, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	assertAdopted(t, dir, d)
	assertLogged(t, dir, "Sao lưu vào ", "Đã tiếp quản")
	for _, c := range d.commands() {
		if strings.HasPrefix(c, "down") || strings.Contains(c, "--volumes") || strings.Contains(c, "first-admin") || strings.Contains(c, "smoke setup") {
			t.Errorf("tiếp quản không được chạy %q", c)
		}
	}

	after := tree(t, dir)
	out, err = install(t, adoptOptions(dir), m, d, nil)
	if err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if got := tree(t, dir); !slices.Equal(got, after) {
		t.Errorf("chạy lại đổi thư mục:\n%s", out)
	}
	config, env, err := HostEnvironment(dir, []string{"SIEM_POSTGRES_ADMIN_DSN=cua-lab", "PATH=/usr/bin"})
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		vars[k] = v
	}
	if config != filepath.Join(dir, "siem.yaml") || vars["SIEM_POSTGRES_ADMIN_DSN"] != postgresDSN("siem_admin", "pg-admin", 5434) ||
		vars["SINGLE_HEARTBEAT_API_KEY"] != "khoa-chuong" || vars["SINGLE_VERIFY_FILE"] != filepath.Join(dir, "stack/single/verify.compose.yaml") {
		t.Errorf("môi trường của lệnh trên máy chủ sai: %v", vars)
	}
}

// TestInstall_AdoptEmptySmokeToken: bản cũ tắt sự kiện thử định kỳ (token rỗng) thì tiếp quản vẫn thử được bằng một
// token tạm, và không bật lại việc đó.
func TestInstall_AdoptEmptySmokeToken(t *testing.T) {
	t.Parallel()
	dir, m, d := scriptFixture(t)
	writeFiles(t, dir, map[string]string{"tokens.env": "SINGLE_SMOKE_TOKEN=\n"})
	out, err := install(t, adoptOptions(dir), m, d, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := readFile(t, dir, "secrets/"+smokeTokenName); got != "" {
		t.Errorf("token thử được ghi: %q", got)
	}
	i := slices.IndexFunc(d.calls, func(c Call) bool { return slices.Contains(command(c), "-no-notify") })
	if i < 0 || !strings.HasPrefix(setting(d.calls[i], smokeTokenName), "sgt_") {
		t.Errorf("sự kiện thử không có token tạm: %q", d.commands())
	}
}

// TestInstall_AdoptRollback: bản mới hỏng sau khi đã đổi container thì bản cũ chạy lại từ đúng tệp Compose cũ, và thư
// mục cài trở lại như trước, trừ bản sao lưu và trạng thái.
func TestInstall_AdoptRollback(t *testing.T) {
	t.Parallel()
	dir, m, d := scriptFixture(t)
	before := tree(t, dir)
	failSmoke(d, newImageIDOf(testVersion))
	out, err := install(t, adoptOptions(dir), m, d, nil)
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	after := slices.DeleteFunc(tree(t, dir), func(f string) bool {
		return strings.HasPrefix(f, "/"+upgradesDir+"/") || strings.HasPrefix(f, "/"+stateFile) || strings.HasPrefix(f, "/"+lockFile)
	})
	if !slices.Equal(after, before) {
		t.Errorf("thư mục cài khác trước:\n%s", out)
	}
	if d.image != "sha256:siem-go:"+scriptVersion || !slices.Contains(d.running, serviceLoggen) {
		t.Errorf("đang chạy %s: %v", d.image, d.running)
	}
	last := d.calls[len(d.calls)-1]
	if got := command(last); got[0] != "up" || !slices.Contains(last.Args, d.composeFiles[0]) {
		t.Errorf("lệnh cuối không bật bản cũ: %v", last.Args)
	}
	if got := stepOf(t, dir); got != stepRolledBack {
		t.Errorf("bước = %q", got)
	}
}

// newImageIDOf là mã image mà Docker giả gán cho một phiên bản.
func newImageIDOf(version string) string { return "sha256:siem-go:" + version }

// TestInstall_AdoptResume: bị giết trước bất kỳ việc nào rồi chạy lại thì ra bản đã tiếp quản trọn vẹn, và bản sao
// secrets.env.pre-adopt vẫn là bản gốc.
func TestInstall_AdoptResume(t *testing.T) {
	t.Parallel()
	dir, m, d := scriptFixture(t)
	var steps []string
	if out, err := install(t, adoptOptions(dir), m, d, func(s string) error {
		steps = append(steps, s)
		return nil
	}); err != nil {
		t.Fatalf("lần chạy trọn: %v\n%s", err, out)
	}
	for _, want := range []string{"state swap", "state verify", "state finish", "rename secrets.env"} {
		if !slices.Contains(steps, want) {
			t.Fatalf("thiếu %q: %v", want, steps)
		}
	}
	for i, name := range steps {
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			t.Parallel()
			dir, m, d := scriptFixture(t)
			seen := 0
			out, err := install(t, adoptOptions(dir), m, d, func(string) error {
				if seen++; seen > i {
					return errKilled
				}
				return nil
			})
			if !errors.Is(err, errKilled) {
				t.Fatalf("lần bị giết: %v\n%s", err, out)
			}
			left := stepOf(t, dir)
			out, err = install(t, adoptOptions(dir), m, d, nil)
			if err != nil {
				t.Fatalf("chạy lại (bước dở %q): %v\n%s", left, err, out)
			}
			assertAdopted(t, dir, d)
		})
	}
}

// TestInstall_AdoptRefuses: những trường hợp dừng ở bước kiểm, không đổi gì.
func TestInstall_AdoptRefuses(t *testing.T) {
	t.Parallel()
	// edit thay một đoạn trong một tệp của thư mục cài.
	edit := func(t *testing.T, dir, rel, from, to string) {
		t.Helper()
		data := strings.Replace(readFile(t, dir, rel), from, to, 1)
		writeFiles(t, dir, map[string]string{rel: data})
	}
	for _, tt := range []struct {
		name string
		rig  func(t *testing.T, dir string, o *Options, m *fakeMachine, d *fakeDocker)
		want string
	}{
		{"DSN đã sửa tay", func(t *testing.T, dir string, _ *Options, _ *fakeMachine, _ *fakeDocker) {
			edit(t, dir, "secrets.env", "SIEM_POSTGRES_DSN=postgres://siem_app:mk-app@127.0.0.1", "SIEM_POSTGRES_DSN=postgres://siem_app:mk-app@10.0.0.9")
		}, "SIEM_POSTGRES_DSN is not what siemctl would derive"},
		{"thiếu mật khẩu quản trị PostgreSQL", func(t *testing.T, dir string, _ *Options, _ *fakeMachine, _ *fakeDocker) {
			edit(t, dir, "secrets.env", "SINGLE_POSTGRES_PASSWORD=pg-admin", "SINGLE_POSTGRES_PASSWORD=")
		}, "has no SINGLE_POSTGRES_PASSWORD"},
		{"không sao lưu mà thiếu -without-backup", func(_ *testing.T, _ string, o *Options, _ *fakeMachine, _ *fakeDocker) {
			o.WithoutBackup = false
		}, "-without-backup"},
		{"có sao lưu mà chưa khôi phục thử", func(t *testing.T, dir string, _ *Options, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			writeFiles(t, dir, map[string]string{pgBackRestFile: "[global]\n"})
			d.unverified = true
		}, "no restore verify passed in the last 48 hours"},
		{"image kho khác bản mới", func(t *testing.T, dir string, _ *Options, _ *fakeMachine, _ *fakeDocker) {
			edit(t, dir, "releases/"+scriptVersion+"/deploy/single/compose.yaml", "image: apache/kafka:", "image: apache/kafka-cu:")
		}, "another image of kafka"},
		{"siem-go không chạy", func(_ *testing.T, _ string, _ *Options, _ *fakeMachine, d *fakeDocker) { d.running = nil }, "is not running"},
		{"bản cũ không ready", func(_ *testing.T, _ string, _ *Options, m *fakeMachine, _ *fakeDocker) { m.ready = 503 }, "is not ready"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := scriptFixture(t)
			opts := adoptOptions(dir)
			tt.rig(t, dir, &opts, m, d)
			before := tree(t, dir)
			out, err := install(t, opts, m, d, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "set up by deploy/single/setup.sh") {
				t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
			}
			after := slices.DeleteFunc(tree(t, dir), func(f string) bool { return strings.HasPrefix(f, "/"+lockFile) })
			if !slices.Equal(after, before) {
				t.Errorf("thư mục cài đã đổi:\n%s", out)
			}
			for _, c := range d.commands() {
				if !strings.Contains(c, "psql") {
					t.Errorf("đã chạy %q", c)
				}
			}
		})
	}
}
