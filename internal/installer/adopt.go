package installer

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Tiếp quản bản cài do deploy/single/setup.sh dựng (LLD 13 mục 3.8). Giữ tên dự án Compose (nên giữ mọi volume), cổng,
// dải mạng, CA và mã bản cài; đổi cách cất bí mật và tệp Compose sang dạng của siemctl. current/ và releases/ không bao
// giờ bị đụng, nên quay lui là chạy lại đúng tệp Compose cũ.

// Mặc định của bản cài script, cho những khoá compose.env không ghi.
const (
	scriptProject     = "siem-go-single"
	scriptSubnet      = "10.91.84"
	scriptIngestPort  = 8445
	scriptSyslogPort  = 6515
	scriptWebPort     = 8087
	scriptAdminPort   = 9465
	preAdoptSuffix    = ".pre-adopt"
	restoreVerifyOK48 = "SELECT COALESCE((SELECT last_ok_at > now() - interval '48 hours' AND last_error IS NULL" +
		" FROM siem.job_state WHERE job = 'restore-verify'), false)"
)

// envName là tên được giữ từ secrets.env, tokens.env: tên đó thành tên tệp trong secrets/.
var envName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// scriptSetup là những gì đọc được từ một bản cài script.
type scriptSetup struct {
	record  map[string]string // compose.env
	image   map[string]string // image.env đi cùng bản triển khai đang chạy
	secrets []pair            // secrets.env rồi tokens.env, theo thứ tự trong tệp
	files   []string          // tệp Compose đang dựng container siem-go
	ports   portSet
	exposed bool // siem.yaml mở cửa nhận cho máy khác
}

// parseEnvFile đọc một tệp TÊN=giá trị như Docker Compose đọc: bỏ dòng trống và chú thích, bỏ một cặp nháy bao ngoài.
func parseEnvFile(data []byte) []pair {
	var out []pair
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out = append(out, pair{strings.TrimSpace(k), v})
	}
	return out
}

// toMap đổi danh sách dòng thành bảng; khoá khai hai lần thì lần sau thắng, như Compose.
func toMap(pairs []pair) map[string]string {
	m := map[string]string{}
	for _, p := range pairs {
		m[p.key] = p.value
	}
	return m
}

// readScript đọc bản cài script ở in.dir. files là tệp Compose đã biết từ lần trước; rỗng thì hỏi nhãn của container
// siem-go đang chạy, chỗ đúng duy nhất: symlink current có thể đã trỏ sang một bản chưa bật.
func (in *Installer) readScript(ctx context.Context, files []string) (scriptSetup, error) {
	var s scriptSetup
	read := func(name string, required bool) ([]pair, error) {
		data, err := os.ReadFile(filepath.Join(in.dir, name)) //nolint:gosec // G304: tệp của bản cài người chạy chỉ ra
		if errors.Is(err, fs.ErrNotExist) && !required {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w (run as the user who installed)", name, err)
		}
		return parseEnvFile(data), nil
	}
	record, err := read("compose.env", true)
	if err != nil {
		return s, err
	}
	s.record = toMap(record)
	secrets, err := read("secrets.env", true)
	if err != nil {
		return s, err
	}
	tokens, err := read("tokens.env", false)
	if err != nil {
		return s, err
	}
	s.secrets = slices.Concat(secrets, tokens)

	project := cmp.Or(s.record[keyProject], scriptProject)
	s.files = files
	if len(s.files) == 0 {
		if s.files, err = in.docker.ComposeFiles(ctx, project, serviceSIEM); err != nil {
			return s, err
		}
		if len(s.files) == 0 {
			return s, fmt.Errorf("siem-go of project %s is not running; start the script installation first, a takeover needs it healthy", project)
		}
	}
	data, err := optionalFile(filepath.Join(filepath.Dir(s.files[0]), "image.env"))
	if err != nil {
		return s, err
	}
	s.image = toMap(parseEnvFile(data))
	return s, in.readScriptPorts(&s)
}

// readScriptPorts lấy bảy cổng: cổng siem-go nghe theo siem.yaml (nó là thứ tiến trình thật sự mở), cổng Compose chuyển
// vào hai kho theo compose.env.
func (in *Installer) readScriptPorts(s *scriptSetup) error {
	data, err := os.ReadFile(filepath.Join(in.dir, "siem.yaml")) //nolint:gosec // G304: tệp của bản cài
	if err != nil {
		return fmt.Errorf("read siem.yaml: %w", err)
	}
	var y struct {
		Admin struct {
			Addr string `yaml:"addr"`
		} `yaml:"admin"`
		Ingest struct {
			HTTPAddr      string `yaml:"http_addr"`
			SyslogTLSAddr string `yaml:"syslog_tls_addr"`
		} `yaml:"ingest"`
		API struct {
			ListenAddr string `yaml:"listen_addr"`
		} `yaml:"api"`
	}
	if err := yaml.Unmarshal(data, &y); err != nil {
		return fmt.Errorf("read siem.yaml: %w", err)
	}
	s.ports = portSet{postgres: portPostgres, clickhouseHTTP: portClickHouseHTTP, clickhouse: portClickHouse}
	for _, p := range []struct {
		addr     string
		fallback int
		number   *int
	}{
		{y.Admin.Addr, scriptAdminPort, &s.ports.admin},
		{y.Ingest.HTTPAddr, scriptIngestPort, &s.ports.ingest},
		{y.Ingest.SyslogTLSAddr, scriptSyslogPort, &s.ports.syslog},
		{y.API.ListenAddr, scriptWebPort, &s.ports.web},
	} {
		*p.number = p.fallback
		if p.addr == "" {
			continue
		}
		_, port, err := net.SplitHostPort(p.addr)
		if err != nil {
			return fmt.Errorf("siem.yaml: address %q: %w", p.addr, err)
		}
		if *p.number, err = strconv.Atoi(port); err != nil {
			return fmt.Errorf("siem.yaml: address %q has no port number", p.addr)
		}
	}
	for key, number := range map[string]*int{
		keyPostgresPort: &s.ports.postgres, keyClickHouseHTTP: &s.ports.clickhouseHTTP, keyClickHouse: &s.ports.clickhouse,
	} {
		if v := s.record[key]; v != "" {
			if *number, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("compose.env: %s=%q is not a number", key, v)
			}
		}
	}
	host, _, _ := net.SplitHostPort(y.Ingest.HTTPAddr)
	s.exposed = y.Ingest.HTTPAddr != "" && host != "127.0.0.1" && host != "localhost" && host != "::1"
	return nil
}

// adoptSettings dựng lựa chọn của bản cài sau tiếp quản: cổng, dự án, dải mạng và khoá riêng của người vận hành lấy từ
// bản cũ. Bản cũ mở cho máy khác thì tên và địa chỉ lấy từ certs/names, đúng những tên CA đã ký.
func (in *Installer) adoptSettings(s scriptSetup) (settings, error) {
	next := settings{
		project:       cmp.Or(s.record[keyProject], scriptProject),
		subnet:        cmp.Or(s.record[keySubnet], scriptSubnet),
		image:         cmp.Or(in.opts.Image, "siem-go:"+in.opts.Version),
		postgresImage: cmp.Or(in.opts.PostgresImage, s.image[keyPostgresImage], s.record[keyPostgresImage], defaultPostgresImage),
		listen:        s.ports,
		extra:         extraPairs(s.record),
		geoipDownload: true,
	}
	if s.exposed {
		data, err := os.ReadFile(filepath.Join(in.dir, namesFile)) //nolint:gosec // G304: tệp của bản cài
		if err != nil {
			return next, fmt.Errorf("the installation listens for other machines but %s cannot be read: %w", namesFile, err)
		}
		for name := range strings.FieldsSeq(string(data)) {
			switch {
			case name == "localhost" || name == "127.0.0.1" || name == "::1":
			case validHostName(name):
				next.names = append(next.names, name)
			default:
				next.ips = append(next.ips, name)
			}
		}
		if !next.exposed() {
			return next, fmt.Errorf("the installation listens for other machines but %s names none", namesFile)
		}
	}
	return next, next.validate()
}

// checkScriptSecrets đòi những bí mật suy ra được từ bí mật khác đúng như siemctl tính. siemctl không cất bản thứ hai,
// nên một DSN đã sửa tay (trỏ sang máy khác, thêm tham số) sẽ bị bỏ qua âm thầm: thà dừng và nói tên biến. Không in
// giá trị.
func checkScriptSecrets(secrets map[string]string, port int) error {
	for _, name := range []string{"SIEM_CLICKHOUSE_ADMIN_PASSWORD", "SINGLE_POSTGRES_PASSWORD"} {
		if secrets[name] == "" {
			return fmt.Errorf("secrets.env has no %s, without it the stores cannot be opened", name)
		}
	}
	dsn := func(role, password string) string { return postgresDSN(role, secrets[password], port) }
	var differ []string
	for _, c := range []struct{ name, want string }{
		{"SIEM_SINK_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_WRITER"]},
		{"SIEM_JOBS_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_READER"]},
		{"SIEM_API_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_SEARCH"]},
		{"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_LOOKUP_WRITER"]},
		{"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_LOOKUP_SOURCE"]},
		{"SIEM_POSTGRES_ADMIN_DSN", dsn("siem_admin", "SINGLE_POSTGRES_PASSWORD")},
		{"SIEM_POSTGRES_DSN", dsn("siem_app", "SIEM_PASSWORD_SIEM_APP")},
		{"SIEM_API_POSTGRES_DSN", dsn("siem_api", "SIEM_PASSWORD_SIEM_API")},
	} {
		if v := secrets[c.name]; v != "" && v != c.want {
			differ = append(differ, c.name)
		}
	}
	if len(differ) > 0 {
		return fmt.Errorf("secrets.env was changed by hand: %s is not what siemctl would derive, and siemctl keeps no second copy", strings.Join(differ, ", "))
	}
	for name := range secrets {
		if !envName.MatchString(name) {
			return fmt.Errorf("secrets.env or tokens.env has a name that cannot become a file: %q", name)
		}
	}
	return nil
}

// scriptStack là cách chạy Compose của bản cài script, lặp lại đúng deploy/single/compose.sh: tệp Compose và image.env
// của bản triển khai đang chạy, ba tệp biến của thư mục cài. Hai profile được bật khi bản cũ bật hang-ngay, vì tệp
// Compose mới hơn đặt loggen ở profile demo.
func (in *Installer) scriptStack(s scriptSetup) composeStack {
	c := composeStack{
		project:  cmp.Or(s.record[keyProject], scriptProject),
		files:    s.files,
		envFiles: []string{filepath.Join(in.dir, "compose.env")},
		env:      func() ([]string, error) { return scriptEnvironment(in.env, in.dir) },
	}
	image := filepath.Join(filepath.Dir(s.files[0]), "image.env")
	for _, f := range []string{image, filepath.Join(in.dir, "secrets.env"), filepath.Join(in.dir, "tokens.env")} {
		if _, err := os.Stat(f); err == nil {
			c.envFiles = append(c.envFiles, f)
		}
	}
	if slices.Contains(splitList(s.record[keyProfiles]), profileDaily) {
		c.profiles = []string{profileDaily, profileDemo}
	}
	return c
}

// scriptEnvironment dựng môi trường như deploy/single/compose.sh: bỏ mọi biến SIEM_*, SINGLE_*, COMPOSE_* của người
// chạy, thêm khoá của cửa nhận, và đặt rỗng những biến compose.yaml đòi mà tệp biến chưa có.
func scriptEnvironment(base []string, dir string) ([]string, error) {
	var env []string
	operator := ""
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "SUDO_USER" {
			operator = v
		}
		if !strings.HasPrefix(k, "SIEM_") && !strings.HasPrefix(k, "SINGLE_") && !strings.HasPrefix(k, "COMPOSE_") {
			env = append(env, kv)
		}
	}
	if operator == "" {
		if u, err := user.Current(); err == nil {
			operator = u.Username
		}
	}
	key, err := os.ReadFile(filepath.Join(dir, leafKeyFile)) //nolint:gosec // G304: khoá của bản cài
	if err != nil {
		return nil, fmt.Errorf("read the server key: %w", err)
	}
	secrets, err := optionalFile(filepath.Join(dir, "secrets.env"))
	if err != nil {
		return nil, err
	}
	tokens, err := optionalFile(filepath.Join(dir, "tokens.env"))
	if err != nil {
		return nil, err
	}
	conf, mode, rev, err := pgBackRestEnv(dir)
	if err != nil {
		return nil, err
	}
	set := func(k, v string) { env = append(env, k+"="+v) }
	set("SINGLE_API_KEY", "")
	set("SINGLE_DIR", dir)
	set("SINGLE_OPERATOR", operator)
	set("SINGLE_INGEST_KEY", string(key))
	declared := toMap(parseEnvFile(secrets))
	for _, name := range []string{
		"SIEM_ARCHIVE_SECRET_KEY", "SIEM_INSTALL_KEY", "SIEM_PASSWORD_SIEM_API", "SIEM_API_POSTGRES_DSN",
		"SIEM_PASSWORD_SIEM_SEARCH", "SIEM_API_CLICKHOUSE_PASSWORD", "SIEM_PASSWORD_SIEM_LOOKUP_SOURCE",
		"SIEM_PASSWORD_SIEM_LOOKUP_WRITER", "SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD", "SIEM_JOBS_LOOKUP_SOURCE_PASSWORD",
		"SIEM_NOTIFY_HEARTBEAT_URL",
	} {
		if _, ok := declared[name]; !ok {
			set(name, "")
		}
	}
	if _, ok := toMap(parseEnvFile(tokens))[smokeTokenName]; !ok {
		set(smokeTokenName, "")
	}
	set("SINGLE_PGBACKREST_CONF", conf)
	set("SINGLE_ARCHIVE_MODE", mode)
	set("SINGLE_BACKUP_REV", rev)
	return env, nil
}

// adopt là `siemctl install` trên một bản cài script. Không có -adopt thì chỉ kiểm, in việc sẽ làm rồi dừng, không ghi
// tệp nào, kể cả tệp khoá.
func (in *Installer) adopt(ctx context.Context, dir string) error {
	in.dir = dir
	if in.opts.Adopt {
		release, err := lockDir(dir)
		if err != nil {
			return err
		}
		in.unlock = release
	}
	// refused gói một lỗi của bước kiểm: người gõ `install` phải biết trước tiên đây là bản cài script.
	refused := func(err error) error {
		return fmt.Errorf("%s was set up by deploy/single/setup.sh and cannot be taken over yet: %w; nothing was changed", dir, err)
	}
	p, err := readProgress(dir)
	if err != nil {
		return err
	}
	if p.Step.pending() && p.Operation == opAdopt {
		if !in.opts.Adopt {
			return fmt.Errorf("a takeover of %s is unfinished; run: siemctl install -dir %s -adopt", dir, dir)
		}
		if p.Step == stepFinish {
			rec, err := readRecord(dir)
			if err != nil {
				return err
			}
			if in.set, err = resolve(Options{}, rec, false); err != nil {
				return err
			}
			defer in.keepLog(p.Work)()
			return in.finishAdopt(p)
		}
		if p.Step.changed() {
			restore := in.keepLog(p.Work)
			in.say("Lần tiếp quản trước dừng giữa chừng khi đang đổi container: trả bản cũ về trước.")
			err := in.rollbackAdopt(ctx, p)
			restore()
			if err != nil {
				return err
			}
			p.Step = stepRolledBack
		}
	}
	old, err := in.readScript(ctx, nil)
	if err != nil {
		return refused(err)
	}
	next, err := in.adoptSettings(old)
	if err != nil {
		return refused(err)
	}
	running, from, err := in.checkAdopt(ctx, old, next)
	if err != nil {
		return refused(err)
	}
	in.sayAdoptPlan(old, next, from)
	if !in.opts.Adopt {
		return fmt.Errorf("%s was set up by deploy/single/setup.sh: nothing was changed; run again with -adopt to take it over", dir)
	}

	// Chỉ bản cài chưa từng có secrets/ và stack/ mới được xoá chúng khi quay lui. Lần làm dở trước đã tạo thì cờ của
	// nó giữ lại.
	madeSecrets, madeStack := !exists(filepath.Join(dir, "secrets")), !exists(filepath.Join(dir, "stack"))
	if p.Step.pending() && p.Operation == opAdopt {
		madeSecrets, madeStack = p.MadeSecrets, p.MadeStack
	}
	p = progress{
		Operation: opAdopt, From: from, To: in.opts.Version, Work: in.newWork(), OldImage: running, OldFiles: old.files,
		MadeSecrets: madeSecrets, MadeStack: madeStack,
	}
	defer in.keepLog(p.Work)()
	if err := in.prepareAdopt(ctx, old, next, p); err != nil {
		cleanup := in.dropAdopted(p)
		if ctx.Err() != nil {
			return errors.Join(fmt.Errorf("interrupted (%w), the old installation was not touched: %w", ctx.Err(), err), cleanup)
		}
		return errors.Join(fmt.Errorf("%w; the old installation was not touched", err), cleanup)
	}

	in.say("Đổi sang stack mới: log syslog UDP gửi trong lúc đó sẽ MẤT; bộ thu HTTP gửi lại.")
	p.Step = stepSwap
	if err := in.saveProgress(p); err != nil {
		return err
	}
	err = in.swapAdopt(ctx, old, next)
	if err == nil {
		p.Step = stepVerify
		if err = in.saveProgress(p); err == nil {
			err = in.verify(ctx, p.To)
		}
	}
	if err != nil {
		why := in.sayWhy(ctx, "Tiếp quản hỏng", err)
		if rerr := in.rollbackAdopt(ctx, p); rerr != nil {
			return fmt.Errorf("%w (first failure: %w)", rerr, err)
		}
		return fmt.Errorf("%s, %w: %w", why, ErrRolledBack, err)
	}
	return in.finishAdopt(p)
}

// exists báo đường dẫn có hay không; lỗi khác "không có" coi là có, để không bao giờ xoá thứ không chắc là của mình.
func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// checkAdopt là bước kiểm của tiếp quản: không ghi gì. Trả mã image siem-go đang chạy và phiên bản của nó.
func (in *Installer) checkAdopt(ctx context.Context, old scriptSetup, next settings) (running, from string, err error) {
	in.set = next
	in.say("Kiểm bản cài script ở " + in.dir + ":")
	c := &checks{in: in}
	if in.checkDocker(ctx, c) {
		in.checkImages(ctx, c)
	}
	if c.failed > 0 {
		return "", "", fmt.Errorf("the machine fails %d of the requirements", c.failed)
	}
	if running, err = in.docker.RunningImage(ctx, next.project, serviceSIEM); err != nil {
		return "", "", err
	}
	if running == "" {
		return "", "", errors.New("siem-go is not running; a takeover needs the old installation healthy, so it can be restored")
	}
	status, _, err := in.machine.HTTPGet(ctx, in.adminURL("/readyz"))
	if err != nil || status != 200 {
		return "", "", errors.New("siem-go is not ready; fix the old installation first, a takeover must be able to restore it")
	}
	oldImage := cmp.Or(old.image[keyImage], old.record[keyImage])
	from, _, err = in.docker.ImageVersion(ctx, oldImage)
	if err != nil {
		return "", "", err
	}
	from = cmp.Or(from, "bản cài script")

	secrets := toMap(old.secrets)
	if err := checkScriptSecrets(secrets, next.listen.postgres); err != nil {
		return "", "", err
	}
	stack := in.scriptStack(old)
	if err := in.checkAdoptBackup(ctx, stack); err != nil {
		return "", "", err
	}

	compose, err := os.ReadFile(old.files[0]) //nolint:gosec // G304: tệp Compose đang dựng container, đọc từ nhãn của nó
	if err != nil {
		return "", "", fmt.Errorf("read the old compose.yaml: %w", err)
	}
	have, err := storeImages(compose)
	if err != nil {
		return "", "", err
	}
	product, err := productStack()
	if err != nil {
		return "", "", err
	}
	want, err := storeImages(product["single/compose.yaml"])
	if err != nil {
		return "", "", err
	}
	runningPostgres, err := in.docker.RunningImage(ctx, next.project, servicePostgres)
	if err != nil {
		return "", "", err
	}
	postgres, err := in.docker.ImageID(ctx, next.postgresImage)
	if err != nil {
		return "", "", err
	}
	var differ []string
	for _, service := range []string{serviceKafka, serviceClickHouse} {
		if have[service] != want[service] {
			differ = append(differ, service)
		}
	}
	if runningPostgres != postgres {
		differ = append(differ, servicePostgres)
	}
	if len(differ) > 0 {
		return "", "", fmt.Errorf("this release runs another image of %s: bring the old installation to these images first (make single-upgrade), "+
			"or take over with a release that keeps them; a takeover never changes store images", strings.Join(differ, ", "))
	}
	return running, from, nil
}

// checkAdoptBackup đòi một lần khôi phục thử đạt trong 48 giờ khi bản cũ có sao lưu ngoài máy; không có sao lưu thì
// đòi -without-backup, để người chạy nói rõ rằng họ chấp nhận chỉ có bản dump trên cùng đĩa.
func (in *Installer) checkAdoptBackup(ctx context.Context, stack composeStack) error {
	if !exists(filepath.Join(in.dir, pgBackRestFile)) {
		if !in.opts.WithoutBackup {
			return errors.New("this installation has no off-host backup; the takeover keeps only a dump on the same disk, say -without-backup to accept that")
		}
		return nil
	}
	var out, stderr bytes.Buffer
	err := in.runCompose(ctx, stack, stackCall{stdout: &out, stderr: &stderr},
		"exec", "-T", servicePostgres, "psql", "-X", "-U", "siem_admin", "-d", "siem", "-Atc", restoreVerifyOK48)
	if err != nil {
		return fmt.Errorf("ask PostgreSQL about the last restore verify: %w: %s", err, lastLines(stderr.String(), 3))
	}
	if strings.TrimSpace(out.String()) != "t" {
		return fmt.Errorf("no restore verify passed in the last 48 hours; run it first: %s/siemctl restore verify", in.dir)
	}
	return nil
}

// sayAdoptPlan in việc tiếp quản sẽ làm, trước khi làm.
func (in *Installer) sayAdoptPlan(old scriptSetup, next settings, from string) {
	in.say("")
	in.say("Bản cài script ở " + in.dir + " (dự án " + next.project + ", " + from + "). Tiếp quản sẽ:")
	in.say("  1. dump PostgreSQL, chép secrets.env, tokens.env, compose.env, siem.yaml vào " + filepath.Join(in.dir, upgradesDir) + "/")
	in.say("  2. tách secrets.env, tokens.env thành secrets/<TÊN> (0600), giữ cả khoá lạ")
	in.say("  3. viết stack/ mới, giữ dự án và volume, cổng, dải mạng, CA, mã bản cài")
	if slices.Contains(next.profiles(), profileDaily) {
		in.say("     Vector giữ lại; loggen (log giả) DỪNG")
	}
	in.say("  4. tạo bảng bằng image " + next.image + ", dừng container cũ, bật bằng stack mới, gửi một sự kiện thử")
	in.say("  5. đạt: ghi unit systemd, đổi tên secrets.env, tokens.env thành *" + preAdoptSuffix + "; hỏng: chạy lại bản cũ")
	in.say("Không đụng " + filepath.Dir(filepath.Dir(old.files[0])) + " và symlink current.")
	in.say("")
}

// prepareAdopt chạy sao lưu, tách bí mật, viết stack.new rồi tạo bảng bằng image mới. Container cũ vẫn chạy suốt.
func (in *Installer) prepareAdopt(ctx context.Context, old scriptSetup, next settings, p progress) error {
	p.Step = stepBackup
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Sao lưu vào " + filepath.Join(in.dir, p.Work))
	if err := in.backup(ctx, in.scriptStack(old), p.Work,
		[]string{"compose.env", "secrets.env", "tokens.env", "siem.yaml"}); err != nil {
		return err
	}
	for i, file := range old.files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: tệp Compose đang dựng container
		if err != nil {
			return err
		}
		if err := in.write(fmt.Sprintf("%s/compose-%d.yaml", p.Work, i), data, 0o600); err != nil {
			return err
		}
	}

	p.Step = stepPrepare
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.set = next
	if err := in.makeDir("secrets", 0o700); err != nil {
		return err
	}
	generated := map[string]bool{}
	for _, spec := range secretSpecs {
		generated[spec.name] = true
	}
	for name, value := range toMap(old.secrets) {
		// Bí mật mà bộ cài tự sinh được thì giá trị rỗng coi như chưa có: makeSecrets sinh cái mới.
		if value == "" && generated[name] {
			continue
		}
		if err := in.write("secrets/"+name, []byte(value), 0o600); err != nil {
			return err
		}
	}
	if err := in.makeSecrets(); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(in.dir, "stack.new")); err != nil {
		return err
	}
	if err := in.writeStack("stack.new"); err != nil {
		return err
	}

	p.Step = stepMigrate
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Bảng của bản mới (bản cũ vẫn đang chạy)")
	if err := in.runCompose(ctx, ownStack(in.env, in.dir, next, "stack.new"), stackCall{stdout: in.out},
		"run", "--rm", "-T", "--no-deps", "siemctl", "migrate", "up", "-config", "/etc/siem-go/siem.yaml"); err != nil {
		return fmt.Errorf("create the new tables: %w", err)
	}
	return nil
}

// swapAdopt dừng các service ứng dụng của bản cũ (xoá loggen, thứ bản mới không chạy), viết compose.env và stack/ mới,
// rồi bật. Ba kho được Compose tạo lại khi đường dẫn gắn tệp đổi; dữ liệu ở volume của dự án, không đổi.
func (in *Installer) swapAdopt(ctx context.Context, old scriptSetup, next settings) error {
	stack := in.scriptStack(old)
	apps := []string{serviceSIEM}
	if len(stack.profiles) > 0 {
		apps = []string{serviceVector, serviceLoggen, serviceSIEM}
	}
	if err := in.runCompose(ctx, stack, stackCall{stdout: in.out}, append([]string{"stop"}, apps...)...); err != nil {
		return fmt.Errorf("stop the old services: %w", err)
	}
	if len(stack.profiles) > 0 {
		if err := in.runCompose(ctx, stack, stackCall{stdout: in.out}, "rm", "--stop", "--force", serviceLoggen); err != nil {
			return fmt.Errorf("remove loggen: %w", err)
		}
	}
	return in.swap(ctx, next)
}

// finishAdopt là bước cuối: giữ bản chép của tệp sắp thay (*.pre-adopt), ghi binary, lệnh bọc, unit, tệp installed, rồi
// đổi tên secrets.env và tokens.env để không lệnh nào còn coi đây là bản cài script. Chạy lại được.
func (in *Installer) finishAdopt(p progress) error {
	p.Step = stepFinish
	if err := in.saveProgress(p); err != nil {
		return err
	}
	units, err := unitFiles(in.dir)
	if err != nil {
		return err
	}
	replaced := []string{hostWrapper}
	for name := range units {
		replaced = append(replaced, name)
	}
	slices.Sort(replaced)
	for _, name := range replaced {
		if err := in.keepOld(filepath.Join(in.dir, name), name+preAdoptSuffix); err != nil {
			return err
		}
	}
	if err := in.keepOld(filepath.Join(in.dir, p.Work, "compose.env"), "compose.env"+preAdoptSuffix); err != nil {
		return err
	}
	if err := in.writeHostFiles(); err != nil {
		return err
	}
	if !exists(filepath.Join(in.dir, installedFile)) {
		if err := in.write(installedFile, installedMark(p.To, false), 0o644); err != nil {
			return err
		}
	}
	for _, name := range []string{"tokens.env", "secrets.env"} {
		path := filepath.Join(in.dir, name)
		if !exists(path) {
			continue
		}
		if err := in.at("rename " + name); err != nil {
			return err
		}
		if err := os.Rename(path, path+preAdoptSuffix); err != nil {
			return in.sudoHint(err)
		}
	}
	p.Step = stepDone
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("")
	in.say("Đã tiếp quản: " + p.To + " đang chạy, một sự kiện thử đã đi từ cửa nhận tới cảnh báo.")
	in.say("Từ giờ dùng " + filepath.Join(in.dir, hostWrapper) + " <lệnh>. Để systemd dùng unit mới:")
	in.say("  sudo systemctl daemon-reload")
	for _, line := range in.unitHint() {
		in.say("  " + line)
	}
	in.say("Tệp *" + preAdoptSuffix + " còn giữ bí mật; kiểm xong thì xoá.")
	return nil
}

// keepOld chép from sang tệp to của thư mục cài, chỉ một lần: lần chạy lại không được chép tệp mới đè lên bản cũ.
func (in *Installer) keepOld(from, to string) error {
	if exists(filepath.Join(in.dir, to)) {
		return nil
	}
	info, err := os.Stat(from)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(from) //nolint:gosec // G304: tệp của bản cài
	if err != nil {
		return err
	}
	return in.write(to, data, info.Mode().Perm())
}

// dropAdopted xoá những gì tiếp quản tạo ra trước khi đổi: stack.new, và stack/, secrets/ nếu chính nó tạo.
func (in *Installer) dropAdopted(p progress) error {
	remove := []string{"stack.new"}
	if p.MadeStack {
		remove = append(remove, "stack")
	}
	if p.MadeSecrets {
		remove = append(remove, "secrets")
	}
	var errs []error
	for _, name := range remove {
		errs = append(errs, os.RemoveAll(filepath.Join(in.dir, name)))
	}
	return errors.Join(errs...)
}

// rollbackAdopt chạy lại bản cũ bằng đúng tệp Compose và tệp biến của nó, rồi xoá những gì tiếp quản đã tạo. Chạy bằng
// context riêng có hạn như quay lui của nâng cấp. Không gửi sự kiện thử: lệnh smoke của bản cũ không chắc hiểu cùng cờ.
func (in *Installer) rollbackAdopt(ctx context.Context, p progress) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	in.say("Chạy lại bản cài cũ …")
	if err := in.restoreScript(ctx, p); err != nil {
		p.Step = stepRollbackFailed
		saveErr := in.saveProgress(p)
		in.say("")
		in.say("QUAY LUI HỎNG. Chạy lại bản cũ bằng tay:")
		in.say("  " + filepath.Join(filepath.Dir(p.OldFiles[0]), "compose.sh") + " " + in.dir + " up -d")
		in.say("Tệp cũ và bản dump PostgreSQL: " + filepath.Join(in.dir, p.Work))
		return errors.Join(fmt.Errorf("%w: %w", ErrRollbackFailed, err), saveErr)
	}
	if err := in.dropAdopted(p); err != nil {
		in.say("  chú ý  chưa xoá hết tệp của lần tiếp quản: " + err.Error())
	}
	p.Step = stepRolledBack
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Bản cài cũ đã chạy lại và /readyz trả 200. Bảng mới thêm vẫn còn: bản cũ không đọc chúng.")
	return nil
}

// restoreScript trả compose.env cũ, `up` bằng tệp cũ, rồi đợi bản cũ sẵn sàng và đúng image.
func (in *Installer) restoreScript(ctx context.Context, p progress) error {
	record, err := os.ReadFile(filepath.Join(in.dir, p.Work, "compose.env")) //nolint:gosec // G304: tệp của chính bản cài
	if err != nil {
		return fmt.Errorf("read the saved compose.env: %w", err)
	}
	if err := in.write("compose.env", record, 0o644); err != nil {
		return err
	}
	old, err := in.readScript(ctx, p.OldFiles)
	if err != nil {
		return err
	}
	stack := in.scriptStack(old)
	if err := in.runCompose(ctx, stack, stackCall{stdout: in.out}, "up", "-d", "--wait", "--wait-timeout", storeWait); err != nil {
		return fmt.Errorf("start the old installation: %w", err)
	}
	in.set.project, in.set.listen = stack.project, old.ports
	if err := in.waitReady(ctx, upgradeReadyTimeout); err != nil {
		return err
	}
	running, err := in.docker.RunningImage(ctx, stack.project, serviceSIEM)
	if err != nil {
		return err
	}
	if running != p.OldImage {
		return fmt.Errorf("siem-go runs image %q, the old installation ran %s", running, p.OldImage)
	}
	return nil
}
