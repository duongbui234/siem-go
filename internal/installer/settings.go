package installer

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Lựa chọn của một bản cài: người chạy gõ lần đầu, ghi vào compose.env, và mọi lần chạy sau đọc lại từ đó (LLD 11b
// mục 3.3). Gõ lại một giá trị khác là lỗi chứ không phải đổi cấu hình: siem.yaml, chứng chỉ và volume đã sinh theo
// giá trị cũ.

// Cổng mặc định của bản cài, trước khi cộng độ lệch cổng (LLD 11b mục 3.3). PostgreSQL và ClickHouse lệch khỏi cổng
// quen dùng để không đụng bản đã cài sẵn trên máy.
const (
	portIngest         = 8444
	portSyslog         = 6514
	portWeb            = 8086
	portAdmin          = 9464
	portPostgres       = 5434
	portClickHouseHTTP = 8125
	portClickHouse     = 19002
)

// Mặc định khi người chạy không gõ và chưa có bản ghi nào.
const (
	defaultProject = "siem-go"
	// defaultSubnet khác 10.91.84 của bản cài bằng script, để hai bản không tranh một dải mạng.
	defaultSubnet        = "10.91.83"
	defaultPostgresImage = "siem-go-postgres:local"
)

// Mặc định riêng của bản thử (-demo, LLD 13 mục 3.10): một bản tách hẳn bản thật bằng tên dự án, dải mạng và cổng, để
// hai bản chạy cạnh nhau trên một máy. Thư mục mặc định của nó do siemctl chọn.
const (
	demoProject    = "siem-go-demo"
	demoSubnet     = "10.91.85"
	demoPortOffset = 100
)

// Tên biến trong compose.env. Những biến deploy/single/compose.yaml đọc thì mang đúng tên nó đòi.
const (
	keyProject        = "SINGLE_PROJECT"
	keyImage          = "SINGLE_IMAGE"
	keyPostgresImage  = "SINGLE_POSTGRES_IMAGE"
	keySubnet         = "SINGLE_NET"
	keyIngestPort     = "SINGLE_INGEST_PORT"
	keyPostgresPort   = "SINGLE_POSTGRES_PORT"
	keyClickHouseHTTP = "SINGLE_CLICKHOUSE_HTTP_PORT"
	keyClickHouse     = "SINGLE_CLICKHOUSE_PORT"
	keyOffset         = "SINGLE_PORT_OFFSET"
	keyNames          = "SINGLE_NAMES"
	keyIPs            = "SINGLE_IPS"
	// Ba cổng dưới chỉ ghi khi khác mặc định cộng độ lệch: bản cài tiếp quản từ script mở 8445, 6515, 8087, không theo
	// một độ lệch chung nào. Không có chúng thì mọi phép đọc dùng cổng mặc định.
	keySyslogPort = "SINGLE_SYSLOG_PORT"
	keyWebPort    = "SINGLE_WEB_PORT"
	keyAdminPort  = "SINGLE_ADMIN_PORT"
	// keyProfiles là profile Compose đang bật, ví dụ hang-ngay (Vector) hay demo (loggen).
	keyProfiles = "COMPOSE_PROFILES"
	// keyLoggenImage chỉ có ở bản thử. Không nằm trong managedKeys nên được giữ nguyên qua mọi lần ghi lại.
	keyLoggenImage = "SINGLE_LOGGEN_IMAGE"
)

// Profile Compose mà bản cài có thể bật.
const (
	profileDaily = "hang-ngay" // Vector đọc journald của máy
	profileDemo  = "demo"      // loggen gửi log giả, chỉ ở bản thử
)

// managedKeys là những khoá của compose.env mà siemctl tự đặt. Mọi khoá khác người vận hành thêm (SINGLE_WAL_SECONDS,
// SINGLE_JOURNAL_EXCLUDE, …) được giữ nguyên qua mọi lần ghi lại.
var managedKeys = []string{
	keyProject, keyImage, keyPostgresImage, keySubnet, keyOffset, keyIngestPort, keyPostgresPort, keyClickHouseHTTP,
	keyClickHouse, keyNames, keyIPs, keySyslogPort, keyWebPort, keyAdminPort,
}

// portSet là bảy cổng của một bản cài trên máy.
type portSet struct {
	ingest, syslog, web, admin, postgres, clickhouseHTTP, clickhouse int
}

// defaultPorts trả bảy cổng mặc định đã cộng độ lệch.
func defaultPorts(offset int) portSet {
	return portSet{
		ingest: portIngest + offset, syslog: portSyslog + offset, web: portWeb + offset, admin: portAdmin + offset,
		postgres: portPostgres + offset, clickhouseHTTP: portClickHouseHTTP + offset, clickhouse: portClickHouse + offset,
	}
}

// recorded ghép mỗi cổng với khoá của nó trong compose.env, để ghi và đọc cùng một bảng.
func (p *portSet) recorded() []struct {
	key    string
	number *int
} {
	return []struct {
		key    string
		number *int
	}{
		{keyIngestPort, &p.ingest},
		{keyPostgresPort, &p.postgres},
		{keyClickHouseHTTP, &p.clickhouseHTTP},
		{keyClickHouse, &p.clickhouse},
		{keySyslogPort, &p.syslog},
		{keyWebPort, &p.web},
		{keyAdminPort, &p.admin},
	}
}

// pair là một dòng TÊN=giá trị của compose.env.
type pair struct{ key, value string }

// Tên ba service kho và service siem-go trong deploy/single/compose.yaml.
const (
	serviceKafka      = "kafka"
	serviceClickHouse = "clickhouse"
	servicePostgres   = "postgres"
	serviceSIEM       = "siem-go"
	// Hai service của profile: vector (hang-ngay) và loggen (demo).
	serviceVector = "vector"
	serviceLoggen = "loggen"
)

// storeServices là ba kho, những thứ nâng cấp không đụng tới khi thiếu -stores.
var storeServices = []string{serviceKafka, serviceClickHouse, servicePostgres}

var (
	// projectName là luật tên dự án của Compose; tên đi vào tên volume, container và đối số lệnh docker.
	projectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	// hostName là tên máy viết đúng kiểu. Kiểm chặt vì tên đi vào chứng chỉ và giới hạn tên của CA.
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	// imageRef chặn khoảng trắng và xuống dòng: tên image được ghi vào compose.env, nơi một dòng mới là một biến mới.
	imageRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
)

// settings là lựa chọn đã đủ mọi giá trị: cờ đã gõ, gộp với bản ghi của lần trước và mặc định.
type settings struct {
	project       string
	subnet        string // ba số đầu của một dải /24
	image         string
	postgresImage string
	offset        int      // cộng vào mọi cổng
	listen        portSet  // cổng thật, mặc định là base + offset
	extra         []pair   // khoá của người vận hành trong compose.env, theo tên
	names         []string // tên máy khác dùng để gọi tới (-name)
	ips           []string // địa chỉ máy khác dùng để gọi tới (-ip)
	geoipDownload bool     // siem.yaml mới sinh bật enrich.geoip.download; không ghi vào compose.env
}

// resolve gộp cờ đã gõ o với bản ghi rec của lần trước (nil: chưa có) rồi kiểm kết quả. completed = true khi bản cài
// đã xong một lần: từ đó đổi image là nâng cấp, không còn là cài.
//
// Trước khi cài xong, image vẫn đổi được bằng cờ: lần cài hỏng vì image thì người ta dựng image khác rồi chạy lại.
// Những thứ còn lại khoá ngay từ lần đầu, vì siem.yaml, CA và volume được sinh theo chúng và không bao giờ ghi đè.
func resolve(o Options, rec map[string]string, completed bool) (settings, error) {
	s := settings{
		project:       cmp.Or(o.Project, defaultProject),
		subnet:        cmp.Or(o.Subnet, defaultSubnet),
		image:         cmp.Or(o.Image, "siem-go:"+o.Version),
		postgresImage: cmp.Or(o.PostgresImage, defaultPostgresImage),
		names:         slices.Clone(o.Names),
		ips:           slices.Clone(o.IPs),
		geoipDownload: !o.NoGeoIPDownload,
	}
	if o.Demo && rec == nil {
		s.project = cmp.Or(o.Project, demoProject)
		s.subnet = cmp.Or(o.Subnet, demoSubnet)
		s.offset = demoPortOffset
		s.extra = []pair{{keyProfiles, profileDemo}, {keyLoggenImage, "siem-go-loggen:" + o.Version}}
	}
	if o.PortOffset != nil {
		s.offset = *o.PortOffset
	}
	s.listen = defaultPorts(s.offset)
	if rec == nil {
		return s, s.validate()
	}
	var errs []error
	// locked lấy giá trị đã ghi, và báo lỗi nếu người chạy gõ một giá trị khác.
	locked := func(flag, key, typed string) string {
		if typed != "" && typed != rec[key] {
			errs = append(errs, fmt.Errorf("%s %q: this installation was set up with %q", flag, typed, rec[key]))
		}
		return rec[key]
	}
	s.project = locked("-project", keyProject, o.Project)
	s.subnet = locked("-subnet", keySubnet, o.Subnet)
	offset, err := strconv.Atoi(rec[keyOffset])
	if err != nil {
		errs = append(errs, fmt.Errorf("compose.env: %s=%q is not a number", keyOffset, rec[keyOffset]))
	}
	if o.PortOffset != nil && *o.PortOffset != offset {
		errs = append(errs, fmt.Errorf("-port-offset %d: this installation was set up with %d", *o.PortOffset, offset))
	}
	s.offset = offset
	s.listen = defaultPorts(offset)
	for _, p := range s.listen.recorded() {
		v, ok := rec[p.key]
		if !ok {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("compose.env: %s=%q is not a number", p.key, v))
			continue
		}
		*p.number = n
	}
	s.extra = extraPairs(rec)
	// sameSet so hai danh sách không kể thứ tự và chữ hoa.
	sameSet := func(a, b []string) bool {
		norm := func(v []string) []string {
			out := slices.Clone(v)
			for i := range out {
				out[i] = strings.ToLower(out[i])
			}
			slices.Sort(out)
			return slices.Compact(out)
		}
		return slices.Equal(norm(a), norm(b))
	}
	// lockedList như locked, cho danh sách; không gõ gì thì dùng bản ghi.
	lockedList := func(flag, key string, typed []string) []string {
		recorded := splitList(rec[key])
		if len(typed) > 0 && !sameSet(typed, recorded) {
			errs = append(errs, fmt.Errorf("%s %s: this installation was set up with %q; other names need a new CA", flag, strings.Join(typed, ","), rec[key]))
		}
		return recorded
	}
	s.names = lockedList("-name", keyNames, o.Names)
	s.ips = lockedList("-ip", keyIPs, o.IPs)
	s.image = cmp.Or(o.Image, rec[keyImage])
	s.postgresImage = cmp.Or(o.PostgresImage, rec[keyPostgresImage])
	if completed && (s.image != rec[keyImage] || s.postgresImage != rec[keyPostgresImage]) {
		errs = append(errs, errors.New("-image, -postgres-image: the installation is complete; changing images is an upgrade, not an install"))
	}
	if err := s.validate(); err != nil {
		errs = append(errs, fmt.Errorf("compose.env: %w", err))
	}
	return s, errors.Join(errs...)
}

// extraPairs trả những dòng của bản ghi mà siemctl không quản, theo tên, để ghi lại y nguyên.
func extraPairs(rec map[string]string) []pair {
	var out []pair
	for k, v := range rec {
		if !slices.Contains(managedKeys, k) {
			out = append(out, pair{k, v})
		}
	}
	slices.SortFunc(out, func(a, b pair) int { return cmp.Compare(a.key, b.key) })
	return out
}

// value trả giá trị của một khoá thêm, rỗng khi không có.
func (s settings) value(key string) string {
	for _, p := range s.extra {
		if p.key == key {
			return p.value
		}
	}
	return ""
}

// profiles trả các profile Compose đang bật của bản cài.
func (s settings) profiles() []string { return splitList(s.value(keyProfiles)) }

// demo báo đây là bản thử: profile demo, nơi có loggen gửi log giả (T-88).
func (s settings) demo() bool { return slices.Contains(s.profiles(), profileDemo) }

// appServices trả các service chạy liên tục ngoài ba kho: siem-go, rồi Vector và loggen nếu profile của chúng bật.
// Đây là những container nâng cấp thay, còn ba kho thì để yên.
func (s settings) appServices() []string {
	services := []string{serviceSIEM}
	if slices.Contains(s.profiles(), profileDaily) {
		services = append(services, serviceVector)
	}
	if s.demo() {
		services = append(services, serviceLoggen)
	}
	return services
}

// splitList tách "a,b" thành hai phần tử; chuỗi rỗng là danh sách rỗng chứ không phải một phần tử rỗng.
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// validate kiểm mọi giá trị, bất kể từ cờ hay từ tệp bị sửa tay. Trả mọi chỗ sai một lần, để người gõ sửa trong một
// lượt.
func (s settings) validate() error {
	var errs []error
	if !projectName.MatchString(s.project) {
		errs = append(errs, fmt.Errorf("-project %q: want lower-case letters, digits, - and _, starting with a letter or digit", s.project))
	}
	if a, err := netip.ParseAddr(s.subnet + ".0"); err != nil || !a.Is4() || !a.IsPrivate() {
		errs = append(errs, fmt.Errorf("-subnet %q: want the first three numbers of a private /24, like %s", s.subnet, defaultSubnet))
	}
	if s.offset < 0 || s.offset > 65535-portClickHouse {
		errs = append(errs, fmt.Errorf("-port-offset %d: want 0 to %d", s.offset, 65535-portClickHouse))
	} else {
		for _, p := range s.listen.recorded() {
			if *p.number < 1 || *p.number > 65535 {
				errs = append(errs, fmt.Errorf("%s=%d: not a port number", p.key, *p.number))
			}
		}
	}
	for _, image := range []string{s.image, s.postgresImage} {
		if !imageRef.MatchString(image) {
			errs = append(errs, fmt.Errorf("-image, -postgres-image %q: not an image reference", image))
		}
	}
	for _, name := range s.names {
		// Một địa chỉ gõ nhầm vào -name thì CA ghi nó thành tên máy, và không chứng chỉ nào khớp.
		if !validHostName(name) {
			errs = append(errs, fmt.Errorf("-name %q: not a host name; an address goes to -ip", name))
		}
	}
	for _, ip := range s.ips {
		if a, err := netip.ParseAddr(ip); err != nil || a.Zone() != "" {
			errs = append(errs, fmt.Errorf("-ip %q: not an IP address", ip))
		}
	}
	return errors.Join(errs...)
}

// validHostName báo name là tên máy (không phải địa chỉ IP) viết đúng kiểu.
func validHostName(name string) bool {
	_, err := netip.ParseAddr(name)
	return err != nil && len(name) <= 253 && hostName.MatchString(name)
}

// exposed báo người chạy có khai tên hay địa chỉ cho máy khác không. Không khai thì mọi cổng chỉ nghe loopback
// (T-21).
func (s settings) exposed() bool { return len(s.names) > 0 || len(s.ips) > 0 }

// port là một cổng bản cài sẽ mở trên máy.
type port struct {
	label   string // tên cho người đọc
	service string // service Compose giữ cổng này
	number  int
	public  bool // nghe mọi địa chỉ khi bản cài mở cho máy khác; false: luôn chỉ loopback
}

// ports trả mọi cổng của bản cài. Kafka không có mặt vì nó không mở cổng nào ra máy.
func (s settings) ports() []port {
	return []port{
		{"ingest", serviceSIEM, s.listen.ingest, true},
		{"syslog TLS", serviceSIEM, s.listen.syslog, true},
		{"web", serviceSIEM, s.listen.web, true},
		{"quản trị", serviceSIEM, s.listen.admin, false},
		{"PostgreSQL", servicePostgres, s.listen.postgres, false},
		{"ClickHouse HTTP", serviceClickHouse, s.listen.clickhouseHTTP, false},
		{"ClickHouse", serviceClickHouse, s.listen.clickhouse, false},
	}
}

// record là nội dung compose.env: bản ghi của lần cài. Không có bí mật.
func (s settings) record() []byte {
	var b strings.Builder
	b.WriteString(composeEnvMark + ". Bản ghi của lần cài: chạy lại thì đọc từ đây. Không có bí mật.\n")
	add := func(k, v string) { b.WriteString(k + "=" + v + "\n") }
	add(keyProject, s.project)
	add(keyImage, s.image)
	add(keyPostgresImage, s.postgresImage)
	add(keySubnet, s.subnet)
	add(keyOffset, strconv.Itoa(s.offset))
	ports, standard := s.listen, defaultPorts(s.offset)
	def := standard.recorded()
	for i, p := range ports.recorded() {
		// Ba cổng không có trong compose.yaml thì chỉ ghi khi khác mặc định: xem keySyslogPort.
		if optional := p.key == keySyslogPort || p.key == keyWebPort || p.key == keyAdminPort; !optional || *p.number != *def[i].number {
			add(p.key, strconv.Itoa(*p.number))
		}
	}
	add(keyNames, strings.Join(s.names, ","))
	add(keyIPs, strings.Join(s.ips, ","))
	for _, p := range s.extra {
		add(p.key, p.value)
	}
	return []byte(b.String())
}

// readRecord đọc compose.env của dir. Chưa có tệp thì trả nil, nil. Tệp không mang dấu của siemctl là lỗi: người gọi
// phải đã loại thư mục của bản cài bằng script trước đó.
func readRecord(dir string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "compose.env")) //nolint:gosec // G304: tệp trong thư mục cài người chạy chỉ ra
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the install record: %w (run as the user who installed)", err)
	case !bytes.HasPrefix(data, []byte(composeEnvMark)):
		return nil, fmt.Errorf("%s was not written by siemctl install", filepath.Join(dir, "compose.env"))
	}
	rec := map[string]string{}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		if k, v, ok := strings.Cut(lines.Text(), "="); ok && !strings.HasPrefix(k, "#") {
			rec[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return rec, lines.Err()
}

// readInstalled trả phiên bản ghi trong tệp installed, hay rỗng khi bản cài chưa xong lần nào.
func readInstalled(dir string) (string, error) {
	version, _, err := readMark(dir)
	return version, err
}

// readMark đọc tệp installed: phiên bản, và bản cài đó có phải bản thử không (dòng "demo", xem installedMark). Chưa có
// tệp thì version rỗng.
func readMark(dir string) (version string, demo bool, err error) {
	data, err := os.ReadFile(filepath.Join(dir, installedFile)) //nolint:gosec // G304: tệp trong thư mục cài người chạy chỉ ra
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("read the install marker: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	if version = strings.TrimSpace(lines[0]); version == "" {
		return "", false, fmt.Errorf("%s is empty", filepath.Join(dir, installedFile))
	}
	return version, slices.Contains(lines[1:], profileDemo), nil
}

// checkDemoMark đòi compose.env và tệp installed nói cùng một điều về bản thử. Không khớp là có người sửa tay
// COMPOSE_PROFILES: thêm demo vào bản thật thì loggen đổ log giả vào đó (T-88). Bản chưa cài xong thì chưa có gì để so.
func checkDemoMark(dir string, s settings) error {
	version, demo, err := readMark(dir)
	if err != nil || version == "" || demo == s.demo() {
		return err
	}
	return fmt.Errorf("%s: compose.env and the %s file disagree on whether this is a demo installation; "+
		"a real installation must not have %q in %s", dir, installedFile, profileDemo, keyProfiles)
}
