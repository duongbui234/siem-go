package installer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/deploy"
	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
)

// Bước 3 và 4: thư mục cài, bí mật, cấu hình và tệp của sản phẩm (LLD 11b mục 3.2, 3.7). Không có nhật ký bước nào:
// mỗi bước nhìn tệp đang có rồi chỉ làm phần thiếu, nên bị giết ở đâu cũng chạy lại được.

// installedFile là tệp ghi khi và chỉ khi bản cài đã xong.
const installedFile = "installed"

// secretSpecs là các bí mật sinh một lần cho cả đời bản cài, mỗi cái một tệp trong secrets/ mang tên biến của nó, cùng
// số byte ngẫu nhiên. Token sự kiện thử không ở đây: tạo lại được bất cứ lúc nào.
var secretSpecs = []struct {
	name string
	size int
}{
	{"SIEM_CLICKHOUSE_ADMIN_PASSWORD", 24},
	{"SINGLE_POSTGRES_PASSWORD", 24},
	{"SIEM_PASSWORD_SIEM_WRITER", 24},
	{"SIEM_PASSWORD_SIEM_READER", 24},
	{"SIEM_PASSWORD_SIEM_APP", 24},
	{"SIEM_PASSWORD_SIEM_API", 24},
	{"SIEM_PASSWORD_SIEM_SEARCH", 24},
	{"SIEM_PASSWORD_SIEM_LOOKUP_SOURCE", 24},
	{"SIEM_PASSWORD_SIEM_LOOKUP_WRITER", 24},
	{"SIEM_INSTALL_KEY", 32}, // secretbox đòi đúng 32 byte
}

// installDirs là các thư mục con của thư mục cài và quyền của chúng. certs/public được gắn vào container chạy uid
// 65532 nên ai cũng phải đọc được; secrets chỉ chủ sở hữu vào được.
var installDirs = []struct {
	rel  string
	perm fs.FileMode
}{
	{"secrets", 0o700},
	{"certs", 0o755},
	{"certs/public", 0o755},
	{"stack", 0o755},
}

// gitRoot trả thư mục gốc của cây git chứa dir, hay rỗng. dir phải là đường tuyệt đối; nó chưa cần tồn tại.
func gitRoot(dir string) string {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// at gọi checkpoint của test trước một việc có tác dụng ra ngoài. Bản thật không đặt nó.
func (in *Installer) at(step string) error {
	if in.checkpoint == nil {
		return nil
	}
	return in.checkpoint(step)
}

// sudoHint thêm vào lỗi quyền lệnh tạo thư mục cài một lần: /etc không cho người thường ghi.
func (in *Installer) sudoHint(err error) error {
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	who := "$USER"
	if u, uerr := user.Current(); uerr == nil {
		who = u.Username
	}
	return fmt.Errorf("%w\ncreate the directory once with: sudo install -d -o %s -g %d %s", err, who, os.Getgid(), in.dir)
}

// makeDirs tạo thư mục cài và các thư mục con với đúng quyền. Quyền đặt bằng Chmod sau khi tạo: umask 077 của người
// chạy mà áp lên certs/public thì container không đọc được chứng chỉ. Thư mục cài đã có sẵn thì giữ nguyên quyền của
// nó.
func (in *Installer) makeDirs() error {
	if err := in.at("make directories"); err != nil {
		return err
	}
	_, err := os.Stat(in.dir)
	created := errors.Is(err, fs.ErrNotExist)
	if err := os.MkdirAll(in.dir, 0o755); err != nil { //nolint:gosec // G301: siem.yaml và chứng chỉ trong đó ai cũng đọc được
		return in.sudoHint(err)
	}
	if created {
		if err := os.Chmod(in.dir, 0o755); err != nil { //nolint:gosec // G302: như trên
			return err
		}
	}
	for _, d := range installDirs {
		path := filepath.Join(in.dir, d.rel)
		if err := os.MkdirAll(path, d.perm); err != nil {
			return in.sudoHint(err)
		}
		if err := os.Chmod(path, d.perm); err != nil {
			return in.sudoHint(err)
		}
	}
	return nil
}

// write đặt data vào tệp rel của thư mục cài. Tệp đã đúng nội dung và quyền thì không đụng tới, để lần chạy thứ hai
// không đổi gì. Ghi bằng atomicfile nên bị giết giữa chừng không để lại tệp cụt.
func (in *Installer) write(rel string, data []byte, perm fs.FileMode) error {
	path := filepath.Join(in.dir, rel)
	old, err := os.ReadFile(path) //nolint:gosec // G304: tệp do chính bộ cài đặt tên, trong thư mục cài
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return in.sudoHint(err)
	case bytes.Equal(old, data):
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if info.Mode().Perm() == perm {
			return nil
		}
	}
	if err := in.at("write " + rel); err != nil {
		return err
	}
	if err := atomicfile.Write(path, data, perm); err != nil {
		return in.sudoHint(err)
	}
	return nil
}

// has báo tệp rel đã có và không rỗng.
func (in *Installer) has(rel string) (bool, error) {
	missing, err := missingFiles(in.dir, []string{rel})
	return len(missing) == 0 && err == nil, err
}

// makeSecrets sinh những tệp bí mật còn thiếu. Tệp đã có thì giữ nguyên: mật khẩu mới cho một kho cũ là tự khoá mình
// ở ngoài. Bước 2 đã từ chối trường hợp có dữ liệu mà thiếu tệp, nên tới đây sinh là an toàn.
func (in *Installer) makeSecrets() error {
	for _, spec := range secretSpecs {
		rel := "secrets/" + spec.name
		ok, err := in.has(rel)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		raw := make([]byte, spec.size)
		_, _ = rand.Read(raw) // không bao giờ trả lỗi
		// Chỉ chữ số và a tới f: đặt vào URL của DSN, YAML hay tệp bí mật đều không phải thoát ký tự.
		if err := in.write(rel, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
			return err
		}
		in.say("  đã sinh " + rel)
	}
	return nil
}

// readSecret đọc một tệp trong secrets/. Khoảng trắng hai đầu bị cắt: tệp chép tay về từ bản sao hay có dấu xuống
// dòng.
func readSecret(dir, name string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "secrets", name)) //nolint:gosec // G304: tên nằm trong danh sách của mã này
	if err != nil {
		return "", fmt.Errorf("read secret %s: %w (run as the user who installed)", name, err)
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", fmt.Errorf("secret %s is empty", filepath.Join(dir, "secrets", name))
	}
	return v, nil
}

// siemYAML soạn cấu hình của bản cài: cùng hình với bản do deploy/single/setup.sh sinh, không có bí mật. Mọi giá trị
// đi vào đây đã được kiểm (số cổng, tên dự án, dải mạng, UUID), nên không phải thoát ký tự.
func siemYAML(id uuid.UUID, s settings) []byte {
	// listen trả địa chỉ nghe của một cổng nhận: mọi địa chỉ khi bản cài mở cho máy khác, không thì chỉ loopback.
	listen := func(port int) string {
		if s.exposed() {
			return `":` + strconv.Itoa(port) + `"`
		}
		return "127.0.0.1:" + strconv.Itoa(port)
	}
	local := func(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
	var b strings.Builder
	fmt.Fprintf(&b, `# Cấu hình bản cài kiểu một máy, do siemctl install sinh. siem-go và siemctl cùng đọc tệp này. Không có bí mật
# ở đây: chúng nằm ở secrets/. siemctl không bao giờ ghi đè tệp này; sửa xong thì tạo lại container:
#   siemctl compose up -d --force-recreate --no-deps siem-go
install:
  # Đứng trong mọi bản ghi và mọi định danh. KHÔNG đổi sau lần cài đầu.
  id: %s
  profile: single
  # Tải thiết kế: sự kiện mỗi giây và cỡ trung bình một dòng log, byte.
  design_eps: 10
  design_log_bytes: 310
# Tên cố định của tiến trình: bật lại là đọc tiếp ngay, không chờ 45 giây.
instance: single
state_dir: /var/lib/siem-go
admin:
  addr: %s
`, id, local(s.listen.admin))
	fmt.Fprintf(&b, `kafka:
  brokers: ["%s.10:9092"] # chỉ có trong mạng Compose
clickhouse:
  addr: ["%s"]
  http_url: http://%s
`, s.subnet, local(s.listen.clickhouse), local(s.listen.clickhouseHTTP))
	fmt.Fprintf(&b, `ingest:
  http_addr: %s
  syslog_tls_addr: %s
  tls_cert: /etc/siem-go/certs/ingest.crt
  tls_key: /run/secrets/ingest.key
  client_ca: /etc/siem-go/certs/ca.crt
api:
  listen_addr: %s
  tls_cert: /etc/siem-go/certs/ingest.crt
  tls_key: /run/secrets/ingest.key
recovery:
  postgres_container: %s-postgres-1
`, listen(s.listen.ingest), listen(s.listen.syslog), listen(s.listen.web), s.project)
	fmt.Fprintf(&b, `# Vị trí và nhà mạng của IP: true thì mỗi tháng tải cả tệp DB-IP Lite (CC BY 4.0) từ download.db-ip.com, không
# địa chỉ nào trong log rời máy. false thì không tải; siemctl content update geoip vẫn tải khi gõ.
enrich:
  geoip:
    download: %t
`, s.geoipDownload)
	return []byte(b.String())
}

// writeSiemYAML sinh mã bản cài và siem.yaml một lần. Tệp đã có thì giữ, kể cả người vận hành đã sửa nó.
func (in *Installer) writeSiemYAML() error {
	ok, err := in.has("siem.yaml")
	if err != nil {
		return err
	}
	if ok {
		if in.opts.NoGeoIPDownload {
			in.say("  siem.yaml đã có nên -no-geoip-download không đổi gì: sửa enrich.geoip.download trong tệp đó")
		}
		return nil
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	if err := in.write("siem.yaml", siemYAML(id, in.set), 0o644); err != nil {
		return err
	}
	in.say("  đã sinh siem.yaml, mã bản cài " + id.String())
	in.wroteConfig = true
	in.sayGeoIP()
	return nil
}

// writeStack chép tệp Compose và các tệp cấu hình của sản phẩm ra một thư mục của bản cài: stack, hay stack.new khi
// nâng cấp chuẩn bị bản mới cạnh bản đang chạy. Chúng thuộc về sản phẩm, nên chép đè khi khác; sửa tay sẽ mất.
func (in *Installer) writeStack(stack string) error {
	files, err := productStack()
	if err != nil {
		return err
	}
	return in.writeTree(stack, files)
}

// productStack đọc mọi tệp nhúng của stack, theo đường dẫn tương đối trong đó.
func productStack() (map[string][]byte, error) {
	files := map[string][]byte{}
	err := fs.WalkDir(deploy.Stack, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := deploy.Stack.ReadFile(path)
		files[path] = data
		return err
	})
	return files, err
}

// writeTree ghi một cây tệp (đường dẫn dạng "a/b.yaml") dưới thư mục con root của thư mục cài. Quyền 0644, thư mục 0755:
// container kafka, clickhouse và vector chạy bằng uid của chúng và đọc các tệp này qua bind mount.
func (in *Installer) writeTree(root string, files map[string][]byte) error {
	for _, path := range slices.Sorted(maps.Keys(files)) {
		rel := root + "/" + path
		if err := in.makeDir(filepath.Dir(rel), 0o755); err != nil {
			return err
		}
		if err := in.write(rel, files[path], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// makeDir tạo thư mục rel (và cha của nó) dưới thư mục cài rồi đặt quyền perm cho đúng nó: umask của người chạy không
// được làm container mất quyền đọc.
func (in *Installer) makeDir(rel string, perm fs.FileMode) error {
	path := filepath.Join(in.dir, rel)
	info, err := os.Stat(path)
	if err == nil && info.Mode().Perm() == perm {
		return nil
	}
	if err := in.at("make " + rel); err != nil {
		return err
	}
	if err := os.MkdirAll(path, perm); err != nil {
		return in.sudoHint(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return in.sudoHint(err)
	}
	return nil
}

// writeConfig là bước 3 và 4. Bản ghi compose.env viết TRƯỚC mọi thứ sinh theo nó: bị giết giữa chừng thì lần sau
// vẫn dùng đúng những lựa chọn đã ghi, không ký CA theo tên này rồi mở cổng theo tên khác.
func (in *Installer) writeConfig() error {
	in.say("Bí mật, chứng chỉ, cấu hình ở " + in.dir + ":")
	if err := in.makeDirs(); err != nil {
		return err
	}
	release, err := lockDir(in.dir)
	if err != nil {
		return err
	}
	in.unlock = release
	if err := in.write("compose.env", in.set.record(), 0o644); err != nil {
		return err
	}
	if err := in.makeSecrets(); err != nil {
		return err
	}
	if err := in.makeCerts(); err != nil {
		return err
	}
	if err := in.writeSiemYAML(); err != nil {
		return err
	}
	return in.writeStack("stack")
}

// sayGeoIP nói bản cài sẽ lấy dữ liệu vị trí và nhà mạng ở đâu, hay không lấy (LLD 11d mục 3.5). Người cài phải biết
// trước khi siem-go khởi động rằng nó sẽ tự gọi ra Internet.
func (in *Installer) sayGeoIP() {
	if in.set.geoipDownload {
		in.say("  GeoIP: siem-go sẽ tải dữ liệu vị trí và nhà mạng của DB-IP (CC BY 4.0) từ download.db-ip.com mỗi tháng.")
		in.say("         Chỉ tải cả tệp, không địa chỉ nào trong log rời máy. Tắt: enrich.geoip.download: false trong siem.yaml.")
		return
	}
	in.say("  GeoIP: không tải (-no-geoip-download). Sự kiện không có nước, thành phố, nhà mạng cho tới khi bạn chạy")
	in.say("         siemctl content update geoip hay đặt tệp MMDB của mình.")
}
