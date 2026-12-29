//go:build powercut

package powercut

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Ảnh Debian 13 ghim theo ngày phát hành và SHA-512. Đổi bản: lấy cả hai từ tệp SHA512SUMS của thư mục đó.
const (
	debianURL    = "https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2"
	debianSHA512 = "95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42"
)

// Hai nguồn của bài: log nền, và kịch bản dò mật khẩu.
const (
	sourceNoise  = "nen"
	sourceAttack = "tan-cong"
)

// minFreeMiB là RAM còn trống phải có trước khi bật một máy ảo; minFreeGiB là đĩa phải có trước khi dựng ổ nền.
const (
	minFreeMiB = memoryMiB + 1024
	minFreeGiB = 20
)

// userData là cấu hình cloud-init của ổ nền; %s là khoá công khai SSH. cloud-init tự tắt sau lần đầu: các lần
// bật sau không có máy chủ seed, và chờ nó là phí thời gian của từng vòng.
//
// Docker lấy từ kho của Docker, ghim phiên bản và băm của khoá ký: docker.io của chính Debian 13 là 26.1, không
// đưa được bí mật vào một image không có shell (up.sh cũng từ chối bản đó).
const userData = `#cloud-config
hostname: siem-go-powercut
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["%s"]
package_update: true
packages: [curl]
write_files:
  - path: /root/docker.sh
    permissions: "0755"
    content: |
      #!/bin/sh
      set -eu
      curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
      echo "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570  /etc/apt/keyrings/docker.asc" | sha256sum -c
      echo "deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable" >/etc/apt/sources.list.d/docker.list
      apt-get update -q
      v=5:29.10.2-1~debian.13~trixie
      DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends docker-ce=$v docker-ce-cli=$v containerd.io=2.4.3-1~debian.13~trixie
      touch /etc/cloud/cloud-init.disabled /root/ready
runcmd:
  - [/root/docker.sh]
`

// install là bản cài siem-go nằm trong ổ đã sẵn sàng, cùng mọi thứ cần để gửi vào nó từ ngoài.
type install struct {
	disk   string // qcow2 đã có bản cài, đã tắt êm; mỗi vòng phủ một ổ mới lên nó
	key    string // khoá SSH
	id     uuid.UUID
	ca     string            // CA của cửa nhận
	tokens map[string]string // nguồn → tệp token
	loggen string            // binary loggen trên máy chủ
	work   string            // thư mục tạm của lượt này
}

// prepared là bản cài dùng chung cho mọi bài của một lượt; once dựng nó đúng một lần. lock giữ mở tới khi tiến
// trình thoát, nên hai lượt không xoá ổ tạm của nhau.
var prepared struct {
	once sync.Once
	in   *install
	work string
	lock *os.File
}

// TestMain dọn thư mục tạm sau khi mọi bài xong. Lượt bị giết thì không tới được đây; lượt sau dọn thay nó.
func TestMain(m *testing.M) {
	m.Run()
	if prepared.work != "" {
		_ = os.RemoveAll(prepared.work)
	}
}

// ready trả bản cài đã dựng. Bài đầu tiên gọi nó trả giá dựng: vài phút khi chưa có ổ nền trong bộ đệm, khoảng
// một phút khi đã có. Dựng hỏng thì mọi bài đều hỏng.
func ready(t *testing.T) *install {
	t.Helper()
	prepared.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		cache := prerequisites(t)
		base, key := baseDisk(ctx, t, cache)
		prepared.in = installDisk(ctx, t, base, key, prepared.work)
	})
	if prepared.in == nil {
		t.Fatal("KHÔNG CHẠY: chưa dựng được bản cài trong máy ảo, xem bài hỏng đầu tiên")
	}
	return prepared.in
}

// prerequisites kiểm mọi thứ bài cần ở máy chủ, giữ khoá, xoá ổ tạm của lượt bị giết trước đó, và trả thư mục
// đệm. Thiếu gì thì bài hỏng chứ không bỏ qua: "bỏ qua" đọc như "đã kiểm".
func prerequisites(t *testing.T) string {
	t.Helper()
	kvm, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("KHÔNG CHẠY: cần /dev/kvm: %v", err)
	}
	_ = kvm.Close()
	for _, name := range []string{"qemu-system-x86_64", "qemu-img", "ssh", "ssh-keygen", "docker", "tar"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("KHÔNG CHẠY: %v", err)
		}
	}
	cache := os.Getenv("POWERCUT_CACHE")
	if cache == "" {
		user, err := os.UserCacheDir()
		if err != nil {
			t.Fatal(err)
		}
		cache = filepath.Join(user, "siem-go", "powercut")
	}
	if err := os.MkdirAll(cache, 0o700); err != nil { //nolint:gosec // G703: người chạy bài chọn thư mục đệm
		t.Fatal(err)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(cache, &fs); err != nil {
		t.Fatal(err)
	}
	if free := fs.Bavail * uint64(fs.Bsize) >> 30; free < minFreeGiB { //nolint:gosec // G115: cỡ khối luôn dương
		t.Fatalf("KHÔNG CHẠY: %s còn %d GB trống, cần %d", cache, free, minFreeGiB)
	}
	prepared.lock, err = os.OpenFile(filepath.Join(cache, "lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: thư mục của bài
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(prepared.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatal("KHÔNG CHẠY: một lượt make powercut khác đang chạy trên máy này")
		}
		t.Fatal(err)
	}
	prepared.work = filepath.Join(cache, "work")
	if err := os.RemoveAll(prepared.work); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(prepared.work, 0o700); err != nil {
		t.Fatal(err)
	}
	return cache
}

// needMemory dừng bài khi máy chủ không đủ RAM cho thêm một máy ảo. Chạy tiếp thì kernel giết một tiến trình bất
// kỳ, có thể là của chương trình khác.
func needMemory(t *testing.T) {
	t.Helper()
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(info), "MemAvailable:")
	var kib int
	if _, err := fmt.Sscan(rest, &kib); err != nil {
		t.Fatalf("đọc MemAvailable: %v", err)
	}
	if kib/1024 < minFreeMiB {
		t.Fatalf("KHÔNG CHẠY: máy còn %d MB RAM, một máy ảo cần %d; giảm VMS hay tắt bớt chương trình", kib/1024, minFreeMiB)
	}
}

// baseDisk trả ổ nền (Debian, Docker, image Kafka và ClickHouse) và khoá SSH của nó, dựng nếu bộ đệm chưa có. Tên thư mục là
// băm của mọi thứ quyết định nội dung, nên đổi ảnh Debian hay image kho là ổ mới, không bao giờ dùng nhầm ổ cũ.
func baseDisk(ctx context.Context, t *testing.T, cache string) (disk, key string) {
	t.Helper()
	debian := debianImage(ctx, t, cache)
	var pulls []string
	for image := range strings.Lines(run(ctx, t, nil, "docker", "compose", "-f", repo(t, "deploy/single/compose.yaml"), "config", "--images")) {
		if image = strings.TrimSpace(image); strings.Contains(image, "@sha256:") {
			pulls = append(pulls, image)
		}
	}
	// Image PostgreSQL dựng từ deploy/postgres nên đi cùng image siem-go, không kéo từ mạng.
	if len(pulls) != 2 {
		t.Fatalf("deploy/single/compose.yaml có %d image ghim digest, muốn 2, Kafka và ClickHouse: %q", len(pulls), pulls)
	}
	sum := sha256.Sum256([]byte(debianSHA512 + userData + strings.Join(pulls, "\n")))
	dir := filepath.Join(cache, "base-"+hex.EncodeToString(sum[:8]))
	disk, key = filepath.Join(dir, "disk.qcow2"), filepath.Join(dir, "id")
	if _, err := os.Stat(disk); err == nil {
		return disk, key
	}

	t.Log("dựng ổ nền lần đầu: Debian, Docker, image Kafka và ClickHouse; tải khoảng 1 GB")
	needMemory(t)
	tmp := filepath.Join(prepared.work, "base")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	run(ctx, t, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "siem-go-powercut", "-f", filepath.Join(tmp, "id"))
	pub, err := os.ReadFile(filepath.Join(tmp, "id.pub")) //nolint:gosec // G304: tệp vừa tạo
	if err != nil {
		t.Fatal(err)
	}
	// Không phủ lên ảnh Debian: ổ phủ ghi đường dẫn tuyệt đối của ổ nền, và thư mục này sắp đổi tên.
	run(ctx, t, nil, "qemu-img", "convert", "-O", "qcow2", debian, filepath.Join(tmp, "disk.qcow2"))
	run(ctx, t, nil, "qemu-img", "resize", "-q", filepath.Join(tmp, "disk.qcow2"), "12G")

	v := boot(ctx, t, filepath.Join(tmp, "disk.qcow2"), filepath.Join(tmp, "id"), seedServer(t, strings.TrimSpace(string(pub))))
	v.wait(ctx, t, "cloud-init cài xong Docker", 5*time.Minute, 3*time.Second, func(ctx context.Context) (bool, string) {
		out, err := v.ssh(ctx, nil, "test -f /root/ready && docker version >/dev/null || { tail -n 3 /var/log/cloud-init-output.log; false; }")
		return err == nil, out
	})
	// Đúng plugin Compose của máy này. Bản của Debian 13 cũ hơn và chưa hiểu hết compose.yaml.
	plugin := run(ctx, t, nil, "docker", "info", "--format", `{{range .ClientInfo.Plugins}}{{if eq .Name "compose"}}{{.Path}}{{end}}{{end}}`)
	f, err := os.Open(plugin) //nolint:gosec // G304: đường dẫn do docker trả
	if err != nil {
		t.Fatalf("mở plugin Compose: %v", err)
	}
	defer func() { _ = f.Close() }()
	v.must(ctx, t, "chép plugin Compose", f, "d=/usr/local/lib/docker/cli-plugins; mkdir -p $d && cat >$d/docker-compose && chmod 755 $d/docker-compose && docker compose version")
	// Kéo từ trong máy ảo: docker save rồi load thì mất digest, và compose.yaml gọi image bằng digest.
	v.must(ctx, t, "kéo hai image kho", nil, "set -e; echo '"+strings.Join(pulls, "\n")+"' | xargs -P 3 -n 1 docker pull -q")
	v.poweroff(ctx, t)
	if err := os.Rename(tmp, dir); err != nil {
		t.Fatal(err)
	}
	return disk, key
}

// debianImage trả ảnh Debian đã kiểm SHA-512, tải về nếu chưa có. Kiểm lại mỗi lượt: tệp nằm trong thư mục đệm,
// ai cũng xoá hay ghi đè được.
func debianImage(ctx context.Context, t *testing.T, cache string) string {
	t.Helper()
	path := filepath.Join(cache, debianURL[strings.LastIndexByte(debianURL, '/')+1:])
	if sha512File(t, path) == debianSHA512 {
		return path
	}
	t.Logf("tải %s", debianURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, debianURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("KHÔNG CHẠY: tải ảnh Debian: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("KHÔNG CHẠY: tải ảnh Debian: %s", resp.Status)
	}
	f, err := os.Create(path + ".tmp") //nolint:gosec // G304: thư mục đệm của bài
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		t.Fatalf("tải ảnh Debian: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := sha512File(t, path+".tmp"); got != debianSHA512 {
		t.Fatalf("KHÔNG CHẠY: ảnh Debian vừa tải có SHA-512 %s, muốn %s", got, debianSHA512)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
	return path
}

// sha512File trả băm dạng hex của tệp path; rỗng khi chưa có tệp.
func sha512File(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: thư mục đệm của bài
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// seedServer phục vụ cấu hình cloud-init trên loopback và trả URL như máy ảo thấy: 10.0.2.2 là máy chủ trong mạng
// riêng của QEMU.
func seedServer(t *testing.T, pub string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user-data":
			_, _ = fmt.Fprintf(w, userData, pub)
		case "/meta-data":
			_, _ = io.WriteString(w, "instance-id: siem-go-powercut\n")
		case "/vendor-data":
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("máy chủ seed không nghe TCP")
	}
	return fmt.Sprintf("http://10.0.2.2:%d/", addr.Port)
}

// installDisk đặt bản cài kiểu một máy vào một ổ phủ trên base, bằng đúng setup.sh và up.sh mà người dùng chạy,
// tạo hai nguồn, chờ sẵn sàng rồi tắt êm. Khác bản cài thật đúng một chỗ: cửa nhận nghe mọi địa chỉ, để loggen
// gửi được từ ngoài máy ảo.
func installDisk(ctx context.Context, t *testing.T, base, key, work string) *install {
	t.Helper()
	in := &install{
		disk: filepath.Join(work, "ready.qcow2"), key: key, work: work,
		tokens: map[string]string{}, loggen: filepath.Join(work, "loggen"),
	}
	run(ctx, t, nil, "go", "build", "-o", in.loggen, "github.com/duongbui234/siem-go/cmd/loggen")
	dir := filepath.Join(work, "siem-go")
	run(ctx, t, []string{"SINGLE_IMAGE=siem-go:local"}, repo(t, "deploy/single/setup.sh"), dir)
	in.ca = filepath.Join(dir, "certs", "ca.crt")
	in.id = openIngest(t, filepath.Join(dir, "siem.yaml"))

	needMemory(t)
	overlay(ctx, t, base, in.disk)
	v := boot(ctx, t, in.disk, key, "")
	image := exec.CommandContext(ctx, "docker", "save", "siem-go:local", "siem-go-postgres:local")
	v.pipe(ctx, t, image, "docker load -q")
	v.pipe(ctx, t, exec.CommandContext(ctx, "tar", "-C", work, "-c", "siem-go"), "tar -C /etc --no-same-owner -x")                                                     //nolint:gosec // G204: thư mục của bài
	v.pipe(ctx, t, exec.CommandContext(ctx, "tar", "-C", repo(t, "."), "-c", "deploy/single", "deploy/clickhouse", "deploy/kafka"), "tar -C /root --no-same-owner -x") //nolint:gosec // G204: thư mục của repo
	v.must(ctx, t, "up.sh", nil, "/root/deploy/single/up.sh /etc/siem-go 2>&1")
	for _, name := range []string{sourceNoise, sourceAttack} {
		v.must(ctx, t, "tạo nguồn "+name, nil, siemctl+"source create "+name+" -parser sshd")
		token := v.must(ctx, t, "tạo token "+name, nil, siemctl+"token create "+name)
		in.tokens[name] = filepath.Join(work, "token-"+name)
		if err := os.WriteFile(in.tokens[name], []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v.waitReady(ctx, t, 5*time.Minute)
	v.must(ctx, t, "dừng bản cài", nil, compose+"stop 2>&1")
	v.poweroff(ctx, t)
	return in
}

// openIngest đổi cửa nhận trong siem.yaml sang nghe mọi địa chỉ, và trả mã bản cài đọc từ cùng tệp.
func openIngest(t *testing.T, path string) uuid.UUID {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: tệp setup.sh vừa sinh
	if err != nil {
		t.Fatal(err)
	}
	const from, to = "http_addr: 127.0.0.1:8445", "http_addr: 0.0.0.0:8445"
	if bytes.Count(raw, []byte(from)) != 1 {
		t.Fatalf("siem.yaml không có đúng một dòng %q", from)
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(from), []byte(to), 1), 0o600); err != nil { //nolint:gosec // G703: như trên
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^  id: ([0-9a-f-]{36})$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("siem.yaml không có mã bản cài")
	}
	return uuid.MustParse(string(m[1]))
}

// repo trả đường dẫn tuyệt đối của rel trong cây mã.
func repo(t *testing.T, rel string) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return abs
}
