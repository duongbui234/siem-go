package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Bước 7 tới 10: người quản trị đầu tiên, bật siem-go, đọc lại phiên bản đang chạy, gửi một sự kiện thử rồi mới ghi là
// đã cài xong (LLD 11b mục 3.4, 3.10, 3.11). Lệnh không thoát 0 khi chưa thấy sự kiện đó đi hết đường.

const (
	// adminLogin là tên người quản trị đầu tiên.
	adminLogin = "admin"
	// readyTimeout và readyEvery là hạn chờ /readyz và nhịp hỏi. Lâu nhất là chờ một thành viên cũ của nhóm Kafka hết
	// hạn, 45 giây, nên 120 giây là dư.
	readyTimeout = 120 * time.Second
	readyEvery   = time.Second
	// answerShown là số byte tối đa của câu trả lời cuối được chép vào lỗi.
	answerShown = 2000
)

// oneWord là một bí mật đúng như siemctl in ra: một dòng, không khoảng trắng. Đầu ra khác dạng đó thì không coi là bí
// mật: thà chạy lại để cấp cái mới còn hơn cất hay in một dòng thông báo lỗi như thể nó là mật khẩu.
var oneWord = regexp.MustCompile(`^[!-~]{8,128}$`)

// capture chạy một lệnh compose mà stdout là giá trị cần đọc, không phải lời cho người: stdout trả về cho người gọi
// và không bao giờ vào in.out. stderr chỉ hiện khi lệnh hỏng.
func (in *Installer) capture(ctx context.Context, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	err := in.composeTo(ctx, &stdout, &stderr, args...)
	if err != nil {
		_, _ = io.Copy(in.out, &stderr)
	}
	return stdout.String(), err
}

// firstAdmin là bước 7. Trả mật khẩu vừa đặt, rỗng khi đã có người quản trị từ trước. Mật khẩu có thể đi KÈM lỗi:
// lệnh trong container đã đặt nó rồi mới hỏng, và người gọi vẫn phải in. Bản cài chưa xong lần nào thì xin cấp lại
// (-reissue), vì lần trước có thể bị giết sau khi tạo người mà trước khi in.
func (in *Installer) firstAdmin(ctx context.Context) (logging.Secret, error) {
	in.say("Người quản trị đầu tiên")
	args := []string{"run", "--rm", "-T", "siemctl", "user", "first-admin", adminLogin}
	if !in.completed {
		args = append(args, "-reissue")
	}
	out, err := in.capture(ctx, args...)
	out = strings.TrimSpace(out)
	var password logging.Secret
	if oneWord.MatchString(out) {
		password = logging.Secret(out)
	}
	switch {
	case err != nil:
		return password, fmt.Errorf("create the administrator: %w", err)
	case out != "" && password == "":
		return "", errors.New("create the administrator: `user first-admin` printed something that is not a password; run siemctl install again")
	}
	return password, nil
}

// makeSmokeToken tạo nguồn sự kiện thử và token của nó, một lần. Token cất trong secrets/ như mọi bí mật khác; mất tệp
// thì lần chạy sau tạo token mới, cái cũ vẫn dùng được tới khi bị thu hồi. Tệp có mà rỗng là người vận hành đã tắt sự
// kiện thử định kỳ (bản cài script cho phép), nên giữ nguyên.
//
// Nguồn smoke làm bảng nguồn không còn rỗng, mà rỗng là dấu hiệu nối nhầm database (T-33). Ở đây che được: bước 6 vừa
// buộc mã bản cài của cấu hình, PostgreSQL và ClickHouse phải khớp nhau.
func (in *Installer) makeSmokeToken(ctx context.Context) error {
	rel := "secrets/" + smokeTokenName
	_, err := os.Stat(filepath.Join(in.dir, rel))
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	token, err := in.newSmokeToken(ctx)
	if err != nil {
		return err
	}
	return in.write(rel, []byte(token), 0o600)
}

// newSmokeToken xin một token mới cho nguồn sự kiện thử (tạo nguồn nếu chưa có).
func (in *Installer) newSmokeToken(ctx context.Context) (string, error) {
	out, err := in.capture(ctx, "run", "--rm", "-T", "siemctl", "smoke", "setup")
	if err != nil {
		return "", fmt.Errorf("create the test event source: %w", err)
	}
	token := strings.TrimSpace(out)
	if !oneWord.MatchString(token) {
		return "", errors.New("create the test event source: `smoke setup` printed no token")
	}
	return token, nil
}

// startSIEM là bước 8: siem-go chạy, sẵn sàng, và ĐÚNG là bản đang cài. Bản cài chưa xong thì tạo lại container dù
// Compose thấy không có gì đổi: đổi giá trị một bí mật hay siem.yaml thì Compose không nhìn ra. Bản đã xong thì không
// ép, để chạy lại lệnh cài không làm gián đoạn việc nhận log.
func (in *Installer) startSIEM(ctx context.Context) error {
	if err := in.makeSmokeToken(ctx); err != nil {
		return err
	}
	in.say("siem-go")
	args := []string{"up", "-d", "--no-deps"}
	if !in.completed {
		args = append(args, "--force-recreate")
	}
	if err := in.compose(ctx, in.out, append(args, serviceSIEM)...); err != nil {
		return fmt.Errorf("start siem-go: %w", err)
	}
	if err := in.waitReady(ctx, readyTimeout); err != nil {
		return err
	}
	return in.verifyRunning(ctx, in.opts.Version)
}

// adminURL trả địa chỉ của path trên cổng quản trị, cổng chỉ nghe ở máy này.
func (in *Installer) adminURL(path string) string {
	return "http://127.0.0.1:" + strconv.Itoa(in.set.listen.admin) + path
}

// waitReady hỏi /readyz tới khi nó trả 200, tối đa timeout. Hỏi từ máy chủ vì image không có shell để tự kiểm.
// Hết hạn thì lỗi mang câu trả lời cuối, chỗ siem-go nói hệ nào chưa được.
func (in *Installer) waitReady(ctx context.Context, timeout time.Duration) error {
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := "no answer"
	for {
		status, body, err := in.machine.HTTPGet(wait, in.adminURL("/readyz"))
		switch {
		case err == nil && status == 200:
			return nil
		case err == nil:
			last = fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(body[:min(len(body), answerShown)])))
		case wait.Err() == nil: // câu hỏi bị cắt vì hết hạn thì giữ câu trả lời trước đó
			last = err.Error()
		}
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("siem-go is not ready after %s (%s); look at: siemctl compose -dir %s logs siem-go", timeout, last, in.dir)
		case <-time.After(readyEvery):
		}
	}
}

// verifyRunning đọc lại cái đang chạy thay vì tin lệnh vừa chạy (LLD 11b mục 3.10): container siem-go dùng đúng image
// đã chọn, và tiến trình trả lời ở cổng quản trị khai đúng phiên bản version. Sai một trong hai là container cũ còn
// chạy, hay một tiến trình khác giữ cổng.
func (in *Installer) verifyRunning(ctx context.Context, version string) error {
	want, err := in.docker.ImageID(ctx, in.set.image)
	if err != nil {
		return fmt.Errorf("verify the running version: %w", err)
	}
	got, err := in.docker.RunningImage(ctx, in.set.project, serviceSIEM)
	if err != nil {
		return fmt.Errorf("verify the running version: %w", err)
	}
	switch {
	case got == "":
		return fmt.Errorf("siem-go answered ready but its container is not running: something else holds port %d", in.set.listen.admin)
	case got != want:
		return fmt.Errorf("the running siem-go container uses image %s, not %s of %s: an old container is still up", got, want, in.set.image)
	}
	status, body, err := in.machine.HTTPGet(ctx, in.adminURL("/metrics"))
	if err != nil {
		return fmt.Errorf("verify the running version: %w", err)
	}
	if status != 200 {
		return fmt.Errorf("verify the running version: /metrics answered HTTP %d", status)
	}
	line := `siem_build_info{target="all",version="` + version + `"} 1`
	found := "no siem_build_info line"
	for l := range strings.Lines(string(body)) {
		l = strings.TrimSpace(l)
		if l == line {
			in.say("  đang chạy đúng bản " + version)
			return nil
		}
		if strings.HasPrefix(l, "siem_build_info{") {
			found = l
		}
	}
	return fmt.Errorf("port %d is not answered by version %s: %s", in.set.listen.admin, version, found)
}

// smoke là bước 9: một dòng log đi từ cửa nhận tới khi tìm thấy được và làm luật thử kêu. Bỏ chặng báo tin: bản mới
// chưa có kênh nào, còn nâng cấp và tiếp quản không được gửi tin giả cho người đang dùng. Token rỗng (người vận hành đã
// tắt sự kiện thử định kỳ) thì xin một token chỉ cho lượt này, truyền qua môi trường và không ghi ra đĩa.
func (in *Installer) smoke(ctx context.Context) error {
	var extra []string
	data, err := os.ReadFile(filepath.Join(in.dir, "secrets", smokeTokenName)) //nolint:gosec // G304: tệp của chính bản cài
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	case err == nil && len(bytes.TrimSpace(data)) == 0:
		token, err := in.newSmokeToken(ctx)
		if err != nil {
			return err
		}
		extra = []string{smokeTokenName + "=" + token}
	}
	in.say("Sự kiện thử: gửi một dòng log rồi đi theo nó")
	err = in.runCompose(ctx, ownStack(in.env, in.dir, in.set, "stack"), stackCall{stdout: in.out, extraEnv: extra},
		"run", "--rm", "-T", "siemctl", "smoke", "-config", "/etc/siem-go/siem.yaml", "-no-notify")
	if err != nil {
		return fmt.Errorf("the test event did not make it through, so the installation is not complete: %w", err)
	}
	return nil
}

// markInstalled ghi tệp installed: phiên bản và giờ cài xong. Đã có thì giữ, để giờ của lần đầu không bị đổi.
func (in *Installer) markInstalled() error {
	if in.completed {
		return nil
	}
	return in.write(installedFile, installedMark(in.opts.Version, in.set.demo()), 0o644)
}

// installedMark là nội dung tệp installed: phiên bản, rồi giờ, rồi dòng "demo" nếu là bản thử (checkDemoMark).
func installedMark(version string, demo bool) []byte {
	mark := version + "\n" + time.Now().UTC().Format(time.RFC3339) + "\n"
	if demo {
		mark += profileDemo + "\n"
	}
	return []byte(mark)
}

// startDemo tạo nguồn gia-lap cùng token của nó (một lần) rồi bật loggen. Chỉ chạy ở bản thử, sau khi sự kiện thử đã đạt.
// Token cất trong secrets/ như mọi bí mật; mất tệp thì lần chạy sau cấp token mới.
//
// Lô đầu của loggen có thể nhận 401 vì cửa nhận chưa đọc token vừa cấp; loggen thoát và restart: always dựng lại nó.
// Đã thấy đúng như vậy một lần khi chạy thật (một lần khởi động lại), rồi log vào đều. Không chờ cho hết 401: chỉ là
// bản thử, và không có cách hỏi cửa nhận "đã thấy token chưa" mà không tự gửi một sự kiện.
func (in *Installer) startDemo(ctx context.Context) error {
	in.say("Bản thử: nguồn " + platforminstall.DemoSource + " và loggen gửi log giả vào")
	rel := "secrets/SINGLE_LOGGEN_TOKEN"
	switch _, err := os.Stat(filepath.Join(in.dir, rel)); {
	case errors.Is(err, fs.ErrNotExist):
		token, err := in.newDemoToken(ctx)
		if err != nil {
			return err
		}
		if err := in.write(rel, []byte(token), 0o600); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	args := []string{"up", "-d", "--no-deps"}
	if !in.completed {
		args = append(args, "--force-recreate")
	}
	if err := in.compose(ctx, in.out, append(args, serviceLoggen)...); err != nil {
		return fmt.Errorf("start loggen: %w", err)
	}
	return nil
}

// newDemoToken tạo nguồn gia-lap nếu chưa có rồi xin token cho nó, như deploy/single/up.sh làm cho bản cài script.
func (in *Installer) newDemoToken(ctx context.Context) (string, error) {
	list, err := in.capture(ctx, "run", "--rm", "-T", "siemctl", "source", "list")
	if err != nil {
		return "", fmt.Errorf("list the sources: %w", err)
	}
	exists := false
	for line := range strings.Lines(list) {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == platforminstall.DemoSource {
			exists = true
		}
	}
	if !exists {
		if err := in.compose(ctx, in.out, "run", "--rm", "-T", "siemctl", "source", "create", platforminstall.DemoSource, "-parser", "sshd"); err != nil {
			return "", fmt.Errorf("create the demo source: %w", err)
		}
	}
	out, err := in.capture(ctx, "run", "--rm", "-T", "siemctl", "token", "create", platforminstall.DemoSource)
	if err != nil {
		return "", fmt.Errorf("create the demo token: %w", err)
	}
	token := strings.TrimSpace(out)
	if !oneWord.MatchString(token) {
		return "", errors.New("create the demo token: `token create` printed no token")
	}
	return token, nil
}

// webAddresses trả các địa chỉ mở web: loopback khi bản cài không mở cho máy khác, không thì mọi tên và địa chỉ đã
// khai.
func (in *Installer) webAddresses() []string {
	port := strconv.Itoa(in.set.listen.web)
	hosts := append(append([]string{}, in.set.names...), in.set.ips...)
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	for i, h := range hosts {
		hosts[i] = "https://" + net.JoinHostPort(h, port)
	}
	return hosts
}

// summary là bước 10: nói đã được gì, chưa được gì, và việc tiếp theo.
func (in *Installer) summary() {
	// Lệnh bọc của bản cài: nó tự chạy lệnh trong container và đúng bản siemctl của bản cài này.
	siemctl := filepath.Join(in.dir, hostWrapper) + " "
	in.say("")
	in.say("Đã cài xong siem-go " + in.opts.Version + ". Một sự kiện thử đã đi từ cửa nhận tới cảnh báo.")
	for _, address := range in.webAddresses() {
		in.say("  Web:       " + address)
	}
	if !in.set.exposed() {
		in.say("             chỉ mở trên máy này; muốn mở cho máy khác thì phải cài bằng -name hay -ip")
	}
	in.say("  CA:        " + in.dir + "/certs/public/ca.crt, thêm vào trình duyệt để hết cảnh báo chứng chỉ")
	in.say("  Quản trị:  " + adminLogin)
	if in.wroteConfig {
		in.sayGeoIP()
	}
	if in.set.demo() {
		in.say("")
		in.say("Đây là bản THỬ: loggen đang gửi log GIẢ vào. Đừng cho nguồn thật gửi vào bản này.")
		in.say("Gỡ cả bản thử: " + siemctl + "compose down --volumes, rồi xoá " + in.dir)
		return
	}
	in.say("")
	in.say("Bản cài này không chịu được mất máy, và CHƯA có sao lưu nào: hỏng đĩa là mất hết. Khai chỗ lưu ngoài máy:")
	in.say("  deploy/single/storage.sh " + in.dir + ", rồi bật sao lưu định kỳ:")
	for _, line := range in.unitHint() {
		in.say("  " + line)
	}
	in.say("Việc tiếp:")
	in.say("  1. Nguồn log đầu tiên:  " + siemctl + "source create <tên> -parser sshd -tz " + zoneOrBlank(in.machine.TimeZone()))
	in.say("                          " + siemctl + "token create <tên>")
	in.say("  2. Kênh báo tin:        " + siemctl + "notify add <tên> -kind telegram -target <chat id>")
	in.say("  Danh sách IP xấu và luật còn chỉ ghi nhận: xem trang /todo trên web.")
}

// zoneOrBlank trả múi giờ của máy để điền vào lệnh gợi ý, hay chỗ trống cho người điền.
func zoneOrBlank(zone string) string {
	if zone == "" {
		return "<múi giờ>"
	}
	return zone
}

// printPassword in mật khẩu đầu tiên của người quản trị, chỗ duy nhất đầu ra của bộ cài mang một bí mật.
func (in *Installer) printPassword(password logging.Secret) {
	in.say("")
	in.say("Mật khẩu đầu tiên của " + adminLogin + ". Chỉ in lần này; phải đổi ở lần đăng nhập đầu, trong 72 giờ,")
	in.say("rồi web đưa bạn đi đăng ký mã hai lớp:")
	in.say("    " + password.Reveal())
}
