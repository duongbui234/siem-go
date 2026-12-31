package installer

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ngưỡng của bước kiểm máy (LLD 11b mục 3.5). Máy bán là "8 GB" báo ít hơn 8 GiB vì nhân và card đồ hoạ giữ lại một
// phần, nên trần RAM là 7,5.
const (
	gib            = 1 << 30
	minCPUs        = 4
	minMemory      = 15 * gib / 2
	minFreeDisk    = 20 * gib
	roomyFreeDisk  = 100 * gib // dưới mức này thì cài được nhưng giữ được ít ngày log
	minEngine      = 28        // Docker cũ hơn không đưa được bí mật vào image scratch
	minComposeMain = 2
	minComposeSub  = 24
	// maxClockError là ngưỡng timedatectl dùng để nói đồng hồ đã đồng bộ.
	maxClockError = 16 * time.Second
)

// checks gom kết quả từng phép kiểm: in ngay mỗi dòng và đếm cái hỏng, để người chạy thấy MỌI chỗ thiếu trong một
// lượt thay vì sửa từng cái rồi chạy lại.
type checks struct {
	in     *Installer
	failed int
}

// pass ghi một phép kiểm đạt.
func (c *checks) pass(format string, args ...any) {
	c.in.say("  đạt    " + fmt.Sprintf(format, args...))
}

// warn ghi điều người cài nên biết nhưng không chặn việc cài.
func (c *checks) warn(format string, args ...any) {
	c.in.say("  chú ý  " + fmt.Sprintf(format, args...))
}

// fail ghi một phép kiểm hỏng. Câu phải nói số đo được và số cần.
func (c *checks) fail(format string, args ...any) {
	c.failed++
	c.in.say("  THIẾU  " + fmt.Sprintf(format, args...))
}

// preflight là bước 1: chạy mọi phép kiểm máy rồi mới quyết. Không ghi gì. Trả lỗi nêu số phép kiểm hỏng; chi tiết
// đã nằm trên out.
func (in *Installer) preflight(ctx context.Context) error {
	in.say("Kiểm máy:")
	c := &checks{in: in}
	docker := in.checkDocker(ctx, c)
	if docker {
		in.checkImages(ctx, c)
		if in.set.demo() {
			in.checkLoggenImage(ctx, c, in.opts.Version)
		}
	}
	in.checkCPU(c)
	in.checkMemory(c)
	if docker {
		in.checkDisk(ctx, c)
	}
	in.checkClock(c)
	in.checkPorts(ctx, c, docker)
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.failed > 0 {
		return fmt.Errorf("the machine fails %d of the install requirements, nothing was changed", c.failed)
	}
	return nil
}

// checkDocker kiểm Docker ở trên chính máy này, đủ mới, và có Compose. Trả false khi không hỏi Docker được gì thêm,
// để các phép kiểm dựa vào nó bị bỏ qua thay vì in cùng một lỗi nhiều lần.
func (in *Installer) checkDocker(ctx context.Context, c *checks) bool {
	endpoint, err := in.docker.Endpoint(ctx)
	if err != nil {
		c.fail("Docker: không gọi được lệnh docker (%v)", err)
		return false
	}
	// Bộ cài gửi mọi bí mật cho daemon và gắn tệp của máy này vào container, nên daemon phải là daemon của máy này
	// (T-69).
	if !strings.HasPrefix(endpoint, "unix://") {
		c.fail("Docker đang trỏ tới %q: cần Docker trên chính máy này (bỏ DOCKER_HOST hay đổi docker context)", endpoint)
		return false
	}
	engine, err := in.docker.ServerVersion(ctx)
	if err != nil {
		c.fail("Docker: không nối được (%v). Tài khoản này cần ở nhóm docker, hay chạy bằng sudo", err)
		return false
	}
	if major, _ := version(engine); major < minEngine {
		c.fail("Docker Engine %s: cần %d trở lên", engine, minEngine)
	}
	compose, err := in.docker.ComposeVersion(ctx)
	if err != nil {
		c.fail("Docker Compose: không có plugin (%v); cần %d.%d trở lên", err, minComposeMain, minComposeSub)
		return true
	}
	if major, minor := version(compose); major < minComposeMain || major == minComposeMain && minor < minComposeSub {
		c.fail("Docker Compose %s: cần %d.%d trở lên", compose, minComposeMain, minComposeSub)
		return true
	}
	c.pass("Docker %s, Compose %s", engine, compose)
	return true
}

// version đọc hai số đầu của một phiên bản như "29.10.2" hay "v2.24.0-desktop.1". Đọc không ra thì số đó là 0, tức
// bị coi là quá cũ: thà từ chối một bản lạ còn hơn đoán.
func version(v string) (major, minor int) {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	major, _ = strconv.Atoi(parts[0])
	if len(parts) > 1 {
		// "24-rc1" → 24.
		digits, _, _ := strings.Cut(parts[1], "-")
		minor, _ = strconv.Atoi(digits)
	}
	return major, minor
}

// checkImages đòi hai image đã có trên máy. Image siem-go phải cùng phiên bản với siemctl đang chạy: siemctl này sinh
// cấu hình cho đúng bản đó.
func (in *Installer) checkImages(ctx context.Context, c *checks) {
	label, found, err := in.docker.ImageVersion(ctx, in.set.image)
	switch {
	case err != nil:
		c.fail("image %s: không đọc được (%v)", in.set.image, err)
	case !found:
		c.fail("image %s: chưa có trên máy; dựng bằng: make image IMAGE=%s", in.set.image, in.set.image)
	case label != in.opts.Version:
		c.fail("image %s mang phiên bản %q, siemctl là %q; lấy siemctl ra từ chính image đó (docker cp)",
			in.set.image, label, in.opts.Version)
	default:
		c.pass("image %s, phiên bản %s", in.set.image, label)
	}
	switch _, found, err := in.docker.ImageVersion(ctx, in.set.postgresImage); {
	case err != nil:
		c.fail("image %s: không đọc được (%v)", in.set.postgresImage, err)
	case !found:
		c.fail("image %s: chưa có trên máy; dựng bằng: make image-postgres", in.set.postgresImage)
	default:
		c.pass("image %s", in.set.postgresImage)
	}
}

// checkLoggenImage đòi image loggen của bản thử. Nó là image riêng để không bao giờ nằm trong bản thật. Lúc cài,
// want là phiên bản phải mang; lúc nâng cấp want rỗng: loggen chỉ sinh log giả nên giữ image cũ được, miễn nó còn đó,
// vì thiếu nó thì cả đổi lẫn quay lui đều hỏng.
func (in *Installer) checkLoggenImage(ctx context.Context, c *checks, want string) {
	image := in.set.value(keyLoggenImage)
	label, found, err := in.docker.ImageVersion(ctx, image)
	switch {
	case err != nil:
		c.fail("image %s: không đọc được (%v)", image, err)
	case !found:
		c.fail("image %s: chưa có trên máy; dựng bằng: make image-loggen LOGGEN_IMAGE=%s", image, image)
	case want != "" && label != want:
		c.fail("image %s mang phiên bản %q, siemctl là %q; dựng lại từ cùng mã nguồn", image, label, want)
	default:
		c.pass("image %s, phiên bản %s", image, label)
	}
}

// checkCPU đòi đủ luồng cho ba kho và siem-go cùng chạy.
func (in *Installer) checkCPU(c *checks) {
	if n := in.machine.CPUs(); n < minCPUs {
		c.fail("CPU: có %d luồng, cần ít nhất %d", n, minCPUs)
	} else {
		c.pass("CPU: %d luồng", n)
	}
}

// checkMemory đòi đủ RAM cho trần bộ nhớ của các container.
func (in *Installer) checkMemory(c *checks) {
	total, err := in.machine.Memory()
	switch {
	case err != nil:
		c.fail("RAM: không đọc được (%v)", err)
	case total < minMemory:
		c.fail("RAM: có %s, cần ít nhất %s", size(total), size(minMemory))
	default:
		c.pass("RAM: %s", size(total))
	}
}

// size viết số byte thành GiB một chữ số lẻ.
func size(n uint64) string { return fmt.Sprintf("%.1f GiB", float64(n)/gib) }

// checkDisk đo ổ nơi Docker để volume, không phải ổ chứa thư mục cài.
func (in *Installer) checkDisk(ctx context.Context, c *checks) {
	dir, err := in.docker.DataDir(ctx)
	if err != nil {
		c.fail("đĩa: không hỏi được Docker để volume ở đâu (%v)", err)
		return
	}
	free, _, err := in.machine.Disk(dir)
	switch {
	case err != nil:
		c.fail("đĩa: không đo được %s (%v)", dir, err)
	case free < minFreeDisk:
		c.fail("đĩa: %s còn trống %s, cần ít nhất %s", dir, size(free), size(minFreeDisk))
	case free < roomyFreeDisk:
		c.warn("đĩa: %s còn trống %s; dưới %s thì chỉ giữ được ít ngày log", dir, size(free), size(roomyFreeDisk))
	default:
		c.pass("đĩa: %s còn trống %s", dir, size(free))
	}
}

// checkClock đòi đồng hồ đang được đồng bộ: giờ sự kiện, hạn giữ log và chứng chỉ đều dựa vào nó. Đọc từ nhân, không
// gọi ra mạng.
func (in *Installer) checkClock(c *checks) {
	maxError, synced, err := in.machine.Clock()
	switch {
	case err != nil:
		c.fail("đồng hồ: không đọc được (%v)", err)
	case !synced || maxError >= maxClockError:
		c.fail("đồng hồ: chưa đồng bộ, sai số tới %s, cần dưới %s; bật NTP: timedatectl set-ntp true",
			maxError.Round(time.Millisecond), maxClockError)
	default:
		c.pass("đồng hồ: đã đồng bộ, sai số tới %s", maxError.Round(time.Millisecond))
	}
}

// checkPorts thử mở từng cổng bản cài sẽ dùng. Cổng mà service của chính dự án đang giữ thì bỏ qua, để chạy lại lệnh
// trên bản đã cài dở được.
func (in *Installer) checkPorts(ctx context.Context, c *checks, docker bool) {
	var running []string
	if docker {
		var err error
		if running, err = in.docker.RunningServices(ctx, in.set.project); err != nil {
			c.fail("cổng: không hỏi được container đang chạy của dự án %s (%v)", in.set.project, err)
			return
		}
	}
	busy := 0
	for _, p := range in.set.ports() {
		if slices.Contains(running, p.service) {
			continue
		}
		host := "127.0.0.1"
		if p.public && in.set.exposed() {
			host = ""
		}
		addr := net.JoinHostPort(host, strconv.Itoa(p.number))
		if err := in.machine.CanListen(addr); err != nil {
			busy++
			c.fail("cổng %d (%s) không mở được ở %s: %v; tắt chương trình đang giữ nó, hay dùng -port-offset", p.number, p.label, addr, err)
		}
	}
	if busy == 0 {
		c.pass("cổng: trống")
	}
}
