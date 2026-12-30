package installer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Machine là những phép đo trên máy mà bước kiểm cần. Host là bản thật; test đưa vào bản giả.
type Machine interface {
	// CPUs trả số luồng mà tiến trình này được chạy.
	CPUs() int
	// Memory trả tổng RAM của máy, byte.
	Memory() (uint64, error)
	// Disk trả số byte còn trống cho người thường và cỡ dùng được (đã dùng cộng còn trống, như df) của ổ chứa dir.
	Disk(dir string) (free, total uint64, err error)
	// Clock trả sai số lớn nhất nhân Linux tự ước cho đồng hồ, và đồng hồ có đang được đồng bộ không.
	Clock() (maxError time.Duration, synced bool, err error)
	// CanListen báo mở được cổng TCP ở địa chỉ host:port không; lỗi nói vì sao không.
	CanListen(addr string) error
	// Hostname trả tên máy, để chứng chỉ mang tên đó.
	Hostname() (string, error)
	// TimeZone trả tên IANA múi giờ của máy, rỗng khi không đọc được.
	TimeZone() string
	// HTTPGet hỏi một địa chỉ HTTP ở loopback và trả mã cùng thân câu trả lời.
	HTTPGet(ctx context.Context, url string) (status int, body []byte, err error)
}

// Host đo trên chính máy đang chạy. Chỉ Linux, như mọi thứ còn lại của siem-go. Giá trị zero dùng được.
type Host struct{}

// CPUs trả số luồng theo affinity của tiến trình, đúng thứ Go sẽ dùng.
func (Host) CPUs() int { return runtime.NumCPU() }

// Memory đọc MemTotal của /proc/meminfo.
func (Host) Memory() (uint64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return memTotal(data)
}

// memTotal tìm dòng "MemTotal:  16238412 kB" trong nội dung /proc/meminfo và đổi ra byte. Tách khỏi Memory để thử
// được bằng nội dung cho trước.
func memTotal(meminfo []byte) (uint64, error) {
	lines := bufio.NewScanner(bytes.NewReader(meminfo))
	for lines.Scan() {
		rest, ok := strings.CutPrefix(lines.Text(), "MemTotal:")
		if !ok {
			continue
		}
		kb, ok := strings.CutSuffix(strings.TrimSpace(rest), " kB")
		if !ok {
			break
		}
		n, err := strconv.ParseUint(strings.TrimSpace(kb), 10, 54)
		if err != nil {
			return 0, fmt.Errorf("MemTotal in /proc/meminfo: %w", err)
		}
		return n * 1024, nil
	}
	return 0, errors.New("no MemTotal line in kB in /proc/meminfo")
}

// Disk hỏi statfs. Bavail chứ không phải Bfree: phần giữ riêng cho root không phải chỗ Docker dùng được.
// Thư mục của Docker nằm trong thư mục người thường không vào được thì hỏi thư mục cha gần nhất hỏi được, cùng ổ
// trong mọi cách cài thường gặp; thư mục không tồn tại là lỗi, vì khi đó Docker ở máy khác.
func (Host) Disk(dir string) (uint64, uint64, error) {
	for {
		var st syscall.Statfs_t
		err := syscall.Statfs(dir, &st)
		switch {
		case err == nil:
			block := uint64(st.Bsize) //nolint:gosec // G115: cỡ khối của một ổ đĩa luôn dương
			// Bỏ phần giữ cho root khỏi cỡ ổ, để tỉ lệ trống khớp với `df` mà người vận hành sẽ gõ để kiểm.
			return st.Bavail * block, (st.Blocks - st.Bfree + st.Bavail) * block, nil
		case errors.Is(err, fs.ErrPermission) && filepath.Dir(dir) != dir:
			dir = filepath.Dir(dir)
		default:
			return 0, 0, fmt.Errorf("statfs %s: %w", dir, err)
		}
	}
}

// timeError là giá trị TIME_ERROR của adjtimex: nhân coi đồng hồ là chưa đồng bộ.
const timeError = 5

// Clock đọc adjtimex, không cần quyền root và không gọi ra mạng. Một trình NTP đang chạy giữ sai số lớn nhất ở mức
// nhỏ; không có ai chỉnh thì nhân để nó tăng tới 16 giây.
func (Host) Clock() (time.Duration, bool, error) {
	var tx syscall.Timex // Modes = 0: chỉ đọc, không chỉnh gì
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return 0, false, fmt.Errorf("adjtimex: %w", err)
	}
	return time.Duration(tx.Maxerror) * time.Microsecond, state != timeError, nil
}

// CanListen mở cổng rồi đóng ngay. Giữa lúc này và lúc Docker mở cổng có thể có ai chen vào; khi đó `compose up`
// báo lỗi cổng, nên phép kiểm này chỉ để nói sớm và nói rõ.
func (Host) CanListen(addr string) error {
	l, err := net.Listen("tcp", addr) //nolint:noctx // mở rồi đóng ngay, không có gì để huỷ
	if err != nil {
		return err
	}
	return l.Close()
}

// Hostname đọc tên máy từ nhân.
func (Host) Hostname() (string, error) { return os.Hostname() }

// TimeZone đọc nơi /etc/localtime trỏ tới.
func (Host) TimeZone() string {
	target, err := filepath.EvalSymlinks("/etc/localtime")
	if err != nil {
		return ""
	}
	return zoneName(target)
}

// zoneNamePattern là chữ được phép trong tên múi giờ; tên đi vào đối số lệnh.
var zoneNamePattern = regexp.MustCompile(`^[A-Za-z0-9_+/-]+$`)

// zoneName lấy phần sau "zoneinfo/" của đường dẫn, ví dụ "Asia/Ho_Chi_Minh"; rỗng khi đường dẫn không có dạng đó.
func zoneName(path string) string {
	_, name, ok := strings.Cut(path, "/zoneinfo/")
	if !ok || !zoneNamePattern.MatchString(name) {
		return ""
	}
	return name
}
