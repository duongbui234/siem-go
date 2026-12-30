package installer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// `siemctl doctor` (LLD 13 mục 3.9): xem đĩa trước, rồi hỏi thẳng từng hệ, không dựa vào Prometheus. Một nửa phép
// khám chạy ở máy chủ (đĩa, container, /readyz, phiên bản), nửa kia cần mạng và mật khẩu của bản cài nên chạy bằng
// `siemctl doctor -inside` trong một container. Cả hai nửa dùng chung kiểu Finding và cách chạy RunChecks của tệp này.
//
// Lỗi in ra chỉ là loại lỗi và gợi ý. Chuỗi lỗi gốc của thư viện nói chuyện với kho có thể mang địa chỉ kèm mật khẩu
// (T-17), và đầu ra của lệnh này là thứ người ta chụp màn hình gửi đi hỏi.

// Level là mức của một kết quả khám.
type Level int

// Ba mức, theo thứ tự nặng dần; mã thoát của lệnh là mức nặng nhất.
const (
	Green Level = iota
	Yellow
	Red
)

// levelNames là chữ in ra và đi qua JSON của ba mức.
var levelNames = [...]string{"xanh", "vàng", "đỏ"}

// String trả chữ của mức; số ngoài khoảng coi như đỏ, để một bản khác gửi sang không thành xanh.
func (l Level) String() string {
	if l < Green || l > Red {
		return levelNames[Red]
	}
	return levelNames[l]
}

// MarshalText ghi mức bằng chữ, để JSON giữa hai nửa đọc được bằng mắt và không lệ thuộc thứ tự số.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// UnmarshalText đọc lại chữ của MarshalText; chữ lạ là lỗi.
func (l *Level) UnmarshalText(text []byte) error {
	i := slices.Index(levelNames[:], string(text))
	if i < 0 {
		return fmt.Errorf("unknown level %q", text)
	}
	*l = Level(i)
	return nil
}

// Tên các phép khám, cũng là cột thứ hai của đầu ra.
const (
	CheckDisk       = "đĩa"
	CheckContainers = "container"
	CheckInside     = "trong mạng" // nửa trong container không chạy được
	CheckKafka      = "kafka"
	CheckClickHouse = "clickhouse"
	CheckPostgres   = "postgresql"
	CheckReady      = "readyz"
	CheckCerts      = "chứng chỉ"
	CheckVersion    = "phiên bản"
	CheckBackup     = "sao lưu"
	CheckLeftovers  = "tệp cũ"
)

// checkOrder là thứ tự in, cố định để hai lần chạy so được với nhau bằng mắt. Đĩa đứng đầu: đĩa đầy là nguyên nhân
// của gần hết các hỏng còn lại.
var checkOrder = []string{
	CheckDisk, CheckContainers, CheckInside, CheckKafka, CheckClickHouse, CheckPostgres, CheckReady, CheckCerts,
	CheckVersion, CheckBackup, CheckLeftovers,
}

// Finding là một dòng kết quả.
type Finding struct {
	Check  string `json:"check"`
	Level  Level  `json:"level"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"` // việc nên làm; chỉ có khi không xanh
}

// DirPlaceholder đứng thay thư mục cài trong gợi ý của nửa chạy trong container: nó chỉ thấy thư mục đó dưới tên khác
// (/etc/siem-go). Nửa ngoài thay bằng thư mục đang khám, để lệnh trong gợi ý chép ra là chạy được.
const DirPlaceholder = "<thư mục cài>"

// Check là một phép khám. Run phải trả về khi ctx hết hạn; nếu không, RunChecks vẫn đi tiếp và bỏ nó lại.
type Check struct {
	Name    string
	Timeout time.Duration // 0 là checkTimeout
	Run     func(ctx context.Context) []Finding
}

const (
	checkTimeout = 10 * time.Second
	// insideTimeout bao cả việc dựng container khám lẫn các phép của nó, mỗi phép vẫn có hạn riêng 10 giây.
	insideTimeout = 60 * time.Second
	doctorTimeout = 90 * time.Second

	diskRedPercent    = 10
	diskYellowPercent = 20
	// manyRestarts lần tự khởi động lại, lần cuối trong recentRestart, thì đáng xem. Docker đếm từ lúc tạo container,
	// nên không có mốc giờ thì một lần vấp tuần trước làm lệnh vàng mãi.
	manyRestarts  = 3
	recentRestart = 24 * time.Hour
)

// ErrDoctorYellow và ErrDoctorRed cho main chọn mã thoát 1 và 2; kết quả chi tiết đã in trước đó.
var (
	ErrDoctorYellow = errors.New("doctor: something needs attention")
	ErrDoctorRed    = errors.New("doctor: something is broken")
)

// RunChecks chạy mọi phép đồng thời, mỗi phép có hạn riêng, và trả kết quả theo thứ tự của checks. Một kho treo chỉ
// làm đỏ phép của nó: cả lệnh mất tối đa bằng hạn dài nhất, không phải tổng các hạn.
func RunChecks(ctx context.Context, checks []Check) []Finding {
	results := make([][]Finding, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() { results[i] = runCheck(ctx, c) })
	}
	wg.Wait()
	return slices.Concat(results...)
}

// runCheck chạy một phép trong goroutine riêng và chờ nó hoặc chờ hạn. Phải chờ hạn ở ngoài chứ không chỉ đưa ctx
// vào: thư viện hay lời gọi hệ thống không nhìn ctx thì sẽ treo cả lệnh. Goroutine bị bỏ lại chạy tiếp tới khi tiến
// trình thoát, mà siemctl thoát ngay sau khi in; kênh có chỗ sẵn nên nó không kẹt lúc gửi.
func runCheck(ctx context.Context, c Check) []Finding {
	limit := cmp.Or(c.Timeout, checkTimeout)
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	done := make(chan []Finding, 1)
	go func() { done <- c.Run(ctx) }()
	select {
	case found := <-done:
		return found
	case <-ctx.Done():
		detail := "quá hạn " + limit.String() + ", chưa trả lời"
		if errors.Is(ctx.Err(), context.Canceled) {
			detail = "bị ngắt trước khi trả lời"
		}
		return []Finding{{Check: c.Name, Level: Red, Detail: detail, Hint: "hệ đó đang treo hay quá chậm; xem log của nó"}}
	}
}

// PrintFindings in mỗi kết quả một dòng theo thứ tự cố định, gợi ý thụt bên dưới, rồi dòng tổng. Trả mức nặng nhất.
func PrintFindings(out io.Writer, findings []Finding) (Level, error) {
	sorted := slices.Clone(findings)
	// Tên lạ (nửa trong container của một bản khác) đứng cuối chứ không chen lên trước đĩa.
	rank := func(f Finding) int {
		if i := slices.Index(checkOrder, f.Check); i >= 0 {
			return i
		}
		return len(checkOrder)
	}
	slices.SortStableFunc(sorted, func(a, b Finding) int { return rank(a) - rank(b) })
	var text bytes.Buffer
	worst, count := Green, [3]int{}
	for _, f := range sorted {
		fmt.Fprintf(&text, "%-4s  %-10s  %s\n", f.Level, f.Check, f.Detail)
		if f.Hint != "" {
			fmt.Fprintf(&text, "                  → %s\n", f.Hint)
		}
		worst = max(worst, min(max(f.Level, Green), Red))
		count[min(max(f.Level, Green), Red)]++
	}
	if worst == Green {
		text.WriteString("\nTất cả xanh.\n")
	} else {
		fmt.Fprintf(&text, "\n%d đỏ, %d vàng.\n", count[Red], count[Yellow])
	}
	_, err := out.Write(text.Bytes())
	return worst, err
}

// Doctor khám bản cài ở opts.Dir và in kết quả. Trả nil khi tất cả xanh, lỗi bọc ErrDoctorYellow hay ErrDoctorRed
// theo mức nặng nhất. Không đổi gì trên bản cài. Chặn tối đa doctorTimeout.
func (in *Installer) Doctor(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, doctorTimeout)
	defer cancel()
	dir, set, err := loadInstalled(in.opts.Dir)
	if err != nil {
		// Không khám được thì không được coi là xanh hay "chỉ vàng".
		return fmt.Errorf("%w: %w", ErrDoctorRed, err)
	}
	in.dir, in.set = dir, set
	findings := RunChecks(ctx, []Check{
		{Name: CheckDisk, Run: in.examineDisk},
		{Name: CheckContainers, Run: in.examineContainers},
		{Name: CheckInside, Timeout: insideTimeout, Run: in.examineInside},
		{Name: CheckReady, Run: in.examineReady},
		{Name: CheckVersion, Run: in.examineVersion},
		{Name: CheckLeftovers, Run: in.examineLeftovers},
	})
	worst, err := PrintFindings(in.out, findings)
	switch {
	case err != nil:
		return err
	case worst == Red:
		return ErrDoctorRed
	case worst == Yellow:
		return ErrDoctorYellow
	}
	return nil
}

// logsHint là lệnh xem log của một service của bản cài này.
func (in *Installer) logsHint(service string) string {
	return "siemctl compose -dir " + in.dir + " logs " + service
}

// examineDisk đo ổ giữ volume của Docker và ổ giữ thư mục cài. Hai đường cùng một ổ (cùng cỡ) thì gộp một dòng, lấy
// số trống nhỏ hơn: gộp nhầm hai ổ trùng cỡ cũng không giấu được ổ đầy hơn.
func (in *Installer) examineDisk(ctx context.Context) []Finding {
	type disk struct {
		free, total uint64
		paths       []string
	}
	var found []Finding
	paths := []string{in.dir}
	if data, err := in.docker.DataDir(ctx); err != nil {
		found = append(found, Finding{Check: CheckDisk, Level: Yellow, Detail: "không hỏi được Docker để volume ở đâu (" + describe(err) + ")"})
	} else {
		paths = []string{data, in.dir}
	}
	var disks []disk
	for _, path := range paths {
		free, total, err := in.machine.Disk(path)
		if err != nil || total == 0 {
			found = append(found, Finding{Check: CheckDisk, Level: Yellow, Detail: "không đo được ổ chứa " + path})
			continue
		}
		i := slices.IndexFunc(disks, func(d disk) bool { return d.total == total })
		if i < 0 {
			disks = append(disks, disk{free: free, total: total, paths: []string{path}})
			continue
		}
		disks[i].free, disks[i].paths = min(disks[i].free, free), append(disks[i].paths, path)
	}
	for _, d := range disks {
		percent := d.free * 100 / d.total
		f := Finding{Check: CheckDisk, Detail: fmt.Sprintf("còn trống %s trên %s (%d%%) ở %s", size(d.free), size(d.total), percent, strings.Join(d.paths, ", "))}
		switch {
		case percent < diskRedPercent:
			f.Level = Red
		case percent < diskYellowPercent:
			f.Level = Yellow
		}
		if f.Level != Green {
			f.Hint = "xem cái gì đang chiếm: docker system df; giảm hạn giữ log: siemctl -dir " + in.dir + " retention show, rồi retention set <lớp> <số ngày>"
		}
		found = append(found, f)
	}
	return found
}

// examineContainers xem container của từng service phải chạy: ba kho, siem-go, và Vector hay loggen khi profile bật.
func (in *Installer) examineContainers(ctx context.Context) []Finding {
	list, err := in.docker.Containers(ctx, in.set.project)
	if err != nil {
		return []Finding{{Check: CheckContainers, Level: Red, Detail: "không hỏi được Docker (" + describe(err) + ")", Hint: "docker info"}}
	}
	now := time.Now()
	var found []Finding
	for _, service := range append([]string{serviceKafka, serviceClickHouse, servicePostgres}, in.set.appServices()...) {
		f := Finding{Check: CheckContainers, Level: Red, Detail: service + ": không có container", Hint: "siemctl compose -dir " + in.dir + " up -d"}
		for _, c := range list {
			if c.Service != service {
				continue
			}
			level, state := containerState(c, now)
			f = Finding{Check: CheckContainers, Level: level, Detail: service + ": " + state}
			if level != Green {
				f.Hint = in.logsHint(service)
			}
		}
		found = append(found, f)
	}
	return found
}

// containerState đổi trạng thái Docker của một container ra mức và câu.
func containerState(c Container, now time.Time) (Level, string) {
	switch {
	case c.State != "running":
		return Red, "không chạy (" + c.State + ")"
	case c.Health == "unhealthy":
		return Red, "không khoẻ"
	case c.Health == "starting":
		return Yellow, "đang khởi động, chưa khoẻ"
	case c.Restarts >= manyRestarts && now.Sub(c.StartedAt) < recentRestart:
		return Yellow, fmt.Sprintf("tự khởi động lại %d lần, lần cuối %s trước", c.Restarts, now.Sub(c.StartedAt).Truncate(time.Minute))
	}
	return Green, "chạy"
}

// examineInside chạy nửa còn lại trong một container của bản cài và đọc JSON của nó. Không chạy được thì một dòng đỏ
// nói rõ những gì chưa được khám, để không ai đọc sự vắng mặt thành "ổn".
func (in *Installer) examineInside(ctx context.Context) []Finding {
	var out bytes.Buffer
	err := in.runCompose(ctx, ownStack(in.env, in.dir, in.set, "stack"), stackCall{stdout: &out, stderr: io.Discard},
		"--progress", "quiet", "run", "--rm", "-T", "--no-deps", "siemctl", "doctor", "-inside", "-json", "-config", "/etc/siem-go/siem.yaml")
	var found []Finding
	if err == nil {
		err = json.Unmarshal(out.Bytes(), &found)
	}
	if err == nil && len(found) > 0 {
		for i := range found {
			found[i].Hint = strings.ReplaceAll(found[i].Hint, DirPlaceholder, in.dir)
		}
		return found
	}
	why := "không trả kết quả nào"
	switch {
	case ctx.Err() != nil:
		why = "quá hạn"
	case err != nil:
		why = describe(err)
	}
	return []Finding{{
		Check: CheckInside, Level: Red,
		Detail: "không chạy được container khám (" + why + "): Kafka, ClickHouse, PostgreSQL, chứng chỉ, sao lưu CHƯA được khám",
		Hint:   "xem lỗi: siemctl -dir " + in.dir + " doctor -inside",
	}}
}

// examineReady hỏi /readyz ở cổng quản trị. Chỉ in mã, trạng thái và tên target: thân câu trả lời không in nguyên văn.
func (in *Installer) examineReady(ctx context.Context) []Finding {
	status, body, err := in.machine.HTTPGet(ctx, in.adminURL("/readyz"))
	f := Finding{Check: CheckReady, Level: Red, Hint: in.logsHint(serviceSIEM)}
	if err != nil {
		f.Detail = "siem-go không trả lời ở cổng quản trị (" + describe(err) + ")"
		return []Finding{f}
	}
	var answer struct {
		Waiting []string          `json:"waiting"`
		Paused  map[string]string `json:"paused"`
	}
	_ = json.Unmarshal(body, &answer) // thân lạ thì chỉ mất phần tên target, mã HTTP vẫn quyết định
	switch {
	case status != 200:
		f.Detail = fmt.Sprintf("siem-go trả HTTP %d", status)
		if len(answer.Waiting) > 0 {
			f.Detail += ", còn chờ: " + strings.Join(answer.Waiting, ", ")
		}
	case len(answer.Paused) > 0:
		names := make([]string, 0, len(answer.Paused))
		for name := range answer.Paused {
			names = append(names, name)
		}
		slices.Sort(names)
		f.Level, f.Detail = Yellow, "sẵn sàng, nhưng đang tự ngừng nhận việc: "+strings.Join(names, ", ")
	default:
		f.Level, f.Detail, f.Hint = Green, "sẵn sàng", ""
	}
	return []Finding{f}
}

// examineVersion so ba chỗ phải cùng một phiên bản: siemctl đang chạy, tệp installed, và image của container siem-go.
// Lần nâng cấp hay tiếp quản còn dở cũng nói ở đây.
func (in *Installer) examineVersion(ctx context.Context) []Finding {
	installed, err := readInstalled(in.dir)
	if err != nil {
		return []Finding{{Check: CheckVersion, Level: Yellow, Detail: "không đọc được tệp " + installedFile + "; chạy bằng người đã cài"}}
	}
	running := ""
	if id, err := in.docker.RunningImage(ctx, in.set.project, serviceSIEM); err == nil && id != "" {
		if v, found, err := in.docker.ImageVersion(ctx, id); err == nil && found {
			running = v
		}
	}
	f := Finding{Check: CheckVersion, Detail: fmt.Sprintf("siemctl %s, bản cài %s, đang chạy %s",
		in.opts.Version, cmp.Or(installed, "chưa xong"), cmp.Or(running, "không đọc được"))}
	if installed != in.opts.Version || running != in.opts.Version {
		f.Level = Yellow
		f.Hint = "dùng " + filepath.Join(in.dir, "bin", "siemctl") + " của bản cài, hay đưa bản cài lên: siemctl upgrade -dir " + in.dir
	}
	found := []Finding{f}
	p, err := readProgress(in.dir)
	switch {
	case err != nil:
		found = append(found, Finding{Check: CheckVersion, Level: Yellow, Detail: "tệp " + stateFile + " hỏng hay không đọc được"})
	case p.Step.pending():
		again := "siemctl upgrade -dir " + in.dir
		if p.Operation == opAdopt {
			again = "siemctl install -dir " + in.dir + " -adopt"
		}
		found = append(found, Finding{Check: CheckVersion, Level: Yellow, Detail: "một lần " + string(p.Operation) + " còn dở ở bước " + string(p.Step), Hint: again})
	}
	return found
}

// examineLeftovers nhắc các tệp mà tiếp quản để lại: chúng giữ bí mật của bản cài cũ (T-87). Không có thì không in gì.
func (in *Installer) examineLeftovers(context.Context) []Finding {
	// Chỉ lỗi mẫu sai mới làm Glob hỏng, mà mẫu là hằng; thư mục mang ký tự của mẫu thì cùng lắm không thấy tệp nào.
	matches, _ := filepath.Glob(filepath.Join(in.dir, "*"+preAdoptSuffix))
	if len(matches) == 0 {
		return nil
	}
	return []Finding{{
		Check: CheckLeftovers, Level: Yellow,
		Detail: fmt.Sprintf("còn %d tệp *%s của lần tiếp quản, có bí mật của bản cũ", len(matches), preAdoptSuffix),
		Hint:   "khi bản mới đã chạy ổn: rm " + in.dir + "/*" + preAdoptSuffix,
	}}
}

// describe đổi một lỗi ra loại của nó. Không bao giờ trả chuỗi lỗi gốc: lỗi của lệnh Docker mang stderr, chỗ có thể
// có giá trị của biến môi trường.
func describe(err error) string {
	var exit *exec.ExitError
	var syntax *json.SyntaxError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "quá hạn"
	case errors.Is(err, context.Canceled):
		return "bị ngắt"
	case errors.As(err, &exit):
		return fmt.Sprintf("lệnh thoát mã %d", exit.ExitCode())
	case errors.As(err, &syntax):
		return "câu trả lời không đọc được"
	}
	return "lỗi"
}
