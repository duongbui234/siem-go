// Lệnh loggen sinh log giả của nhiều tenant và ghi ra stdout hoặc file.
//
//	go run ./cmd/loggen -rate 20 -duration 5s
//	go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
//
// Ngày 2 sẽ thêm khả năng gửi thẳng tới collector qua syslog TCP/TLS.
//
// Thư mục cmd/<tên> chứa `package main` có hàm main(): mỗi thư mục là MỘT
// chương trình chạy được (binary). Logic thật nằm trong internal/, để test được
// và dùng lại được. Giống tách main.ts (bootstrap) khỏi các module trong Nest.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/duongbui234/mini-siem/internal/loggen"
)

// Khoá log của loggen là hằng, để cùng một khoá không bị viết lệch chính tả ở hai nơi
// (sloglint no-raw-keys, quy-tac-code.md mục 4).
const (
	keyRate          = "rate"
	keyTenants       = "tenants"
	keyFormat        = "format"
	keyScenarioEvery = "scenario_every"
	keySeed          = "seed"
)

func main() {
	// Mẫu chuẩn: main() chỉ gọi run() rồi xử lý lỗi. Lý do: os.Exit thoát NGAY,
	// bỏ qua mọi defer. Dồn logic vào run() thì các defer (đóng file, flush)
	// luôn chạy xong trước khi thoát.
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "loggen:", err)
		os.Exit(1)
	}
}

func run() error {
	// Package flag đọc tham số dòng lệnh. Mỗi flag.Xxx trả về CON TRỎ; giá trị
	// chỉ có sau flag.Parse(), nên đọc bằng *rate chứ không phải rate.
	var (
		rate          = flag.Float64("rate", 50, "tổng số bản ghi nền mỗi giây (EPS)")
		tenants       = flag.String("tenants", "acme,globex", "danh sách tenant, ngăn bởi dấu phẩy")
		format        = flag.String("format", "rfc5424", "định dạng: rfc5424 | rfc3164 | raw")
		sourcesFlag   = flag.String("sources", "sshd,nginx,sysmon,firewall", "các nguồn log bật")
		scenariosFlag = flag.String("scenarios", "all", `các kịch bản tấn công ("all", "none", hoặc danh sách tên)`)
		every         = flag.Duration("scenario-every", 30*time.Second, "khoảng cách trung bình giữa hai lần tấn công mỗi tenant")
		seed          = flag.Uint64("seed", uint64(time.Now().UnixNano()), "seed ngẫu nhiên; cố định để tái lập")
		duration      = flag.Duration("duration", 0, "chạy trong bao lâu rồi tự dừng; 0 = tới khi Ctrl+C")
		outPath       = flag.String("out", "-", `file ghi log; "-" là stdout`)
		truthPath     = flag.String("truth", "", "file JSONL ghi lại bản ghi tấn công (ground truth); rỗng = không ghi")
	)
	flag.Parse()

	// Log của CHÍNH loggen đi ra stderr, để không lẫn với log giả trên stdout.
	// slog là thư viện log có cấu trúc chuẩn của Go (từ 1.21), tương tự pino/winston.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	enc, err := loggen.NewEncoder(*format)
	if err != nil {
		return err
	}
	sources, err := selectSources(*sourcesFlag)
	if err != nil {
		return err
	}
	scenarios, err := selectScenarios(*scenariosFlag)
	if err != nil {
		return err
	}
	if len(scenarios) == 0 {
		*every = 0
	}

	gen, err := loggen.New(loggen.Config{
		Tenants:       splitList(*tenants),
		Rate:          *rate,
		Sources:       sources,
		Scenarios:     scenarios,
		ScenarioEvery: *every,
		Seed:          *seed,
	})
	if err != nil {
		return err
	}

	// ctx bị huỷ khi nhận SIGINT (Ctrl+C) hoặc SIGTERM (docker stop, kill).
	// Đây là nền của GRACEFUL SHUTDOWN: dừng nhận việc mới, làm nốt việc dở, rồi thoát.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, *duration)
		defer cancelTimeout()
	}
	// Thêm một lớp huỷ để chính ta dừng generator khi ghi lỗi (đĩa đầy...).
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	out, closeOut, err := openOutput(*outPath)
	if err != nil {
		return err
	}
	defer closeOut()

	var truth io.Writer
	if *truthPath != "" {
		f, err := os.Create(*truthPath)
		if err != nil {
			return err
		}
		// Tệp sự thật chỉ để đối chiếu sau; lỗi khi đóng không đổi log đã sinh.
		defer func() { _ = f.Close() }()
		truth = f
	}

	logger.Info("loggen started",
		keyRate, *rate, keyTenants, *tenants, keyFormat, *format,
		keyScenarioEvery, every.String(), keySeed, *seed)

	// Kênh có bộ đệm 1024: generator chạy trước được một đoạn trong lúc writer
	// đang flush ra đĩa. Đầy thì generator bị chặn lại (backpressure).
	records := make(chan loggen.Record, 1024)
	go gen.Run(ctx, records)

	st, writeErr := writeAll(out, truth, enc, records)
	if writeErr != nil {
		cancel()
		// Đọc cạn kênh cho tới khi Run đóng nó: chắc chắn mọi goroutine của
		// generator đã thoát trước khi ta return. `for range ch {}` lặp tới khi ch đóng.
		for range records {
		}
	}

	st.log(logger)
	return writeErr
}

// stats đếm số bản ghi theo loại nguồn và theo kịch bản.
type stats struct {
	total      int
	byKind     map[loggen.Kind]int
	byScenario map[string]int
}

// writeAll đọc từ `in` cho tới khi kênh đóng, mã hoá và ghi từng bản ghi thành
// một dòng (framing bằng '\n').
//
// `in <-chan loggen.Record` là kênh CHỈ NHẬN: writeAll không thể gửi nhầm vào.
func writeAll(w io.Writer, truth io.Writer, enc loggen.Encoder, in <-chan loggen.Record) (stats, error) {
	st := stats{byKind: map[loggen.Kind]int{}, byScenario: map[string]int{}}

	// bufio.Writer gom nhiều lần ghi nhỏ thành một lần ghi lớn (64KB): giảm số
	// syscall đi hàng nghìn lần. Đổi lại dữ liệu nằm trong RAM cho tới khi
	// buffer đầy, nên ta flush định kỳ để `tail -f` vẫn thấy log chảy đều.
	bw := bufio.NewWriterSize(w, 64<<10)
	flush := time.NewTicker(200 * time.Millisecond)
	defer flush.Stop()

	var tw *json.Encoder
	if truth != nil {
		tw = json.NewEncoder(truth)
	}

	buf := make([]byte, 0, 4096) // tái sử dụng cho MỌI bản ghi, xem chú thích ở Encoder
	// Ví dụ enc là Raw, r là bản ghi nginx thường có Message = "ok", thống kê đang bằng 0.
	for {
		select {
		case r, ok := <-in: // nhận được bản ghi ⇒ ok = true
			if !ok { // Kênh đã cạn. Flush ghi phần còn trong buffer trước khi thoát.
				return st, bw.Flush()
			}
			buf = enc.Encode(buf[:0], r) // buf[:0] đặt độ dài về 0; Raw nối Message ⇒ "ok"
			buf = append(buf, '\n')      // "ok\n"
			if _, err := bw.Write(buf); err != nil {
				return st, fmt.Errorf("write log: %w", err) // %w bọc lỗi gốc, errors.Is/As vẫn thấy
			}
			st.total++            // total: 0 ⇒ 1
			st.byKind[r.Kind]++   // byKind["nginx"]: 0 ⇒ 1
			if r.Scenario != "" { // bản ghi thường ⇒ Scenario rỗng, bỏ qua ground truth
				st.byScenario[r.Scenario]++
				if tw != nil {
					if err := tw.Encode(truthLine{Time: r.Time, Tenant: r.Tenant, Host: r.Host, Kind: r.Kind, Scenario: r.Scenario}); err != nil {
						return st, fmt.Errorf("write ground truth: %w", err)
					}
				}
			}
		case <-flush.C:
			if err := bw.Flush(); err != nil {
				return st, fmt.Errorf("flush log: %w", err)
			}
		}
	}
}

// truthLine là một dòng trong file ground truth.
type truthLine struct {
	Time     time.Time   `json:"time"`
	Tenant   string      `json:"tenant"`
	Host     string      `json:"host"`
	Kind     loggen.Kind `json:"kind"`
	Scenario string      `json:"scenario"`
}

func (st stats) log(logger *slog.Logger) {
	attrs := []any{"total", st.total}
	for _, k := range sortedKeys(st.byKind) {
		attrs = append(attrs, "kind."+string(k), st.byKind[k])
	}
	for _, s := range sortedKeys(st.byScenario) {
		attrs = append(attrs, "scenario."+s, st.byScenario[s])
	}
	logger.Info("loggen stopped", attrs...)
}

// sortedKeys trả về khoá của map theo thứ tự tăng dần. Thứ tự duyệt map trong
// Go được CỐ Ý xáo trộn mỗi lần chạy, nên muốn in ổn định thì phải tự sắp.
// `~string` nghĩa là "mọi kiểu có kiểu nền là string", gồm cả loggen.Kind.
func sortedKeys[K ~string, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// openOutput mở đích ghi. Trả về cả hàm đóng, để người gọi `defer closeOut()`
// mà không cần biết đích là stdout (không được đóng) hay file.
func openOutput(path string) (io.Writer, func(), error) {
	if path == "-" {
		return os.Stdout, func() {}, nil
	}
	// O_APPEND: ghi nối đuôi, giống ứng dụng thật ghi log vào file.
	// 0o644 và đường dẫn từ cờ là cố ý: người chạy công cụ chọn nơi ghi, và collector
	// chạy dưới user khác cần đọc được file log giả.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) //nolint:gosec // G302, G304: xem trên
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

func selectSources(list string) ([]loggen.WeightedSource, error) {
	all := loggen.DefaultSources()
	var picked []loggen.WeightedSource
	for _, name := range splitList(list) {
		found := false
		for _, ws := range all {
			if string(ws.Source.Kind()) == name {
				picked = append(picked, ws)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown source %q (choose from sshd,nginx,sysmon,firewall)", name)
		}
	}
	if len(picked) == 0 {
		return nil, errors.New("at least one source must be enabled")
	}
	return picked, nil
}

func selectScenarios(list string) ([]loggen.Scenario, error) {
	switch list {
	case "all":
		return loggen.DefaultScenarios(), nil
	case "none", "":
		return nil, nil
	}
	var picked []loggen.Scenario
	for _, name := range splitList(list) {
		s, ok := loggen.ScenarioByName(name)
		if !ok {
			return nil, fmt.Errorf("unknown scenario %q", name)
		}
		picked = append(picked, s)
	}
	return picked, nil
}

// splitList tách "a, b,,c" thành [a b c].
func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") { // ["a", " b", "", "c"]
		if p = strings.TrimSpace(p); p != "" { // " b" ⇒ "b"; "" ⇒ bỏ qua
			out = append(out, p) // ["a"] ⇒ ["a", "b"] ⇒ ["a", "b", "c"]
		}
	}
	return out
}
