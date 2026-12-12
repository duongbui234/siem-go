// Lệnh loggen sinh log giả của nhiều tenant, ghi ra stdout hoặc tệp (khung LF), hoặc
// gửi syslog qua TLS có chứng chỉ client với khung octet-counting (RFC 5425) tới
// Ingest Gateway hay `openssl s_server`.
//
//	go run ./cmd/loggen -rate 20 -duration 5s
//	go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
//	go run ./cmd/loggen -tenants acme -scenarios ssh-bruteforce -seed 42 -duration 30s \
//	    -addr localhost:6514 -tls-cert deploy/lab/certs/sources/acme-web01.crt \
//	    -tls-key deploy/lab/certs/sources/acme-web01.key -tls-ca deploy/lab/certs/ca.crt
//
// Tenant trong STRUCTURED-DATA (TD-02): định dạng rfc5424 vẫn gắn
// [siem@32473 tenant="..."] vào mỗi bản ghi. Ingest Gateway KHÔNG dùng giá trị đó: tenant
// lấy từ vân tay chứng chỉ client (ADR-0003, T-01). Vì vậy khi gửi qua mạng, mỗi chứng
// chỉ chỉ nên đi với một tenant (-tenants một tên); gửi nhiều tenant qua một chứng chỉ
// thì mọi bản ghi thuộc tenant của chứng chỉ. Nợ trả ở việc 2.8.
//
// Thư mục cmd/<tên> chứa `package main` có hàm main(): mỗi thư mục là MỘT
// chương trình chạy được (binary). Logic thật nằm trong internal/, để test được
// và dùng lại được. Giống tách main.ts (bootstrap) khỏi các module trong Nest.
package main

import (
	"context"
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
	keyDest          = "dest"
)

// writeTimeoutDefault là hạn mặc định của mỗi lần ghi ra mạng. Ingest Gateway ngừng đọc
// socket khi Kafka chậm (backpressure), nên hạn phải đủ dài cho một đợt nghẽn ngắn, nhưng
// hữu hạn để máy chủ treo hẳn thì loggen báo lỗi thay vì chờ mãi.
const writeTimeoutDefault = 30 * time.Second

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
		addr          = flag.String("addr", "", `gửi syslog TLS tới "host:port" (ví dụ localhost:6514) thay vì ghi -out; cần đủ -tls-cert, -tls-key, -tls-ca`)
		tlsFiles      loggen.TLSFiles
		writeTimeout  = flag.Duration("write-timeout", writeTimeoutDefault, "hạn mỗi lần ghi ra mạng; quá hạn thì dừng với lỗi")
	)
	flag.StringVar(&tlsFiles.Cert, "tls-cert", "", "chứng chỉ client PEM (Ingest Gateway lấy tenant từ chứng chỉ này)")
	flag.StringVar(&tlsFiles.Key, "tls-key", "", "khoá riêng PEM của chứng chỉ client")
	flag.StringVar(&tlsFiles.CA, "tls-ca", "", "CA PEM để kiểm chứng chỉ máy chủ")
	flag.Parse()

	// Log của CHÍNH loggen đi ra stderr, để không lẫn với log giả trên stdout.
	// slog là thư viện log có cấu trúc chuẩn của Go (từ 1.21), tương tự pino/winston.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// Kiểm cờ đích trước mọi thứ khác: thiếu tệp TLS thì dừng trước khi đọc tệp hay mở kết nối.
	if err := checkDestFlags(*addr, *outPath, tlsFiles); err != nil {
		return err
	}
	if *writeTimeout <= 0 {
		return fmt.Errorf("-write-timeout must be > 0, got %v", *writeTimeout)
	}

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

	// sigCtx bị huỷ khi nhận SIGINT (Ctrl+C) hoặc SIGTERM (docker stop, kill).
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Mở đích trước khi chạy generator: lỗi tệp, lỗi bắt tay TLS (CA lạ) dừng trước khi sinh
	// bản ghi nào. Kết nối gắn với sigCtx, không gắn với -duration: hết giờ là kết thúc
	// bình thường và phải gửi nốt phần trong bộ đệm; còn Ctrl+C thì cắt ngay lần ghi đang chặn.
	dest := describeDest(*addr, *outPath)
	out, framing, closeOut, err := openDest(sigCtx, *addr, *outPath, tlsFiles, *writeTimeout)
	if err != nil {
		return err
	}
	if *addr != "" && len(splitList(*tenants)) > 1 {
		logger.Warn("several tenants share one client certificate; the gateway assigns all records to the certificate tenant (TD-02)",
			keyTenants, *tenants)
	}

	// ctx điều khiển generator: thêm hạn -duration, và một lớp huỷ để chính ta dừng
	// generator khi ghi lỗi (đĩa đầy, mất kết nối).
	ctx := sigCtx
	if *duration > 0 {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, *duration)
		defer cancelTimeout()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	logger.Info("loggen started",
		keyRate, *rate, keyTenants, *tenants, keyFormat, *format,
		keyScenarioEvery, every.String(), keySeed, *seed, keyDest, dest)

	// Kênh có bộ đệm 1024: generator chạy trước được một đoạn trong lúc writer
	// đang flush ra đĩa hay mạng. Đầy thì generator bị chặn lại (backpressure).
	records := make(chan loggen.Record, 1024)
	go gen.Run(ctx, records)

	st, writeErr := loggen.Stream(out, truth, enc, framing, records)
	if writeErr != nil {
		cancel()
		// Đọc cạn kênh cho tới khi Run đóng nó: chắc chắn mọi goroutine của
		// generator đã thoát trước khi ta return. `for range ch {}` lặp tới khi ch đóng.
		for range records {
		}
	}
	// Đóng đích là một phần của việc gửi: với TLS, Close chờ máy chủ xác nhận đã đọc hết,
	// nên lỗi ở đây (máy chủ từ chối chứng chỉ, mất kết nối) phải thành mã thoát khác 0.
	closeErr := closeOut()

	logStats(logger, st)
	// Lỗi ghi là nguyên nhân đầu tiên; Close sau đó thường chỉ lặp lại cùng lý do mất kết nối.
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// checkDestFlags kiểm các cờ chọn đích ghi trước khi đọc tệp hay mở kết nối: có -addr
// thì phải đủ ba tệp TLS và không dùng -out; không có -addr thì cờ TLS là cấu hình
// nhầm, báo ngay thay vì âm thầm ghi ra stdout.
func checkDestFlags(addr, out string, files loggen.TLSFiles) error {
	tlsFlags := []struct{ name, value string }{
		{"-tls-cert", files.Cert}, {"-tls-key", files.Key}, {"-tls-ca", files.CA},
	}
	if addr == "" {
		for _, f := range tlsFlags {
			if f.value != "" {
				return fmt.Errorf("%s requires -addr", f.name)
			}
		}
		return nil
	}
	if out != "-" {
		return errors.New("-addr and -out are mutually exclusive")
	}
	var missing []string
	for _, f := range tlsFlags {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("-addr requires %s", strings.Join(missing, ", "))
	}
	return nil
}

// describeDest là mô tả đích cho log khởi động.
func describeDest(addr, out string) string {
	if addr != "" {
		return "tls://" + addr
	}
	if out == "-" {
		return "stdout"
	}
	return out
}

// openDest mở đích ghi và chọn khung: mạng dùng octet-counting (RFC 5425), tệp và stdout
// dùng LF để `tail -f` và grep đọc được. Hàm đóng trả lỗi để run báo mất kết nối.
func openDest(ctx context.Context, addr, out string, files loggen.TLSFiles, writeTimeout time.Duration) (io.Writer, loggen.Framing, func() error, error) {
	if addr == "" {
		w, closeOut, err := openOutput(out)
		return w, loggen.FramingLF, closeOut, err
	}
	cfg, err := files.Load()
	if err != nil {
		return nil, 0, nil, err
	}
	conn, err := loggen.Dial(ctx, addr, cfg, writeTimeout)
	if err != nil {
		return nil, 0, nil, err
	}
	return conn, loggen.FramingOctetCounting, conn.Close, nil
}

func logStats(logger *slog.Logger, st loggen.Stats) {
	attrs := []any{"total", st.Total}
	for _, k := range sortedKeys(st.ByKind) {
		attrs = append(attrs, "kind."+string(k), st.ByKind[k])
	}
	for _, s := range sortedKeys(st.ByScenario) {
		attrs = append(attrs, "scenario."+s, st.ByScenario[s])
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
func openOutput(path string) (io.Writer, func() error, error) {
	if path == "-" {
		return os.Stdout, func() error { return nil }, nil
	}
	// O_APPEND: ghi nối đuôi, giống ứng dụng thật ghi log vào file.
	// 0o644 và đường dẫn từ cờ là cố ý: người chạy công cụ chọn nơi ghi, và collector
	// chạy dưới user khác cần đọc được file log giả.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) //nolint:gosec // G302, G304: xem trên
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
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
