// Lệnh loggen sinh log giả của một mạng doanh nghiệp, ghi ra stdout hoặc tệp (khung LF), gửi theo
// lô tới POST /ingest của siem-go, hoặc gửi syslog qua TLS có chứng chỉ client với khung
// octet-counting (RFC 5425) tới cửa nhận của siem-go hay `openssl s_server`.
//
//	go run ./cmd/loggen -rate 20 -duration 5s
//	go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
//	go run ./cmd/loggen -scenarios ssh-bruteforce -seed 42 -duration 30s \
//	    -addr localhost:6514 -tls-cert deploy/lab/certs/sources/web-01.crt \
//	    -tls-key deploy/lab/certs/sources/web-01.key -tls-ca deploy/lab/certs/ca.crt
//	go run ./cmd/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
//	    -token-file /tmp/bastion.token -scenario-once ssh-bruteforce -truth /tmp/truth.jsonl
//
// Thêm -ledger so.jsonl để có sổ đối chiếu sau một lần mất điện: mỗi lô đã nhận 200 là một dòng nằm chắc
// trên đĩa trước khi lô kế đi (make powercut).
//
// Thêm -no-retry để biết người gửi có thấy lỗi nào không: mỗi lô đúng một yêu cầu, lỗi thì đếm chứ không gửi lại. Mã
// thoát 3 là có ít nhất một yêu cầu lỗi.
//
// Một lần chạy là một nguồn: cửa nhận lấy nguồn từ token hay vân tay chứng chỉ client (ADR-0023,
// T-01), không từ nội dung. Cần nhiều nguồn thì chạy nhiều loggen, mỗi cái một token hay chứng chỉ.
//
// Một nguồn có một parser, mà các loại log khác dạng nhau: Sysmon và sự kiện Security của Windows là XML
// trần, không header syslog, nên đi với parser windows. Gộp chúng vào một nguồn parser syslog thì các dòng
// XML vẫn được giữ nguyên nhưng là dòng đọc không được. Muốn mọi dòng đọc được thì tách bằng -sources.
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

	"github.com/duongbui234/siem-go/internal/loggen"
)

// Khoá log của loggen là hằng, để cùng một khoá không bị viết lệch chính tả ở hai nơi
// (sloglint no-raw-keys, quy-tac-code.md mục 4).
const (
	keyRate          = "rate"
	keyFormat        = "format"
	keyScenarioEvery = "scenario_every"
	keySeed          = "seed"
	keyDest          = "dest"
	keyScenario      = "scenario"
	keyStart         = "start"
)

// Mặc định của đường HTTP. 8 lô cùng lúc vì một client gửi nối đuôi chỉ được khoảng 37 lô mỗi
// giây (LLD 03 mục 3.12).
const (
	batchDefault   = 100
	clientsDefault = 8
	resendDefault  = 1
)

// writeTimeoutDefault là hạn mặc định của mỗi lần ghi ra mạng. Cửa nhận ngừng đọc
// socket khi Kafka chậm (backpressure), nên hạn phải đủ dài cho một đợt nghẽn ngắn, nhưng
// hữu hạn để máy chủ treo hẳn thì loggen báo lỗi thay vì chờ mãi.
const writeTimeoutDefault = 30 * time.Second

func main() {
	// Mẫu chuẩn: main() chỉ gọi run() rồi xử lý lỗi. Lý do: os.Exit thoát NGAY,
	// bỏ qua mọi defer. Dồn logic vào run() thì các defer (đóng file, flush)
	// luôn chạy xong trước khi thoát.
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "loggen:", err)
		os.Exit(exitCode(err))
	}
}

// errRequestsFailed là kết cục của một lượt -no-retry chạy trọn mà có yêu cầu lỗi. Tách riêng để bài drill phân biệt
// "người gửi thấy lỗi" (mã 3) với "loggen không chạy được" (mã 1).
var errRequestsFailed = errors.New("some requests failed")

// exitCode đổi lỗi của run thành mã thoát: 3 khi lượt -no-retry có yêu cầu lỗi, 1 cho mọi lỗi khác. Mã 2 để dành cho
// gói flag, nó tự thoát bằng mã đó khi gặp cờ lạ.
func exitCode(err error) int {
	if errors.Is(err, errRequestsFailed) {
		return 3
	}
	return 1
}

// run đọc cờ, dựng bên sinh và đích, rồi chuyển bản ghi từ bên này sang bên kia tới khi hết giờ,
// hết kịch bản, bị ngắt hay đích hỏng. Mọi kiểm cấu hình xong trước khi sinh bản ghi đầu tiên.
func run() error {
	// Package flag đọc tham số dòng lệnh. Mỗi flag.Xxx trả về CON TRỎ; giá trị
	// chỉ có sau flag.Parse(), nên đọc bằng *rate chứ không phải rate.
	var (
		rate          = flag.Float64("rate", 50, "tổng số bản ghi nền mỗi giây (EPS)")
		format        = flag.String("format", "rfc5424", "định dạng: rfc5424 | rfc3164 | raw")
		sourcesFlag   = flag.String("sources", "sshd,nginx,sysmon,firewall", "các nguồn log bật")
		scenariosFlag = flag.String("scenarios", "all", `các kịch bản tấn công ("all", "none", hoặc danh sách tên)`)
		every         = flag.Duration("scenario-every", 30*time.Second, "khoảng cách trung bình giữa hai lần tấn công")
		once          = flag.String("scenario-once", "", "chỉ phát đúng một kịch bản, không nhiễu nền, rồi dừng")
		onceStart     = flag.String("scenario-start", "", "giờ bắt đầu của -scenario-once, RFC 3339; rỗng = đầu phút hiện tại")
		seed          = flag.Uint64("seed", uint64(time.Now().UnixNano()), "seed ngẫu nhiên; cố định để tái lập")
		duration      = flag.Duration("duration", 0, "chạy trong bao lâu rồi tự dừng; 0 = tới khi Ctrl+C")
		outPath       = flag.String("out", "-", `file ghi log; "-" là stdout`)
		ledgerPath    = flag.String("ledger", "", "sổ mọi lô đã nhận 200, ghi chắc xuống đĩa trước khi gửi lô kế; cần -url, tệp phải chưa có")
		truthPath     = flag.String("truth", "", "file JSONL ghi lại bản ghi tấn công (ground truth); rỗng = không ghi")
		addr          = flag.String("addr", "", `gửi syslog TLS tới "host:port" (ví dụ localhost:6514) thay vì ghi -out; cần đủ -tls-cert, -tls-key, -tls-ca`)
		tlsFiles      loggen.TLSFiles
		web           loggen.HTTPConfig
		writeTimeout  = flag.Duration("write-timeout", writeTimeoutDefault, "hạn mỗi lần ghi ra mạng; syslog quá hạn thì dừng, HTTP thì thử lại")
	)
	flag.StringVar(&tlsFiles.Cert, "tls-cert", "", "chứng chỉ client PEM (cửa nhận lấy nguồn từ chứng chỉ này)")
	flag.StringVar(&tlsFiles.Key, "tls-key", "", "khoá riêng PEM của chứng chỉ client")
	flag.StringVar(&tlsFiles.CA, "tls-ca", "", "CA PEM để kiểm chứng chỉ máy chủ")
	flag.StringVar(&web.URL, "url", "", `gửi theo lô tới cửa HTTP (ví dụ https://127.0.0.1:8444/ingest) thay vì ghi -out`)
	flag.StringVar(&web.TokenFile, "token-file", "", "tệp chứa token của nguồn (bắt buộc với -url)")
	flag.StringVar(&web.CAFile, "ca-file", "", "CA PEM để kiểm chứng chỉ của cửa HTTP; rỗng = CA của hệ điều hành")
	flag.IntVar(&web.Batch, "batch", batchDefault, "số dòng tối đa của một lô HTTP")
	flag.IntVar(&web.Clients, "clients", clientsDefault, "số lô HTTP gửi cùng lúc")
	flag.IntVar(&web.Resend, "resend", resendDefault, "tổng số lần gửi mỗi lô HTTP, để thử rằng gửi lại không nhân đôi")
	flag.BoolVar(&web.NoRetry, "no-retry", false, "mỗi lô HTTP đúng một yêu cầu: lỗi thì đếm rồi sang lô kế, xong thoát mã 3 nếu có lỗi")
	flag.Parse()

	// flag.Visit chỉ đi qua cờ người dùng đã đặt: cách duy nhất phân biệt "-batch 100" với mặc định.
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	// Log của CHÍNH loggen đi ra stderr, để không lẫn với log giả trên stdout.
	// slog là thư viện log có cấu trúc chuẩn của Go (từ 1.21), tương tự pino/winston.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// Kiểm cờ trước mọi thứ khác: cấu hình sai thì dừng trước khi đọc tệp hay mở kết nối.
	if err := checkDestFlags(destFlags{
		addr: *addr, out: *outPath, tls: tlsFiles,
		url: web.URL, tokenFile: web.TokenFile, caFile: web.CAFile,
		resend: web.Resend, noRetry: web.NoRetry, set: set,
	}); err != nil {
		return err
	}
	if err := checkScenarioFlags(*once, set); err != nil {
		return err
	}
	if *writeTimeout <= 0 {
		return fmt.Errorf("-write-timeout must be > 0, got %v", *writeTimeout)
	}

	enc, err := loggen.NewEncoder(*format)
	if err != nil {
		return err
	}

	// produce là bên sinh bản ghi: một trong hai, đều đóng kênh khi xong.
	var produce func(context.Context, chan<- loggen.Record)
	var startAttrs []any
	if *once != "" {
		sc, start, err := selectOnce(*once, *onceStart, time.Now())
		if err != nil {
			return err
		}
		produce = func(ctx context.Context, out chan<- loggen.Record) { loggen.Once(ctx, sc, start, *seed, out) }
		startAttrs = []any{keyScenario, sc.Name, keyStart, start.Format(time.RFC3339)}
	} else {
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
			Rate:          *rate,
			Sources:       sources,
			Scenarios:     scenarios,
			ScenarioEvery: *every,
			Seed:          *seed,
		})
		if err != nil {
			return err
		}
		produce = gen.Run
		startAttrs = []any{keyRate, *rate, keyScenarioEvery, every.String()}
	}

	// Dựng bộ gửi HTTP trước khi tạo tệp đáp án: token hay CA sai thì không để lại tệp rỗng.
	var sender *loggen.HTTPSender
	if web.URL != "" {
		web.Timeout, web.Logger = *writeTimeout, logger
		if *ledgerPath != "" {
			f, err := loggen.CreateLedger(*ledgerPath)
			if err != nil {
				return err
			}
			// Mỗi dòng đã Sync ngay sau khi ghi, nên lỗi lúc đóng không làm mất dòng nào.
			defer func() { _ = f.Close() }()
			web.Ledger = f
		}
		if sender, err = loggen.NewHTTPSender(web); err != nil {
			return err
		}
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

	// genCtx điều khiển bên sinh: thêm hạn -duration.
	genCtx := sigCtx
	if *duration > 0 {
		var cancelTimeout context.CancelFunc
		genCtx, cancelTimeout = context.WithTimeout(genCtx, *duration)
		defer cancelTimeout()
	}

	logger.Info("loggen started", append(startAttrs,
		keyFormat, *format, keySeed, *seed, keyDest, describeDest(*addr, *outPath, web.URL))...)

	if sender != nil {
		// Với HTTP, Ctrl+C lần đầu chỉ ngừng sinh: lô đã sinh vẫn được gửi cho xong, để số dòng
		// trong tệp đáp án khớp với kho. stop() trả tín hiệu về mặc định, nên lần hai là thoát ngay.
		stopNotice := context.AfterFunc(sigCtx, func() {
			stop()
			logger.Info("stopping: sending what is left, press Ctrl+C again to quit now")
		})
		defer stopNotice()

		records, halt := startProducer(genCtx, produce)
		defer halt()
		st, err := sender.Send(context.Background(), truth, enc, records)
		logStats(logger, st.Stats, httpAttrs(st, web.NoRetry)...)
		if err == nil && st.Failed > 0 {
			return fmt.Errorf("%w: %d of %d", errRequestsFailed, st.Failed, st.Requests)
		}
		return err
	}

	// Mở đích trước khi chạy bên sinh: lỗi tệp, lỗi bắt tay TLS (CA lạ) dừng trước khi sinh
	// bản ghi nào. Kết nối gắn với sigCtx, không gắn với -duration: hết giờ là kết thúc
	// bình thường và phải gửi nốt phần trong bộ đệm; còn Ctrl+C thì cắt ngay lần ghi đang chặn.
	out, framing, closeOut, err := openDest(sigCtx, *addr, *outPath, tlsFiles, *writeTimeout)
	if err != nil {
		return err
	}
	records, halt := startProducer(genCtx, produce)
	st, writeErr := loggen.Stream(out, truth, enc, framing, records)
	halt() // ghi lỗi (đĩa đầy, mất kết nối) thì bên sinh còn đang chạy: dừng nó rồi mới đóng đích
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

// startProducer chạy bên sinh trong goroutine riêng và trả về kênh bản ghi cùng hàm halt. halt huỷ
// bên sinh rồi đọc cạn kênh tới khi nó đóng, nên khi halt trả về thì goroutine đã thoát. Gọi halt
// sau khi bên sinh đã tự xong cũng được.
func startProducer(ctx context.Context, produce func(context.Context, chan<- loggen.Record)) (<-chan loggen.Record, func()) {
	ctx, cancel := context.WithCancel(ctx)
	// Kênh có bộ đệm 1024: bên sinh chạy trước được một đoạn trong lúc đích đang ghi ra đĩa hay
	// mạng. Đầy thì bên sinh bị chặn lại (backpressure).
	records := make(chan loggen.Record, 1024)
	go produce(ctx, records)
	return records, func() {
		cancel()
		for range records {
		}
	}
}

// selectOnce đổi hai cờ -scenario-once và -scenario-start thành kịch bản và giờ bắt đầu. Không có
// giờ thì lấy đầu phút hiện tại theo UTC, để định dạng không ghi múi giờ (rfc3164) vẫn đúng giờ
// với nguồn khai múi giờ mặc định. Giờ đã chọn được ghi vào log khởi động để chạy lại được.
func selectOnce(name, start string, now time.Time) (loggen.Scenario, time.Time, error) {
	sc, ok := loggen.ScenarioByName(name)
	if !ok {
		return loggen.Scenario{}, time.Time{}, fmt.Errorf("unknown scenario %q", name)
	}
	if start == "" {
		return sc, now.UTC().Truncate(time.Minute), nil
	}
	at, err := time.Parse(time.RFC3339, start)
	if err != nil {
		return loggen.Scenario{}, time.Time{}, fmt.Errorf("-scenario-start: %w", err)
	}
	return sc, at, nil
}

// checkScenarioFlags từ chối các cờ mâu thuẫn với -scenario-once: chúng điều khiển traffic nền mà
// chế độ này không có, nên âm thầm bỏ qua là làm người chạy tưởng cờ đã có tác dụng.
func checkScenarioFlags(once string, set map[string]bool) error {
	if once == "" {
		if set["scenario-start"] {
			return errors.New("-scenario-start requires -scenario-once")
		}
		return nil
	}
	for _, name := range []string{"rate", "sources", "scenarios", "scenario-every", "duration"} {
		if set[name] {
			return fmt.Errorf("-%s cannot be used with -scenario-once", name)
		}
	}
	return nil
}

// destFlags là các cờ quyết định log đi đâu, cùng tên những cờ người dùng đã đặt.
type destFlags struct {
	addr, out string
	tls       loggen.TLSFiles
	url       string
	tokenFile string
	caFile    string
	resend    int
	noRetry   bool
	set       map[string]bool
}

// checkDestFlags kiểm các cờ chọn đích trước khi đọc tệp hay mở kết nối. Ba đích loại trừ nhau:
// -url (HTTP, cần -token-file), -addr (syslog TLS, cần đủ ba tệp TLS), còn lại là -out. Cờ của một
// đích đặt cho đích khác là cấu hình nhầm, báo ngay thay vì âm thầm bỏ qua.
func checkDestFlags(f destFlags) error {
	tlsFlags := []struct{ name, value string }{
		{"-tls-cert", f.tls.Cert}, {"-tls-key", f.tls.Key}, {"-tls-ca", f.tls.CA},
	}
	if f.url != "" {
		if f.addr != "" {
			return errors.New("-url and -addr are mutually exclusive")
		}
		if f.out != "-" {
			return errors.New("-url and -out are mutually exclusive")
		}
		for _, t := range tlsFlags {
			if t.value != "" {
				return fmt.Errorf("%s requires -addr (the HTTP door takes -ca-file)", t.name)
			}
		}
		if f.tokenFile == "" {
			return errors.New("-url requires -token-file")
		}
		if f.noRetry && f.resend > 1 {
			return errors.New("-no-retry and -resend are mutually exclusive")
		}
		return nil
	}
	if f.tokenFile != "" {
		return errors.New("-token-file requires -url")
	}
	if f.set["ledger"] {
		return errors.New("-ledger requires -url")
	}
	if f.caFile != "" {
		return errors.New("-ca-file requires -url")
	}
	for _, name := range []string{"batch", "clients", "resend", "no-retry"} {
		if f.set[name] {
			return fmt.Errorf("-%s requires -url", name)
		}
	}
	if f.addr == "" {
		for _, t := range tlsFlags {
			if t.value != "" {
				return fmt.Errorf("%s requires -addr", t.name)
			}
		}
		return nil
	}
	if f.out != "-" {
		return errors.New("-addr and -out are mutually exclusive")
	}
	var missing []string
	for _, t := range tlsFlags {
		if t.value == "" {
			missing = append(missing, t.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("-addr requires %s", strings.Join(missing, ", "))
	}
	return nil
}

// describeDest là mô tả đích cho log khởi động.
func describeDest(addr, out, url string) string {
	if url != "" {
		return url
	}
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

// httpAttrs là các số riêng của đường HTTP trong dòng tổng kết. failed chỉ có ở chế độ -no-retry, và luôn có ở đó kể cả
// khi bằng 0: bài drill đọc nó, mà "không thấy khoá" thì không phân biệt được với "quên bật cờ".
func httpAttrs(st loggen.HTTPStats, noRetry bool) []any {
	attrs := []any{"batches", st.Batches, "requests", st.Requests, "retries", st.Retries}
	if !noRetry {
		return attrs
	}
	attrs = append(attrs, "failed", st.Failed)
	for _, kind := range sortedKeys(st.FailedBy) {
		attrs = append(attrs, "failed."+kind, st.FailedBy[kind])
	}
	return attrs
}

// logStats ghi dòng tổng kết: số bản ghi đã tới đích theo loại và theo kịch bản, cùng các số riêng
// của đích ở extra (cặp khoá, giá trị).
func logStats(logger *slog.Logger, st loggen.Stats, extra ...any) {
	attrs := append([]any{"total", st.Total}, extra...)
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

// selectSources đổi danh sách tên của cờ -sources thành các nguồn kèm trọng số mặc định. Tên lạ là
// lỗi chứ không bị bỏ qua, để gõ sai không thành "chạy thiếu một nguồn".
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

// selectScenarios đổi cờ -scenarios ("all", "none" hay danh sách tên) thành các kịch bản tấn công.
// Danh sách rỗng nghĩa là chỉ có traffic nền.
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
