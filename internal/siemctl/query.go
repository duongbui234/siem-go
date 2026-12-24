package siemctl

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// readerAccount là tài khoản ClickHouse chỉ đọc mà `siemctl query` dùng: câu của người dùng không bao
// giờ chạy bằng tài khoản ghi hay quản trị.
const readerAccount = "siem_reader"

// maxPrinted là số dòng tối đa in ra một lần. Cắt lúc IN, không lúc tính: where sau stats phải được
// thấy mọi nhóm, không chỉ 100 nhóm lớn nhất.
const maxPrinted = 100

// queryCommand là một lệnh `siemctl query` đã phân tích xong, chưa chạm kho.
type queryCommand struct {
	config string
	plan   *query.Plan
	span   query.TimeRange
}

// parseQueryCommand đọc phần đứng sau `siemctl query`, biên dịch câu và tính khoảng thời gian theo
// now. Mọi lỗi là dùng sai, được trả trước khi mở kết nối nào; câu sai thì lỗi in lại câu với dấu ^
// dưới chỗ sai.
func parseQueryCommand(args []string, now time.Time) (queryCommand, error) {
	flags := flag.NewFlagSet("siemctl query", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	path := flags.String("config", "", "path to the YAML config file")
	from := flags.String("from", "", "start of the time range: RFC 3339, or relative like -15m")
	to := flags.String("to", "", "end of the time range, default now")
	if err := flags.Parse(args); err != nil {
		return queryCommand{}, fmt.Errorf("%w; %s", err, usage)
	}
	// Gói flag dừng ở đối số đầu tiên không phải cờ, nên cờ đứng sau câu bị coi là đối số thừa.
	switch {
	case flags.NArg() > 1 && strings.HasPrefix(flags.Arg(1), "-"):
		return queryCommand{}, fmt.Errorf("flags go before the query; %s", usage)
	case flags.NArg() != 1:
		return queryCommand{}, fmt.Errorf("query needs exactly one query argument, quoted as one string; %s", usage)
	case *from == "":
		return queryCommand{}, fmt.Errorf("query needs -from, for example -from -15m; %s", usage)
	}
	cmd := queryCommand{config: *path}
	var err error
	if cmd.span.From, err = parseTime(*from, now); err != nil {
		return queryCommand{}, fmt.Errorf("invalid -from %q: %w", *from, err)
	}
	cmd.span.To = now
	if *to != "" {
		if cmd.span.To, err = parseTime(*to, now); err != nil {
			return queryCommand{}, fmt.Errorf("invalid -to %q: %w", *to, err)
		}
	}
	if !cmd.span.From.Before(cmd.span.To) {
		return queryCommand{}, errors.New("-from must be before -to")
	}
	src := flags.Arg(0)
	if cmd.plan, err = query.Compile(src); err != nil {
		return queryCommand{}, pointAt(src, err)
	}
	return cmd, nil
}

// errTimeFormat nói hai dạng giờ mà -from và -to nhận.
var errTimeFormat = errors.New("want RFC 3339 like 2026-12-25T09:00:00Z, or a time ago like -15m or -2h")

// parseTime đọc một mốc giờ: số âm kiểu -15m là lùi từ now, còn lại là RFC 3339. Số dương bị từ chối:
// đó là tương lai, gần như chắc chắn là quên dấu trừ.
func parseTime(s string, now time.Time) (time.Time, error) {
	if strings.HasPrefix(s, "-") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return time.Time{}, errTimeFormat
		}
		return now.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, errTimeFormat
	}
	return t, nil
}

// pointAt đổi lỗi cú pháp thành lỗi nhiều dòng: thông điệp, câu, và dấu ^ dưới chỗ sai. Câu in ra đã
// đổi ký tự không in được, nên cột của dấu ^ tính trên phần đã đổi, đếm theo ký tự chứ không theo
// byte (chữ tiếng Việt chiếm nhiều byte, một cột).
func pointAt(src string, err error) error {
	se, ok := errors.AsType[*query.SyntaxError](err)
	if !ok {
		return err
	}
	pos := min(max(se.Pos, 0), len(src))
	column := utf8.RuneCountInString(visible(src[:pos]))
	return fmt.Errorf("%s\n  %s\n  %s^", visible(se.Error()), visible(src), strings.Repeat(" ", column))
}

// visible đổi mọi thứ terminal có thể coi là lệnh thành chữ: ký tự mà unicode.IsPrint trả sai viết
// theo cú pháp Go (\x1b, \t, \u009b), byte không phải UTF-8 thành \xNN. Dấu \ giữ nguyên.
func visible(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteString(s[i : i+n])
		default:
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		i += n
	}
	return b.String()
}

// cell là một ô của bảng in ra: như visible, thêm dấu \ viết thành \\ để đọc lại được đâu là chữ
// "\x1b" trong log và đâu là byte ESC đã thoát. Log do người lạ viết không được điều khiển terminal
// của người trực, và không được tự tạo thêm cột hay dòng (T-42).
func cell(s string) string { return visible(strings.ReplaceAll(s, `\`, `\\`)) }

// runQuery chạy `siemctl query`: args là phần đứng sau "query". Bảng ra out, ngăn bằng tab, dòng đầu
// là tên cột; đường tính và cờ "chưa đủ" ra errOut. Kho lỗi thì không in bảng nào.
func runQuery(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	cmd, err := parseQueryCommand(args, time.Now())
	if err != nil {
		return &UsageError{Err: err}
	}
	cfg, err := loadReaderConfig(env, cmd.config)
	if err != nil {
		return &UsageError{Err: err}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	client, err := chquery.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	events := storage.NewEvents(client)
	t, err := query.Run(ctx, query.Store{Scanner: events, Aggregator: events}, cmd.plan, cmd.span, query.DefaultLimits())
	if err != nil {
		return err
	}
	return printTable(out, errOut, t, cmd.plan.Stats != nil)
}

// loadReaderConfig đọc địa chỉ ClickHouse từ cấu hình chung và mật khẩu của tài khoản đọc từ biến môi
// trường. Thiếu gì thì liệt kê hết một lần.
func loadReaderConfig(env []string, path string) (chquery.Config, error) {
	shared, err := config.Load(env, path)
	if err != nil {
		return chquery.Config{}, fmt.Errorf("invalid config: %w", err)
	}
	password := envVars(env)[passwordVar(readerAccount)]
	var missing []string
	if len(shared.ClickHouse.Addr) == 0 {
		missing = append(missing, "SIEM_CLICKHOUSE_ADDR")
	}
	if password == "" {
		missing = append(missing, passwordVar(readerAccount))
	}
	if len(missing) > 0 {
		return chquery.Config{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	return chquery.Config{
		Addr:     shared.ClickHouse.Addr,
		Database: shared.ClickHouse.Database,
		Username: readerAccount,
		Password: logging.Secret(password),
	}, nil
}

// printTable in tối đa maxPrinted dòng của t ra out, mọi ô đã thoát, và nói với errOut phép tính chạy
// ở đâu cùng những gì chưa hiện.
func printTable(out, errOut io.Writer, t query.Table, stats bool) error {
	w := bufio.NewWriter(out)
	printRow := func(row []string) {
		for i, v := range row {
			if i > 0 {
				_ = w.WriteByte('\t') // lỗi ghi được giữ lại và trả ở Flush
			}
			_, _ = w.WriteString(cell(v))
		}
		_ = w.WriteByte('\n')
	}
	printRow(t.Columns)
	for _, row := range t.Rows[:min(len(t.Rows), maxPrinted)] {
		printRow(row)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write results: %w", err)
	}

	_, _ = fmt.Fprintf(errOut, "đường tính: %s\n", t.Path)
	switch {
	case t.Partial && !stats:
		_, _ = fmt.Fprintln(errOut, "chưa đủ: còn sự kiện khớp chưa hiện; thu khoảng thời gian hay thêm điều kiện")
	case t.Partial:
		_, _ = fmt.Fprintf(errOut, "chưa đủ: chỉ giữ %d nhóm lớn nhất\n", query.DefaultLimits().Groups)
	}
	if len(t.Rows) > maxPrinted {
		_, _ = fmt.Fprintf(errOut, "chưa đủ: chỉ in %d trong %d nhóm; thêm where để bớt\n", maxPrinted, len(t.Rows))
	}
	return nil
}
