package siemctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// `siemctl query` là client của REST (LLD 08 mục 3.2): nó đặt một câu tìm, hỏi lại tới khi xong rồi in trang đầu. Nó
// không cầm mật khẩu kho nào, nên câu gõ ở đây đi qua đúng chỗ kiểm quyền và kiểm toán như câu gõ trên web.

const (
	// maxPrinted là số dòng tối đa in ra một lần. Cắt lúc IN, không lúc tính: where sau stats phải được thấy mọi nhóm,
	// không chỉ 100 nhóm lớn nhất.
	maxPrinted = 100
	// pollFirst và pollMax là nhịp hỏi lại trạng thái: gấp đôi dần, để câu nhanh trả lời ngay mà câu chậm không làm api bận.
	pollFirst = 100 * time.Millisecond
	pollMax   = time.Second
	// requestTimeout là hạn của một yêu cầu REST; câu chạy lâu hơn thì chờ bằng nhiều lần hỏi, không bằng một yêu cầu.
	requestTimeout = 30 * time.Second
	// maxResponse là trần đọc một thân trả lời: một trang tối đa 16 MiB JSON, chừa rộng cho trường khác.
	maxResponse = 32 << 20
)

// queryCommand là một lệnh `siemctl query` đã phân tích xong, chưa gửi gì.
type queryCommand struct {
	base   *url.URL
	key    logging.Secret
	text   string
	config string // tệp cấu hình đã nêu, cho việc nhắc biến lạ
	// roots là CA tin được khi gọi https, từ -ca hay SIEM_API_CA_FILE; nil thì dùng CA của hệ điều hành.
	roots    *x509.CertPool
	stats    bool   // câu có phép gom: chữ "nhóm" thay cho "sự kiện" trong lời nhắc
	earliest string // RFC 3339; rỗng khi không có -from vì câu tự nêu earliest=
	latest   string // RFC 3339; rỗng khi không có -to, để api lấy "now" của nó
}

// parseQueryCommand đọc phần đứng sau `siemctl query`, biên dịch câu, tính khoảng thời gian theo now và đọc khoá từ
// env. Mọi lỗi là dùng sai, được trả trước khi mở kết nối nào; câu sai thì lỗi in lại câu với dấu ^ dưới chỗ sai.
func parseQueryCommand(args, env []string, now time.Time) (queryCommand, error) {
	flags := newFlags("siemctl query")
	rawURL := flags.String("url", "", "address of the REST API, default SIEM_API_URL, then api.listen_addr of the config")
	path := flags.String("config", "", "path to the YAML config file, for api.listen_addr")
	caFile := flags.String("ca", "", "PEM file of the CA that signed the API certificate, default SIEM_API_CA_FILE")
	from := flags.String("from", "", "start of the time range: RFC 3339, or relative like -15m")
	to := flags.String("to", "", "end of the time range, default now")
	if err := parseFlags(flags, args, len(args)); err != nil {
		return queryCommand{}, err
	}
	// Gói flag dừng ở đối số đầu tiên không phải cờ, nên cờ đứng sau câu bị coi là đối số thừa.
	switch {
	case flags.NArg() > 1 && strings.HasPrefix(flags.Arg(1), "-"):
		return queryCommand{}, fmt.Errorf("flags go before the query; %s", usage)
	case flags.NArg() != 1:
		return queryCommand{}, fmt.Errorf("query needs exactly one query argument, quoted as one string; %s", usage)
	}
	cmd := queryCommand{text: flags.Arg(0), config: *path}
	// Biên dịch ở đây để câu sai báo ngay, không cần khoá hay mạng. api biên dịch lại: nó mới là bên quyết.
	plan, err := query.Compile(cmd.text)
	if err != nil {
		return queryCommand{}, pointAt(cmd.text, err)
	}
	cmd.stats = plan.Stats != nil
	// Câu "inputlookup" đọc một bảng tra, không có giờ sự kiện, nên không đòi khoảng.
	if *from == "" && plan.Earliest == nil && plan.Input == nil {
		return queryCommand{}, fmt.Errorf("query needs -from, for example -from -15m, or earliest= in the query; %s", usage)
	}
	var start time.Time
	if *from != "" {
		if start, err = parseTime(*from, now); err != nil {
			return queryCommand{}, fmt.Errorf("invalid -from %q: %w", *from, err)
		}
		cmd.earliest = start.UTC().Format(time.RFC3339Nano)
	}
	end := now
	if *to != "" {
		if end, err = parseTime(*to, now); err != nil {
			return queryCommand{}, fmt.Errorf("invalid -to %q: %w", *to, err)
		}
		cmd.latest = end.UTC().Format(time.RFC3339Nano)
	}
	// earliest=, latest= trong câu đè lên cờ, như api sẽ làm.
	if r := plan.Range(query.TimeRange{From: start, To: end}, now); !r.From.Before(r.To) {
		return queryCommand{}, errors.New("-from must be before -to")
	}

	vars := envVars(env)
	// Khoá chỉ đọc từ môi trường, không có cờ: đối số của lệnh hiện trong ps và lịch sử shell.
	if cmd.key = logging.Secret(vars[config.EnvAPIKey]); cmd.key == "" {
		return queryCommand{}, fmt.Errorf("missing environment variables: %s (create a key with siemctl apikey create)", config.EnvAPIKey)
	}
	address := *rawURL
	if address == "" {
		address = vars[config.EnvAPIURL]
	}
	if address == "" {
		// Cùng tệp cấu hình mà api đọc, nên trên máy chạy api thì không phải nêu địa chỉ. Mặc định là 127.0.0.1:8086.
		shared, err := config.Load(env, cmd.config)
		if err != nil {
			return queryCommand{}, fmt.Errorf("invalid config: %w", err)
		}
		address = localAPI(shared.API)
	}
	if cmd.base, err = parseAPIURL(address); err != nil {
		return queryCommand{}, err
	}
	if *caFile == "" {
		*caFile = vars[config.EnvAPICAFile]
	}
	if *caFile != "" {
		if cmd.roots, err = readCA(*caFile); err != nil {
			return queryCommand{}, err
		}
	}
	return cmd, nil
}

// localAPI trả địa chỉ để gọi REST của api chạy trên chính máy này, từ cấu hình của nó. Cổng có chứng chỉ thì https.
// api nghe mọi địa chỉ (":8086", "0.0.0.0:8086") thì gọi qua localhost hay 127.0.0.1: "mọi địa chỉ" không phải địa
// chỉ để nối tới, và chứng chỉ của bản cài có hai tên đó. Địa chỉ viết sai thì trả nguyên để parseAPIURL báo lỗi.
func localAPI(c config.API) string {
	scheme := "http://"
	if c.TLSCert != "" {
		scheme = "https://"
	}
	host, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return scheme + c.ListenAddr
	}
	switch ip := net.ParseIP(host); {
	case host == "" || ip != nil && ip.IsUnspecified() && ip.To4() == nil:
		host = "localhost"
	case ip != nil && ip.IsUnspecified():
		host = "127.0.0.1"
	}
	return scheme + net.JoinHostPort(host, port)
}

// readCA đọc tệp PEM thành tập CA riêng, bắt đầu từ rỗng chứ không từ CA của hệ điều hành: đã chỉ đích danh một CA thì
// chứng chỉ do CA khác ký là sai (cùng nghĩa với archive.ca_file). Lỗi là dùng sai, báo trước khi gửi gì.
func readCA(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // G304: người gõ lệnh chọn tệp
	if err != nil {
		return nil, fmt.Errorf("read the CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("CA file %s: no PEM certificate", path)
	}
	return pool, nil
}

// parseAPIURL đọc địa chỉ REST. http chỉ được tới chính máy này: khoá đi ở dạng rõ, nên gửi nó qua mạng bằng http là
// đưa khoá cho ai nghe được dây (T-25). Máy khác thì đi qua đường hầm SSH hay https.
func parseAPIURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid API address: want http://host:port or https://host")
	}
	if host := u.Hostname(); u.Scheme == "http" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("refusing to send the API key over plain http to another machine: use https or an SSH tunnel to localhost")
	}
	return u, nil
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

// apiClient gọi REST của api bằng một khoá.
type apiClient struct {
	http *http.Client
	base *url.URL
	key  logging.Secret
}

// newAPIClient dựng client không đi qua proxy và không theo chuyển hướng: khoá chỉ được tới đúng địa chỉ đã khai. roots
// là CA tin được khi đi https; nil là CA của hệ điều hành. Kiểm chứng chỉ không bao giờ tắt được.
func newAPIClient(base *url.URL, key logging.Secret, roots *x509.CertPool) apiClient {
	transport := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	return apiClient{base: base, key: key, http: &http.Client{
		Transport: transport, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// apiProblem là một thân lỗi application/problem+json của api.
type apiProblem struct {
	Status   int    `json:"-"`
	Type     string `json:"type"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Position *int   `json:"position"`
	Hint     string `json:"hint"`
}

// Error ghép mã HTTP, tiêu đề và chi tiết. Chữ của máy chủ được thoát trước khi in.
func (p *apiProblem) Error() string {
	var msg strings.Builder
	msg.WriteString("the API answered " + strconv.Itoa(p.Status))
	for _, s := range []string{p.Title, p.Detail} {
		if s != "" {
			msg.WriteString(": " + visible(s))
		}
	}
	return msg.String()
}

// do gửi một yêu cầu tới path và giải mã thân trả lời vào out. body khác nil thì gửi dạng JSON. Mã khác want là
// *apiProblem, kể cả khi thân không phải problem+json.
func (c apiClient) do(ctx context.Context, method, path string, query url.Values, body any, want int, out any) error {
	target := c.base.JoinPath(path) //nolint:gosec // G125: path là hằng, hay hằng cộng một UUID đã qua uuid.Parse
	target.RawQuery = query.Encode()
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode the request: %w", err)
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), payload)
	if err != nil {
		return fmt.Errorf("build the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("reach the API at %s: %w", c.base.Host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("read the answer of the API: %w", err)
	}
	if resp.StatusCode != want {
		p := &apiProblem{}
		_ = json.Unmarshal(raw, p) // thân lạ thì chỉ còn mã HTTP
		p.Status = resp.StatusCode
		return p
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("read the answer of the API: %w", err)
	}
	return nil
}

// searchStatus là phần của GET /v1/searches/{id} mà CLI dùng.
type searchStatus struct {
	State    string           `json:"state"`
	Warnings []string         `json:"warnings"`
	Lookups  []query.TableUse `json:"lookups"`
	Error    *struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"error"`
}

// resultPage là phần của GET /v1/searches/{id}/results mà CLI dùng.
type resultPage struct {
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	Next    string     `json:"next_cursor"`
	Partial []string   `json:"partial"`
	Path    string     `json:"path"`
	// warnings và lookups lấy từ trạng thái của câu, không nằm trong thân trang.
	warnings []string
	lookups  []query.TableUse
}

// search đặt câu, chờ nó rời queued và running rồi trả trang đầu. Câu không thành done là lỗi. ctx huỷ thì trả ngay.
func (c apiClient) search(ctx context.Context, cmd queryCommand) (resultPage, error) {
	var created struct {
		ID string `json:"search_id"`
	}
	request := map[string]string{"query": cmd.text, "earliest": cmd.earliest, "latest": cmd.latest}
	if err := c.do(ctx, http.MethodPost, "v1/searches", nil, request, http.StatusAccepted, &created); err != nil {
		return resultPage{}, err
	}
	// Mã đi vào đường dẫn của những yêu cầu sau, nên chỉ nhận đúng dạng UUID: máy chủ lạ không lái được client đi đường khác.
	id, err := uuid.Parse(created.ID)
	if err != nil {
		return resultPage{}, errors.New("read the answer of the API: the search id is not a UUID")
	}
	path := "v1/searches/" + id.String()
	for wait := pollFirst; ; wait = min(wait*2, pollMax) {
		var status searchStatus
		if err := c.do(ctx, http.MethodGet, path, nil, nil, http.StatusOK, &status); err != nil {
			return resultPage{}, err
		}
		switch status.State {
		case "done":
			var page resultPage
			err := c.do(ctx, http.MethodGet, path+"/results", nil, nil, http.StatusOK, &page)
			page.warnings, page.lookups = status.Warnings, status.Lookups
			return page, err
		case "queued", "running":
		default:
			if status.Error != nil {
				return resultPage{}, fmt.Errorf("search %s %s: %s: %s", id.String(), visible(status.State), visible(status.Error.Code), visible(status.Error.Detail))
			}
			return resultPage{}, fmt.Errorf("search %s %s", id.String(), visible(status.State))
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return resultPage{}, fmt.Errorf("stopped waiting for search %s: %w", id.String(), ctx.Err())
		case <-t.C:
		}
	}
}

// runQuery chạy `siemctl query`: args là phần đứng sau "query". Bảng ra out, ngăn bằng tab, dòng đầu là tên cột; đường
// tính và cờ "chưa đủ" ra errOut. Câu không chạy xong thì không in bảng nào.
func runQuery(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	cmd, err := parseQueryCommand(args, env, time.Now())
	if err != nil {
		return &UsageError{Err: err}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	page, err := newAPIClient(cmd.base, cmd.key, cmd.roots).search(ctx, cmd)
	var p *apiProblem
	switch {
	case errors.As(err, &p) && p.Type == contract.ProblemInvalidQuery && p.Position != nil:
		return &UsageError{Err: pointAt(cmd.text, &query.SyntaxError{Pos: *p.Position, Msg: p.Detail, Hint: p.Hint})}
	case errors.As(err, &p) && p.Status == http.StatusBadRequest:
		return &UsageError{Err: err}
	case err != nil:
		return err
	}
	return printTable(out, errOut, page, cmd.stats)
}

// flagNotes nói mỗi cờ "chưa đủ" nghĩa là gì và làm gì tiếp.
var flagNotes = map[string]string{
	query.FlagScannedRows: "chạm trần số dòng được đọc, còn sự kiện chưa xét; thu khoảng thời gian hay thêm điều kiện",
	query.FlagStoredRows:  "kết quả chạm trần số dòng được giữ; thu khoảng thời gian hay thêm điều kiện",
	query.FlagStoredBytes: "kết quả chạm trần dung lượng được giữ; thu khoảng thời gian hay thêm điều kiện",
	query.FlagGroups:      "quá nhiều nhóm, chỉ giữ các nhóm có khoá nhỏ nhất (không phải lớn nhất: dùng top); thêm điều kiện để bớt",
	query.FlagValues:      "values chỉ giữ 100 giá trị nhỏ nhất của mỗi nhóm; dùng stats count by để xem đủ",
	query.FlagSort:        "sort giữ 10.000 dòng đầu; nêu số dòng cần (sort 100 …) hay thêm điều kiện",

	query.FlagStringLength: "một hàm sinh ra chữ dài quá 8 KiB nên đã cắt; rút ngắn chữ đầu vào bằng substr()",
}

// printTable in tối đa maxPrinted dòng của trang đầu ra out, mọi ô đã thoát, và nói với errOut phép tính chạy ở đâu
// cùng những gì chưa hiện.
func printTable(out, errOut io.Writer, page resultPage, stats bool) error {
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
	printRow(page.Columns)
	for _, row := range page.Rows[:min(len(page.Rows), maxPrinted)] {
		printRow(row)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write results: %w", err)
	}

	for _, warning := range page.warnings {
		_, _ = fmt.Fprintf(errOut, "nhắc: %s\n", visible(warning))
	}
	_, _ = fmt.Fprintf(errOut, "đường tính: %s\n", visible(page.Path))
	for _, u := range page.lookups {
		_, _ = fmt.Fprintf(errOut, "bảng tra: %s bản %d\n", visible(u.Table), u.Version)
	}
	for _, flag := range page.Partial {
		note, ok := flagNotes[flag]
		if !ok {
			note = visible(flag)
		}
		_, _ = fmt.Fprintf(errOut, "chưa đủ: %s\n", note)
	}
	what := "sự kiện"
	if stats {
		what = "nhóm"
	}
	switch {
	case page.Next != "":
		_, _ = fmt.Fprintf(errOut, "chưa đủ: chỉ in %d %s đầu; thêm where hay điều kiện để bớt\n", maxPrinted, what)
	case len(page.Rows) > maxPrinted:
		_, _ = fmt.Fprintf(errOut, "chưa đủ: chỉ in %d trong %d %s; thêm where hay điều kiện để bớt\n", maxPrinted, len(page.Rows), what)
	}
	return nil
}
