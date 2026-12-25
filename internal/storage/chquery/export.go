package chquery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp này là đường thứ hai tới ClickHouse, qua cổng HTTP, chỉ để lấy cả một tệp Parquet do chính máy chủ dựng.
// clickhouse-go trả từng khối cột, nên đi đường kia thì ta phải tự viết Parquet.

// ExportConfig là cấu hình của Exporter. URL, Username và Password bắt buộc.
type ExportConfig struct {
	URL      string // http://host:port hoặc https://host:port, không có đường dẫn
	Database string
	Username string
	Password logging.Secret
	// Dial thay cách mở kết nối TCP; nil là mặc định. Chỉ test đặt.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Exporter lấy kết quả của một câu dưới dạng tệp Parquet. An toàn khi dùng đồng thời.
type Exporter struct {
	base   *url.URL
	cfg    ExportConfig
	client *http.Client
}

// NewExporter kiểm địa chỉ và dựng client; chưa mở kết nối nào, nên kho chết thì lỗi hiện ra ở câu đầu tiên. Lỗi ở đây
// là lỗi cấu hình và không chép lại địa chỉ: người ta hay dán cả URL có mật khẩu.
func NewExporter(cfg ExportConfig) (*Exporter, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.User != nil || u.RawQuery != "" {
		return nil, errors.New("clickhouse http url: want http://host:port or https://host:port and nothing else")
	}
	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout}).DialContext
	}
	return &Exporter{base: u, cfg: cfg, client: &http.Client{
		// Không đặt Timeout: thời gian tuỳ cỡ tệp, và ctx của người gọi đã có hạn.
		Transport: &http.Transport{DialContext: dial, MaxIdleConns: 1, IdleConnTimeout: time.Minute, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // đi theo chuyển hướng là gửi mật khẩu cho một máy lạ
		},
	}}, nil
}

// dialTimeout là hạn mở kết nối HTTP, bằng hạn của đường native.
const dialTimeout = 5 * time.Second

// Close đóng các kết nối rảnh.
func (e *Exporter) Close() { e.client.CloseIdleConnections() }

// Parquet chạy một câu SELECT chưa có FORMAT, chép kết quả dạng Parquet vào w, và trả số dòng máy chủ nói nó đã gửi.
// Người gọi phải so số đó với số mình chờ. Dữ liệu chảy thẳng từ kết nối vào w, không nằm trong bộ nhớ.
//
// Máy chủ dựng xong cả kết quả rồi mới trả lời (wait_end_of_query). Không có tuỳ chọn đó thì nó trả 200 ngay từ dòng
// đầu, và câu hỏng giữa chừng là một tệp cụt trông như tệp đủ (đo ngày 25/12/2026: 12,6 MB trên 49 MB, HTTP 200).
//
// Lỗi của kho là *Error đã phân nhóm, không mang câu chữ của máy chủ (T-17). Lỗi của w được trả nguyên. Có lỗi thì w đã
// nhận một phần không dùng được.
func (e *Exporter) Parquet(ctx context.Context, sql string, p *Params, w io.Writer) (rows int64, err error) {
	q := url.Values{
		"database":          {e.cfg.Database},
		"wait_end_of_query": {"1"},
		"max_result_rows":   {"0"}, // hồ sơ của tài khoản đọc chặn 200.000 dòng; số dòng ở đây do người gọi chọn
		"output_format_parquet_compression_method": {"zstd"},
		// Dòng dài thì sắp xếp ra đĩa thay vì ăn hết trần bộ nhớ của kiểu một máy.
		"max_bytes_before_external_sort": {"536870912"},
	}
	if p != nil {
		for name, value := range p.values {
			q.Set("param_"+name, value)
		}
	}
	u := *e.base
	u.Path, u.RawQuery = "/", q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sql+" FORMAT Parquet"))
	if err != nil {
		return 0, &Error{class: errclass.Bug, text: "invalid export request"}
	}
	// Header chứ không phải URL: URL hay nằm trong log của proxy và của chính ClickHouse.
	req.Header.Set("X-ClickHouse-User", e.cfg.Username)
	req.Header.Set("X-ClickHouse-Key", e.cfg.Password.Reveal())
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, httpError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, statusError(resp)
	}
	if _, err := io.Copy(w, bodyReader{resp.Body}); err != nil {
		return 0, err
	}
	var summary struct {
		Rows string `json:"result_rows"`
	}
	if err := json.Unmarshal([]byte(resp.Header.Get("X-ClickHouse-Summary")), &summary); err != nil {
		return 0, &Error{class: errclass.Bug, text: "export answer has no readable summary"}
	}
	rows, err = strconv.ParseInt(summary.Rows, 10, 64)
	if err != nil {
		return 0, &Error{class: errclass.Bug, text: "export answer has no row count"}
	}
	return rows, nil
}

// bodyReader đổi lỗi đọc của kết nối thành *Error, để người gọi phân biệt được "kho đứt" với "đĩa đầy" sau một
// io.Copy: lỗi của bên ghi thì đi ra nguyên.
type bodyReader struct{ r io.Reader }

// Read đọc tiếp thân câu trả lời.
func (b bodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = httpError(err)
	}
	return n, err
}

// httpError phân nhóm một lỗi ở phía client. Bỏ lớp *url.Error vì nó chép cả URL, tức tên database và tham số, vào câu
// lỗi.
func httpError(err error) error {
	if u, ok := errors.AsType[*url.Error](err); ok {
		err = u.Err
	}
	return clientError(err)
}

// statusError đọc mã lỗi của ClickHouse trong header. Thân bị bỏ: nó là câu chữ của máy chủ, có thể chứa giá trị của
// dòng.
func statusError(resp *http.Response) error {
	code, err := strconv.ParseInt(resp.Header.Get("X-ClickHouse-Exception-Code"), 10, 32)
	if err != nil {
		return &Error{class: errclass.Bug, text: fmt.Sprint("the http port answered with status ", resp.StatusCode, " and no ClickHouse error code: is it a ClickHouse server?")}
	}
	return serverError(int32(code))
}

// Load nạp một tệp Parquet đọc từ r vào bảng table, và chỉ về khi ClickHouse đã ghi xong. r trả lỗi giữa chừng thì yêu cầu bị cắt và
// không dòng nào được ghi. Cột mà tệp không có thì lấy giá trị mặc định của bảng: tệp cũ nạp được vào lược đồ mới hơn.
//
// Tài khoản phải ghi được vào bảng. Chỉ bài khôi phục thử dùng, trên một kho tạm; đường ghi của sản phẩm là Inserter.
func (e *Exporter) Load(ctx context.Context, table string, r io.Reader) error {
	return e.post(ctx, url.Values{"query": {"INSERT INTO " + table + " FORMAT Parquet"}, "input_format_parquet_allow_missing_columns": {"1"}}, r)
}

// Exec chạy một câu không trả dòng nào. Client.Query không làm được việc này: driver coi một câu trả lời không có cột là mất kết nối.
func (e *Exporter) Exec(ctx context.Context, sql string) error {
	return e.post(ctx, url.Values{}, strings.NewReader(sql))
}

// post gửi body cùng các tham số q tới database đã chọn, và chờ ClickHouse làm xong.
func (e *Exporter) post(ctx context.Context, q url.Values, body io.Reader) error {
	q.Set("database", e.cfg.Database)
	u := *e.base
	u.Path, u.RawQuery = "/", q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return &Error{class: errclass.Bug, text: "invalid request"}
	}
	req.Header.Set("X-ClickHouse-User", e.cfg.Username)
	req.Header.Set("X-ClickHouse-Key", e.cfg.Password.Reveal())
	resp, err := e.client.Do(req)
	if err != nil {
		return httpError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return statusError(resp)
	}
	_, err = io.Copy(io.Discard, bodyReader{resp.Body})
	return err
}
