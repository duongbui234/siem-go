package siemctl_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(query …) trên một api giả nói đúng REST của LLD 08 mục 3.2. Nghĩa của câu trên kho thật do bài của
// storage và search giữ; ở đây chỉ kiểm việc của client.

// searchKey là khoá mà bài đưa cho siemctl, và searchID là mã câu mà api giả trả.
const (
	searchKey = "sgk_bai-thu"
	searchID  = "0199b1c2-0000-7000-8000-000000000001"
)

// fakeAPI là một api giả. states là trạng thái trả lần lượt cho mỗi lần hỏi (lần cuối lặp lại), results là thân của
// trang kết quả.
type fakeAPI struct {
	mu      sync.Mutex
	states  []string
	failure string // thân của trường error khi trạng thái là failed
	results string
	warns   string            // thân của trường warnings, rỗng khi không có
	lookups string            // thân của trường lookups, rỗng khi không có
	sent    map[string]string // thân POST gần nhất
	asked   []string          // "METHOD đường" của mọi yêu cầu có đúng khoá
}

// ServeHTTP cài http.Handler.
func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+searchKey {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"urn:siem:problem:unauthenticated","title":"Sign in or send a key"}`)
		return
	}
	f.asked = append(f.asked, r.Method+" "+r.URL.Path)
	switch {
	case r.Method == http.MethodPost:
		_ = json.NewDecoder(r.Body).Decode(&f.sent)
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"search_id":"`+searchID+`","state":"queued"}`)
	case strings.HasSuffix(r.URL.Path, "/results"):
		_, _ = io.WriteString(w, f.results)
	default:
		state := "done"
		if len(f.states) > 0 {
			state = f.states[0]
			if len(f.states) > 1 {
				f.states = f.states[1:]
			}
		}
		body := `{"state":"` + state + `"`
		if state == "failed" {
			body += `,"error":` + f.failure
		}
		if f.warns != "" {
			body += `,"warnings":` + f.warns
		}
		if f.lookups != "" {
			body += `,"lookups":` + f.lookups
		}
		_, _ = io.WriteString(w, body+"}")
	}
}

// page dựng thân một trang kết quả.
func page(t *testing.T, columns []string, rows [][]string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"columns": columns, "rows": rows, "partial": []string{}, "path": "clickhouse"}
	maps.Copy(body, extra)
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// queryAt chạy `siemctl query` với địa chỉ api là url.
func queryAt(t *testing.T, url string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := []string{"SIEM_API_URL=" + url, "SIEM_API_KEY=" + searchKey}
	err = siemctl.Run(t.Context(), append([]string{"query"}, args...), env, siemctl.Stdin{}, &out, &errOut)
	return out.String(), errOut.String(), err
}

// serve mở api giả và đóng nó khi bài xong.
func serve(t *testing.T, h http.Handler) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

// Client đặt câu bằng khoá, hỏi tới khi xong rồi in bảng ngăn bằng tab ra stdout; đường tính ra stderr, để stdout dùng
// được trong script.
func TestSiemctlQuery_Table(t *testing.T) {
	t.Parallel()
	f := &fakeAPI{
		states:  []string{"queued", "running", "done"},
		results: page(t, []string{"src_endpoint.ip", "lan"}, [][]string{{"45.9.1.2", "2"}, {"10.0.0.7", "1"}}, nil),
	}
	const q = "class_uid=3002 | stats count() as lan by src_endpoint.ip"
	stdout, stderr, err := queryAt(t, serve(t, f), "-from", "2026-12-28T09:00:00+07:00", "-to", "2026-12-28T10:00:00+07:00", q)
	if err != nil {
		t.Fatalf("query: %v\n%s", err, stderr)
	}
	if diff := cmp.Diff("src_endpoint.ip\tlan\n45.9.1.2\t2\n10.0.0.7\t1\n", stdout); diff != "" {
		t.Errorf("stdout (-muốn +được):\n%s", diff)
	}
	if stderr != "đường tính: clickhouse\n" {
		t.Errorf("stderr = %q", stderr)
	}
	want := map[string]string{"query": q, "earliest": "2026-12-28T02:00:00Z", "latest": "2026-12-28T03:00:00Z"}
	if diff := cmp.Diff(want, f.sent); diff != "" {
		t.Errorf("thân POST (-muốn +được):\n%s", diff)
	}
	status := "GET /v1/searches/" + searchID
	asked := []string{"POST /v1/searches", status, status, status, status + "/results"}
	if diff := cmp.Diff(asked, f.asked); diff != "" {
		t.Errorf("yêu cầu (-muốn +được):\n%s", diff)
	}
	// Câu nhắc của api ra stderr, đã thoát ký tự điều khiển vì nó trích chữ của máy khác.
	_, stderr, err = queryAt(t, serve(t, &fakeAPI{results: f.results, warns: `["\"*\" is literal\u001b[2J"]`}), "-from", "-15m", "*")
	if err != nil || !strings.Contains(stderr, `nhắc: "*" is literal`) || strings.Contains(stderr, "\x1b") {
		t.Errorf("câu nhắc: stderr = %q, %v", stderr, err)
	}
	// Câu tự nêu earliest= thì không cần -from, và client để trống earliest cho api.
	bare := &fakeAPI{results: f.results}
	if _, stderr, err := queryAt(t, serve(t, bare), "earliest=-1h failed password"); err != nil || bare.sent["earliest"] != "" {
		t.Errorf("earliest trong câu: %v, gửi earliest %q\n%s", err, bare.sent["earliest"], stderr)
	}
	// Không có -to thì latest để trống: api lấy "now" của nó.
	if _, _, err := queryAt(t, serve(t, &fakeAPI{results: f.results}), "-from", "-15m", "*"); err != nil {
		t.Errorf("-from tương đối: %v", err)
	}
}

// Không nêu -url hay SIEM_API_URL thì địa chỉ là api.listen_addr của cấu hình: bản cài một máy nghe ở cổng khác 8086.
func TestSiemctlQuery_AddressFromConfig(t *testing.T) {
	t.Parallel()
	f := &fakeAPI{results: page(t, []string{"user.name"}, [][]string{{"root"}}, nil)}
	listen := strings.TrimPrefix(serve(t, f), "http://")
	var out, errOut bytes.Buffer
	env := []string{"SIEM_API_LISTEN_ADDR=" + listen, "SIEM_API_KEY=" + searchKey}
	err := siemctl.Run(t.Context(), []string{"query", "-from", "-15m", "*"}, env, siemctl.Stdin{}, &out, &errOut)
	if err != nil || out.String() != "user.name\nroot\n" {
		t.Errorf("query: %v, stdout %q, stderr %q", err, out.String(), errOut.String())
	}
}

// Log do người lạ viết không điều khiển được terminal: ESC, CR, U+009B, tab và xuống dòng đều ra dạng chữ, và không tự
// tạo thêm cột hay dòng (T-42). Byte không phải UTF-8 đã thành U+FFFD ở api.
func TestSiemctlQuery_ControlChars_T42(t *testing.T) {
	t.Parallel()
	evil := "a\x1b[2J\x07b\rc\u009bd\te\nf\\x1b\u202eĐặng"
	const shown = `a\x1b[2J\ab\rc\u009bd\te\nf\\x1b\u202eĐặng`
	f := &fakeAPI{results: page(t, []string{"user.name", "raw_data"}, [][]string{{evil, evil}}, nil)}
	stdout, stderr, err := queryAt(t, serve(t, f), "-from", "-15m", "*")
	if err != nil {
		t.Fatalf("query: %v\n%s", err, stderr)
	}
	if diff := cmp.Diff("user.name\traw_data\n"+shown+"\t"+shown+"\n", stdout); diff != "" {
		t.Errorf("stdout (-muốn +được):\n%s", diff)
	}
	for _, r := range strings.ReplaceAll(strings.ReplaceAll(stdout, "\t", ""), "\n", "") {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f || r == 0x202e || r == utf8.RuneError {
			t.Errorf("stdout còn ký tự %U", r)
		}
	}
}

// Một lần in tối đa 100 dòng và nói còn gì chưa hiện, kể cả cờ của api.
func TestSiemctlQuery_Prints100(t *testing.T) {
	t.Parallel()
	rows := make([][]string, 150)
	for i := range rows {
		rows[i] = []string{"u" + strconv.Itoa(i), "1"}
	}
	for _, tt := range []struct {
		name  string
		query string
		extra map[string]any
		lines int
		want  []string
	}{
		{"một trang", "* | stats count by user.name", nil, 101, []string{"chưa đủ: chỉ in 100 trong 150 nhóm"}},
		{"còn trang sau", "*", map[string]any{"next_cursor": "c"}, 101, []string{"chưa đủ: chỉ in 100 sự kiện đầu"}},
		{
			"có cờ", "*",
			map[string]any{"partial": []string{"stored-rows", "moi"}},
			101,
			[]string{"chưa đủ: kết quả chạm trần số dòng được giữ", "chưa đủ: moi"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAPI{results: page(t, []string{"user.name", "count"}, rows, tt.extra)}
			stdout, stderr, err := queryAt(t, serve(t, f), "-from", "-15m", tt.query)
			if err != nil || strings.Count(stdout, "\n") != tt.lines {
				t.Fatalf("query: %v, %d dòng", err, strings.Count(stdout, "\n"))
			}
			for _, want := range tt.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, muốn chứa %q", stderr, want)
				}
			}
		})
	}
}

// Câu không chạy xong hay api không trả lời trọn vẹn thì lệnh thoát 1 và không in bảng nào: một bảng rỗng hay thiếu sẽ bị
// đọc thành "không có gì xảy ra" (INV-06).
func TestQuery_StoreDown_Nano12_INV06(t *testing.T) {
	t.Parallel()
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	cut := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"search_id":`)
	})
	down := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"type":"urn:siem:problem:unavailable","title":"Database unavailable"}`)
	})
	for _, tt := range []struct{ name, url, want string }{
		{"câu hỏng vì kho chết", serve(t, &fakeAPI{states: []string{"failed"}, failure: `{"code":"store-unavailable","detail":"run it again"}`}), "store-unavailable"},
		{"câu bị huỷ", serve(t, &fakeAPI{states: []string{"canceled"}}), "canceled"},
		{"api chết", dead.URL, "reach the API"},
		{"trả lời đứt giữa chừng", serve(t, cut), "read the answer"},
		{"PostgreSQL chết", serve(t, down), "503"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, _, err := queryAt(t, tt.url, "-from", "-15m", "*")
			if err == nil || siemctl.ExitCode(err) != 1 || stdout != "" || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("mã %d, lỗi %v, stdout %q; muốn mã 1, nêu %q và không in gì", siemctl.ExitCode(err), err, stdout, tt.want)
			}
		})
	}
}

// Khoá chỉ đi tới đúng địa chỉ đã khai: không gửi qua mạng bằng http, không theo chuyển hướng (T-25). api từ chối thì
// nói rõ: khoá sai là mã 1, câu sai là mã 2 kèm dấu ^.
func TestSiemctlQuery_KeyAndRefusals_T25(t *testing.T) {
	t.Parallel()
	for _, url := range []string{"http://10.0.0.9:8086", "http://siem.example:8086", "ftp://localhost", "localhost:8086", "http://u:p@localhost:8086"} {
		if _, _, err := queryAt(t, url, "-from", "-15m", "*"); err == nil || siemctl.ExitCode(err) != 2 {
			t.Errorf("%s: mã %d, %v; muốn từ chối trước khi gửi", url, siemctl.ExitCode(err), err)
		}
	}
	leaked := &fakeAPI{}
	elsewhere := serve(t, leaked)
	redirect := serve(t, http.RedirectHandler(elsewhere+"/v1/searches", http.StatusTemporaryRedirect))
	if _, _, err := queryAt(t, redirect, "-from", "-15m", "*"); err == nil || len(leaked.asked) != 0 {
		t.Errorf("theo chuyển hướng: %v, yêu cầu tới nơi khác %v", err, leaked.asked)
	}

	bad := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"type":"urn:siem:problem:invalid-query","title":"Invalid query","detail":"too new for this server","position":2,"hint":"upgrade"}`)
	}))
	_, _, err := queryAt(t, bad, "-from", "-15m", "* | stats count by user.name")
	const want = "at byte 2: too new for this server (upgrade)\n  * | stats count by user.name\n    ^"
	if err == nil || siemctl.ExitCode(err) != 2 || err.Error() != want {
		t.Errorf("câu api từ chối: mã %d,\n%v\nmuốn:\n%s", siemctl.ExitCode(err), err, want)
	}

	var out bytes.Buffer
	env := []string{"SIEM_API_URL=" + elsewhere, "SIEM_API_KEY=sgk_sai"}
	err = siemctl.Run(t.Context(), []string{"query", "-from", "-15m", "*"}, env, siemctl.Stdin{}, &out, io.Discard)
	if err == nil || siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "sgk_") || out.Len() != 0 {
		t.Errorf("khoá sai: mã %d, %v", siemctl.ExitCode(err), err)
	}
}

// serveTLS mở api giả sau chứng chỉ do pki cấp (tên localhost và 127.0.0.1) và đóng nó khi bài xong; trả địa chỉ
// host:port. Lỗi bắt tay phía server không in ra: bài cố ý làm hỏng bắt tay.
func serveTLS(t *testing.T, pki *testkit.PKI, h http.Handler) string {
	t.Helper()
	pair := pki.Server(t)
	cert, err := tls.LoadX509KeyPair(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

// TestSiemctlQuery_TLS_T25: api có chứng chỉ thì client đi https và chỉ tin CA được chỉ (SIEM_API_CA_FILE hay -ca).
// Không nêu địa chỉ mà cấu hình có api.tls_cert thì tự dùng https tới chính máy này. Khoá không bao giờ được gửi tới
// một chứng chỉ không kiểm được.
func TestSiemctlQuery_TLS_T25(t *testing.T) {
	t.Parallel()
	f := &fakeAPI{results: page(t, []string{"user.name"}, [][]string{{"root"}}, nil)}
	pki, other := testkit.NewPKI(t), testkit.NewPKI(t)
	addr := serveTLS(t, pki, f)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	// fromConfig là môi trường của một máy chỉ có cấu hình api có TLS, nghe ở listen. Tệp chứng chỉ không cần có:
	// client chỉ xét api.tls_cert được khai hay không.
	fromConfig := func(listen string) []string {
		return []string{"SIEM_API_LISTEN_ADDR=" + listen, "SIEM_API_TLS_CERT=/khong/co.crt", "SIEM_API_TLS_KEY=/khong/co.key", "SIEM_API_CA_FILE=" + pki.CAFile}
	}
	for _, tt := range []struct {
		name    string
		env     []string
		args    []string
		wantErr string // rỗng: câu chạy được
		usage   bool   // lỗi dùng sai, tức chưa gửi gì
	}{
		{name: "SIEM_API_CA_FILE", env: []string{"SIEM_API_URL=https://" + addr, "SIEM_API_CA_FILE=" + pki.CAFile}},
		{name: "-ca đè biến", env: []string{"SIEM_API_URL=https://" + addr, "SIEM_API_CA_FILE=" + other.CAFile}, args: []string{"-ca", pki.CAFile}},
		{name: "mọi địa chỉ trong cấu hình", env: fromConfig(":" + port)},
		{name: "mọi địa chỉ IPv4 trong cấu hình", env: fromConfig("0.0.0.0:" + port)},
		{name: "CA khác", env: []string{"SIEM_API_URL=https://" + addr, "SIEM_API_CA_FILE=" + other.CAFile}, wantErr: "certificate"},
		{name: "không nêu CA", env: []string{"SIEM_API_URL=https://" + addr}, wantErr: "certificate"},
		{name: "không có tệp CA", env: []string{"SIEM_API_URL=https://" + addr, "SIEM_API_CA_FILE=/khong/co.pem"}, wantErr: "/khong/co.pem", usage: true},
		{name: "tệp CA không có chứng chỉ", env: []string{"SIEM_API_URL=https://" + addr}, args: []string{"-ca", pki.Server(t).KeyFile}, wantErr: "no PEM certificate", usage: true},
	} {
		var out, errOut bytes.Buffer
		args := append(append([]string{"query", "-from", "-15m"}, tt.args...), "*")
		err := siemctl.Run(t.Context(), args, append(tt.env, "SIEM_API_KEY="+searchKey), siemctl.Stdin{}, &out, &errOut)
		switch {
		case tt.wantErr == "":
			if err != nil || out.String() != "user.name\nroot\n" {
				t.Errorf("%s: %v, stdout %q", tt.name, err, out.String())
			}
		case err == nil || !strings.Contains(err.Error(), tt.wantErr):
			t.Errorf("%s: %v, muốn lỗi nêu %q", tt.name, err, tt.wantErr)
		case tt.usage != (siemctl.ExitCode(err) == 2):
			t.Errorf("%s: mã %d, %v", tt.name, siemctl.ExitCode(err), err)
		}
	}
}

// TestQuery_Lookups: câu đọc bảng tra thì siemctl nói đã đọc bản nào; tên bảng đi qua phép thoát như mọi chữ của máy chủ.
func TestQuery_Lookups(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{results: page(t, []string{"ip"}, [][]string{{"203.0.113.5"}}, nil), lookups: `[{"table":"ip_xau","version":8}]`}
	_, stderr, err := queryAt(t, serve(t, api), "| inputlookup ip_xau")
	if err != nil || !strings.Contains(stderr, "bảng tra: ip_xau bản 8\n") {
		t.Errorf("err = %v, stderr = %q", err, stderr)
	}
}
