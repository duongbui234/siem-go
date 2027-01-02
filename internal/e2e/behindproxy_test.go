//go:build integration

package e2e_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: TOTP của RFC 6238 dùng HMAC-SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: trình duyệt → một proxy ngược nhỏ đóng vai máy cân bằng tải → target api thật trên kho của lab. Mỗi trình duyệt
// nối từ một địa chỉ loopback riêng (127.0.0.2, 127.0.0.3…), nên proxy và api thấy chúng là những máy khác nhau mà không
// cần container. Phần qua HAProxy thật nằm ở lab nhiều bản (LLD 15).

// operatorPassword là mật khẩu mà newInstall đặt cho truc-1.
const operatorPassword = "mat khau du dai cho bai" //nolint:gosec // G101: mật khẩu bịa của bài thử

// balancer là máy cân bằng tải của bài: HTTPS ở cả hai chặng, giữ nguyên Host, và mỗi yêu cầu sang bản api kế tiếp.
type balancer struct {
	url  string
	ca   *x509.CertPool // CA của chính balancer, cho trình duyệt
	next atomic.Int64   // bản nhận yêu cầu kế tiếp; bài đặt được khi cần đúng một bản
}

// behindBalancer dựng balancer trước các bản api đã chạy. Nó NỐI THÊM địa chỉ người gửi vào X-Forwarded-For thay vì ghi
// đè như HAProxy của LLD 15: cấu hình lỏng nhất mà siem-go vẫn phải đọc đúng (T-30).
func (in *install) behindBalancer(t *testing.T, nodes ...*running) *balancer {
	t.Helper()
	caPEM, err := os.ReadFile(in.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	back := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(back.CloseIdleConnections)

	lb := &balancer{ca: x509.NewCertPool()}
	srv := httptest.NewTLSServer(&httputil.ReverseProxy{
		Transport: back,
		Rewrite: func(pr *httputil.ProxyRequest) {
			i := lb.next.Load()
			lb.next.Store((i + 1) % int64(len(nodes)))
			pr.SetURL(&url.URL{Scheme: "https", Host: nodes[i].api})
			pr.Out.Host = pr.In.Host
			pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
			pr.SetXForwarded()
		},
	})
	t.Cleanup(srv.Close)
	lb.url = srv.URL
	lb.ca.AddCert(srv.Certificate())
	return lb
}

// visitor là một trình duyệt tối thiểu đứng ở một địa chỉ riêng: giữ cookie, không tự theo chuyển hướng.
type visitor struct {
	t      *testing.T
	base   string
	client *http.Client
}

// visitorAt mở một trình duyệt mới, nối tới balancer từ địa chỉ loopback addr.
func (lb *balancer) visitorAt(t *testing.T, addr string) visitor {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(addr)}}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{RootCAs: lb.ca, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return visitor{t: t, base: lb.url, client: &http.Client{
		Jar: jar, Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// send gửi một yêu cầu tới path và trả phản hồi chưa đọc thân; form khác nil là POST. Yêu cầu nào cũng mang một
// X-Forwarded-For bịa, và form mang Origin như trình duyệt thật, nên bài đỏ nếu lời khai của client được tin hay Host bị
// đổi trên đường đi.
func (b visitor) send(ctx context.Context, path string, form url.Values) *http.Response {
	b.t.Helper()
	method, body := http.MethodGet, io.Reader(http.NoBody)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.base)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

// do gửi một yêu cầu rồi trả mã, nơi được chuyển tới và thân.
func (b visitor) do(path string, form url.Values) (status int, location, page string) {
	b.t.Helper()
	resp := b.send(b.t.Context(), path, form)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatalf("đọc thân %s: %v", path, err)
	}
	return resp.StatusCode, resp.Header.Get("Location"), string(raw)
}

// post gửi form, đòi được chuyển hướng, và trả nơi tới.
func (b visitor) post(path string, form url.Values) string {
	b.t.Helper()
	status, location, page := b.do(path, form)
	if status != http.StatusSeeOther {
		b.t.Fatalf("POST %s = %d %s", path, status, page)
	}
	return location
}

// json đọc một đường REST bằng phiên của trình duyệt vào out.
func (b visitor) json(path string, out any) {
	b.t.Helper()
	status, _, body := b.do(path, nil)
	if status != http.StatusOK {
		b.t.Fatalf("GET %s = %d %s", path, status, body)
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		b.t.Fatalf("GET %s: %v", path, err)
	}
}

// loginForm là form đăng nhập của login.
func loginForm(login, password string) url.Values {
	return url.Values{"login": {login}, "password": {password}}
}

// loginAddresses trả các địa chỉ khác nhau mà kiểm toán ghi cho những lần đăng nhập có kết cục result, đã sắp.
func loginAddresses(t *testing.T, db *pgxpool.Pool, result string) []string {
	t.Helper()
	rows, err := db.Query(t.Context(), `SELECT DISTINCT host(client_ip) FROM siem.audit_log
		WHERE action = 'auth.login' AND result = $1 ORDER BY 1`, result)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// openAPI cho target api của bản cài chạy HTTPS bằng chứng chỉ máy chủ của bài, và khai proxies ở api.trusted_proxies.
// Gọi lại được: dòng sau thắng dòng trước, cho tiến trình khởi động sau đó.
func (in *install) openAPI(t *testing.T, proxies string) {
	t.Helper()
	server := in.pki.Server(t)
	in.env = append(slices.Clone(in.env), "SIEM_API_TLS_CERT="+server.CertFile, "SIEM_API_TLS_KEY="+server.KeyFile,
		"SIEM_API_TRUSTED_PROXIES="+proxies)
}

// TestLogin_LimiterSeesClientBehindProxy_T30: hai người sau cùng một máy cân bằng tải. Người ở 127.0.0.2 gõ sai tới khi
// bị bắt chờ; người ở 127.0.0.3 vẫn đăng nhập được ngay, và kiểm toán ghi đúng địa chỉ của từng người, không phải của
// proxy (127.0.0.1) hay địa chỉ client tự khai (9.9.9.9).
//
// Nửa sau chạy một api không khai proxy trên cùng bản cài: mọi người mang chung địa chỉ của proxy nên người thứ hai phải
// chờ. Đó là hành vi cũ, giữ nguyên khi khoá để trống, và cho thấy nửa đầu xanh đúng vì khoá.
func TestLogin_LimiterSeesClientBehindProxy_T30(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	db, err := pgxpool.New(t.Context(), in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	// guess gõ sai từ b tới khi bị bắt chờ. Mỗi lần một tên khác, để chỉ số đếm theo địa chỉ chạm trần. Từ lần thứ 21 mỗi
	// lần chỉ phải chờ vài giây, nên trên máy chậm có thể lọt thêm vài lần trước khi thấy 429.
	guess := func(b visitor) {
		t.Helper()
		for i := range 30 {
			status, _, page := b.do("/login", loginForm("nguoi-la-"+strconv.Itoa(i), "mot cau sai nhung du dai"))
			switch {
			case status == http.StatusTooManyRequests && i >= 20:
				return
			case status != http.StatusUnauthorized:
				t.Fatalf("lần sai thứ %d = %d %s", i+1, status, page)
			}
		}
		t.Fatal("30 lần sai mà chưa bị bắt chờ")
	}

	in.openAPI(t, "127.0.0.1")
	lb := in.behindBalancer(t, in.startTarget(t, "api"))
	guess(lb.visitorAt(t, "127.0.0.2"))
	if status, to, page := lb.visitorAt(t, "127.0.0.3").do("/login", loginForm("truc-1", operatorPassword)); status != http.StatusSeeOther {
		t.Errorf("người kia đăng nhập = %d %q %s, muốn 303", status, to, page)
	}
	if got := loginAddresses(t, db, "ok"); !slices.Equal(got, []string{"127.0.0.3"}) {
		t.Errorf("kiểm toán của lần đăng nhập đúng ghi %q, muốn 127.0.0.3", got)
	}
	if got := loginAddresses(t, db, "denied"); !slices.Equal(got, []string{"127.0.0.2"}) {
		t.Errorf("kiểm toán của các lần sai ghi %q, muốn 127.0.0.2", got)
	}

	in.openAPI(t, "")
	lb = in.behindBalancer(t, in.startTarget(t, "api"))
	guess(lb.visitorAt(t, "127.0.0.2"))
	if status, _, _ := lb.visitorAt(t, "127.0.0.3").do("/login", loginForm("truc-1", operatorPassword)); status != http.StatusTooManyRequests {
		t.Errorf("không khai proxy, người kia đăng nhập = %d, muốn 429 như trước khi có khoá này", status)
	}
	if got := loginAddresses(t, db, "denied"); !slices.Equal(got, []string{"127.0.0.1", "127.0.0.2"}) {
		t.Errorf("không khai proxy, kiểm toán ghi %q, muốn có thêm địa chỉ của kết nối", got)
	}
}

// totpPage đọc khoá và ô niêm của trang đăng ký mã hai lớp.
var totpPage = struct{ key, sealed *regexp.Regexp }{
	regexp.MustCompile(`<code>([A-Z2-7 ]{32,})</code>`), regexp.MustCompile(`name="sealed" value="([^"]+)"`),
}

// totpCode là mã sáu số mà ứng dụng cầm khoá base32 hiện ra lúc at (RFC 6238).
func totpCode(t *testing.T, key string, at time.Time) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(key, " ", ""))
	if err != nil {
		t.Fatalf("khoá trên trang không phải base32: %v", err)
	}
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0x0f:])&0x7fffffff%1_000_000)
}

// TestE2E_AnyAPIInstance: hai api trên cùng kho, và mỗi yêu cầu của trình duyệt sang bản kia. Đăng ký rồi đăng nhập hai
// bước, lật trang cảnh báo bằng con trỏ, đặt câu tìm, lật trang kết quả, xem tiến độ và huỷ câu đang chạy đều phải được
// như khi chỉ có một bản. Tiến độ và lời huỷ được hỏi ở đúng bản KHÔNG chạy câu.
func TestE2E_AnyAPIInstance(t *testing.T) {
	t.Parallel()
	const events, pageRows = 510, 500 // hơn một trang kết quả (search.DefaultLimits)
	in := newInstall(t)
	front := in.startTarget(t, "ingest")
	in.startTarget(t, "normalizer")
	in.startTarget(t, "event-sink")
	front.send(t, 0, events)
	front.waitStored(t, events)
	in.raiseAlerts(t, 2)

	in.openAPI(t, "127.0.0.1")
	store := testkit.NewDialer(t) // kho sự kiện của hai api: dừng nó thì câu tìm chạy mãi
	nodes := []*running{
		in.startTarget(t, "api", app.WithClickHouseDial(store.Dial)),
		in.startTarget(t, "api", app.WithClickHouseDial(store.Dial)),
	}
	lb := in.behindBalancer(t, nodes...)
	b := lb.visitorAt(t, "127.0.0.2")

	// Đăng nhập: mỗi dòng là một yêu cầu, xen kẽ hai bản.
	b.post("/login", loginForm("truc-1", operatorPassword))
	_, _, page := b.do("/me/totp", nil)
	key, sealed := totpPage.key.FindStringSubmatch(page), totpPage.sealed.FindStringSubmatch(page)
	if key == nil || sealed == nil {
		t.Fatalf("trang đăng ký mã hai lớp: %s", page)
	}
	enrol := url.Values{"sealed": {sealed[1]}, "current": {operatorPassword}, "code": {totpCode(t, key[1], time.Now())}}
	if status, _, page := b.do("/me/totp", enrol); status != http.StatusOK {
		t.Fatalf("đăng ký mã hai lớp = %d %s", status, page)
	}
	b.post("/logout", url.Values{})
	if to := b.post("/login", loginForm("truc-1", operatorPassword)); to != "/login/code" {
		t.Fatalf("đăng nhập chuyển tới %q, muốn trang hỏi mã", to)
	}
	// Mã của bước kế: bước đang chạy đã dùng lúc đăng ký, và điều đó nằm ở PostgreSQL nên bản kia cũng biết.
	b.post("/login/code", url.Values{"code": {totpCode(t, key[1], time.Now().Add(30*time.Second))}})

	// Con trỏ do bản này ký, bản kia đọc.
	var first, second struct {
		Alerts []struct {
			ID string `json:"alert_id"`
		} `json:"alerts"`
		Next string `json:"next_cursor"`
	}
	b.json("/v1/alerts?limit=1", &first)
	b.json("/v1/alerts?limit=1&cursor="+url.QueryEscape(first.Next), &second)
	if len(first.Alerts) != 1 || len(second.Alerts) != 1 || first.Alerts[0].ID == second.Alerts[0].ID {
		t.Errorf("hai trang cảnh báo: %+v rồi %+v, muốn hai cảnh báo khác nhau", first, second)
	}

	// Câu chạy xong: kết quả lật trang được ở cả hai bản.
	form := url.Values{"q": {"*"}, "range": {"1h"}}
	id := strings.TrimPrefix(b.post("/search", form), "/search/")
	b.waitSearch(id, "done")
	var rows, rest struct {
		Rows [][]string `json:"rows"`
		Next string     `json:"next_cursor"`
	}
	b.json("/v1/searches/"+id+"/results", &rows)
	b.json("/v1/searches/"+id+"/results?cursor="+url.QueryEscape(rows.Next), &rest)
	if len(rows.Rows) != pageRows || len(rest.Rows) != events-pageRows {
		t.Errorf("hai trang kết quả có %d và %d dòng, muốn %d và %d", len(rows.Rows), len(rest.Rows), pageRows, events-pageRows)
	}

	// Câu đang chạy: kho đứng, nên câu còn chạy tới khi bị huỷ.
	store.Stall()
	id = strings.TrimPrefix(b.post("/search", form), "/search/")
	other := int64(1 - runnerOf(t, nodes))
	lb.next.Store(other)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream := b.send(ctx, "/v1/searches/"+id+"/events", nil)
	defer func() { _ = stream.Body.Close() }()
	progress := bufio.NewScanner(stream.Body)
	waitProgress(t, progress, `"state":"running"`)
	lb.next.Store(other)
	if to := b.post("/search/"+id+"/cancel", url.Values{}); to != "/search/"+id {
		t.Errorf("huỷ chuyển tới %q", to)
	}
	waitProgress(t, progress, `"state":"canceled"`)
	b.waitSearch(id, "canceled")
	store.Restore()
}

// raiseAlerts ghi n cảnh báo mới của nguồn web-01, như bộ chạy luật ghi.
func (in *install) raiseAlerts(t *testing.T, n int) {
	t.Helper()
	db, err := pgxpool.New(t.Context(), in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Now().UTC().Truncate(time.Minute)
	for i := range n {
		if _, _, err := alert.NewStore(db).Record(t.Context(), uuid.MustParse(installID), alert.Firing{
			RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh,
			RuleQuery:   "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10",
			Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: fmt.Sprintf("45.9.1.%d", i+1)}},
			WindowStart: at, WindowEnd: at.Add(5 * time.Minute),
			EventCount: 12, FirstEventTime: at, LastEventTime: at.Add(time.Minute), SourceIDs: []string{"web-01"},
		}); err != nil {
			t.Fatalf("ghi cảnh báo: %v", err)
		}
	}
}

// waitSearch hỏi trạng thái câu id, xen kẽ các bản, tới khi nó là want; tối đa 30 giây.
func (b visitor) waitSearch(id, want string) {
	b.t.Helper()
	var s struct {
		State string `json:"state"`
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if b.json("/v1/searches/"+id, &s); s.State == want {
			return
		}
	}
	b.t.Fatalf("câu tìm còn %q sau 30 giây, muốn %q", s.State, want)
}

// runnerOf chờ tới khi một trong nodes đang chạy một câu tìm và trả số thứ tự của bản đó. Bản nào nhận câu thì không
// đoán trước được: bản đặt câu được đánh thức ngay, nhưng bản kia cũng tự hỏi mỗi giây.
func runnerOf(t *testing.T, nodes []*running) int {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		for i, n := range nodes {
			if _, metrics := n.get(t, "/metrics"); strings.Contains(metrics, "\nsiem_search_running 1\n") {
				return i
			}
		}
	}
	t.Fatal("sau 20 giây chưa bản api nào chạy câu tìm")
	return 0
}

// waitProgress đọc luồng tiến độ tới dòng dữ liệu chứa want. Hạn là hạn của context mở luồng.
func waitProgress(t *testing.T, stream *bufio.Scanner, want string) {
	t.Helper()
	for stream.Scan() {
		if line := stream.Text(); strings.HasPrefix(line, "data:") && strings.Contains(line, want) {
			return
		}
	}
	t.Fatalf("luồng tiến độ kết thúc mà không có %s: %v", want, stream.Err())
}
