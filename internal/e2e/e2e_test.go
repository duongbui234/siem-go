//go:build integration

// Package e2e_test chạy nguyên chương trình trong tiến trình test: siemctl.Run áp lược đồ, app.Run
// bật mọi target, log vào qua cửa syslog TLS thật, kết quả đếm trong kho. Mỗi bản cài của một bài
// có tiền tố topic, database ClickHouse và database PostgreSQL riêng, nên các bài chạy cùng lúc.
//
// Bài ở đây canh cả đường đi: nó phải xanh trước lẫn sau mọi lần đổi hợp đồng dữ liệu.
package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/normalize"
	pinstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestE2E_SyslogToStore: log gửi qua syslog TLS tới được kho, đủ và không thừa. Hai bản cài chạy
// cùng lúc trên cùng cụm với số log khác nhau: bản nào thấy log của bản kia là đếm sai ngay.
func TestE2E_SyslogToStore(t *testing.T) {
	t.Parallel()
	for name, n := range map[string]int{"bản cài A": 100, "bản cài B": 150} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t)
			run := in.start(t)
			run.send(t, 0, n)
			run.waitStored(t, n)
		})
	}
}

// TestE2E_HTTPToStore: log gửi bằng POST /ingest với token siemctl cấp tới được kho, đủ từng dòng.
// 200 đã nghĩa là bền trong Kafka (INV-01); phần còn lại của đường là của normalizer và event-sink.
func TestE2E_HTTPToStore(t *testing.T) {
	t.Parallel()
	const n = 100
	in := newInstall(t)
	run := in.start(t)
	var body bytes.Buffer
	for i := range n {
		fmt.Fprintf(&body, "%s bastion sshd[811]: Failed password for root from 45.9.1.2 port %d ssh2\n",
			time.Now().UTC().Format(time.Stamp), 40000+i)
	}
	if got := run.post(t, "b-1", body.Bytes()); got.Batch != "b-1" || got.Accepted != n {
		t.Fatalf("POST /ingest: %+v, muốn lô b-1 nhận %d dòng", got, n)
	}
	run.waitStored(t, n)
}

// accepted là thân câu trả lời 200 của POST /ingest.
type accepted struct {
	Batch     string `json:"batch"`
	Accepted  int    `json:"accepted"`
	Truncated int    `json:"truncated"`
}

// postIngest gửi body tới POST /ingest của cửa ở addr bằng token của bản cài, qua TLS tin đúng CA của bài, và trả mã HTTP cùng
// thân đọc được. Không tự đòi 200: người gọi quyết câu trả lời nào là đúng (bài hàng đợi đầy chờ 503). Lỗi mạng thì hỏng bài
// ngay; err trả về chỉ nói thân không đọc được thành accepted.
func (in *install) postIngest(t *testing.T, addr, batch string, body []byte) (status int, got accepted, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/ingest", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+in.token)
	req.Header.Set("Idempotency-Key", batch)
	caPEM, err := os.ReadFile(in.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("POST /ingest: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	err = json.NewDecoder(resp.Body).Decode(&got)
	return resp.StatusCode, got, err
}

// post gửi body tới POST /ingest bằng token của web-01 và mã lô batch, đòi 200 rồi trả thân. Cửa HTTP
// của bản cài trong bài chạy TLS vì bài khai chứng chỉ; client chỉ tin CA của bài.
func (r *running) post(t *testing.T, batch string, body []byte) accepted {
	t.Helper()
	status, got, err := r.in.postIngest(t, r.http, batch, body)
	if err != nil || status != http.StatusOK {
		t.Fatalf("POST /ingest: %d %+v %v", status, got, err)
	}
	return got
}

// TestIngest_LongLineFlagReachesStore_INV10: dòng 400.000 byte, vào bằng POST /ingest hay bằng syslog,
// tới kho với đúng 256 KiB đầu, cờ truncated và cỡ gốc; dòng ngắn đi cùng thì cờ tắt và cỡ gốc là cỡ
// của chính nó. Nhìn một dòng trong kho là biết nó có bị cắt không (INV-10: trần có thật và thấy được).
// Bài chạy cả đường vì cờ đi qua ba tiến trình và hai hợp đồng; hỏng ở bất kỳ đoạn nào cũng ra ở đây.
func TestIngest_LongLineFlagReachesStore_INV10(t *testing.T) {
	t.Parallel()
	const size, kept = 400_000, 256 << 10
	in := newInstall(t)
	run := in.start(t)

	// Phần độn đứng sau ": " nên dòng vẫn đúng dạng sshd: bài đi qua parser như log thật.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	short := "<86>1 " + now + " web01 sshd 2211 - - Failed password for root from 45.9.1.2 port 4022 ssh2"
	long := short + ": " + strings.Repeat("A", size-len(short)-2)

	if got := run.post(t, "b-long", []byte(long+"\n"+short+"\n")); got.Accepted != 2 || got.Truncated != 1 {
		t.Fatalf("POST /ingest: %+v, muốn nhận 2 dòng, cắt 1", got)
	}
	run.sendRaw(t, []byte(long+"\n"+short+"\n"))
	run.waitStored(t, 4)

	got := run.rows(t, "SELECT concat(JSONExtractString(ocsf_json, 'metadata', 'log_name'), ' truncated=', toString(truncated), "+
		"' original_size=', toString(original_size), ' raw_data=', toString(length(raw_data))) FROM events"+sentOnly+" ORDER BY 1")
	want := []string{
		fmt.Sprintf("http truncated=0 original_size=%d raw_data=%d", len(short), len(short)),
		fmt.Sprintf("http truncated=1 original_size=%d raw_data=%d", size, kept),
		fmt.Sprintf("syslog_tls truncated=0 original_size=%d raw_data=%d", len(short), len(short)),
		fmt.Sprintf("syslog_tls truncated=1 original_size=%d raw_data=%d", size, kept),
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("các dòng trong kho (-muốn +nhận):\n%s", diff)
	}
}

// TestE2E_KafkaStalled_INV01: Kafka nghẽn 60 giây trong lúc log vẫn tới (tiêu chí thoát 5 của giai
// đoạn 0). Suốt lúc đó /healthz và /readyz trả 200, thân nói kafka "down" sau ngưỡng, và chưa log
// nào vào kho. Đường thông lại thì kho có đủ từng sự kiện. Đếm theo số event_id khác nhau, không
// theo số dòng: nghẽn lâu hơn phiên của nhóm đọc, nên một lô có thể được đọc lại thành dòng trùng.
func TestE2E_KafkaStalled_INV01(t *testing.T) {
	t.Parallel()
	const stall = 60 * time.Second
	kafka := testkit.NewDialer(t)
	in := newInstall(t)
	run := in.start(t, app.WithKafkaDial(kafka.Dial))
	// Đăng ký sau start nên chạy trước lúc tắt app: bài hỏng giữa lúc nghẽn thì app vẫn tắt được.
	t.Cleanup(kafka.Restore)

	run.send(t, 0, 50)
	run.waitStored(t, 50)

	kafka.Stall()
	sent, sawDown := 50, false
	for start, tick := time.Now(), 0; time.Since(start) < stall; tick++ {
		if tick%5 == 0 {
			run.send(t, sent, 10)
			sent += 10
		}
		if code, body := run.get(t, "/healthz"); code != http.StatusOK {
			t.Errorf("/healthz = %d %s sau %v nghẽn", code, body, time.Since(start))
		}
		code, body := run.get(t, "/readyz")
		if code != http.StatusOK {
			t.Fatalf("/readyz = %d %s sau %v nghẽn, muốn 200 suốt", code, body, time.Since(start))
		}
		sawDown = sawDown || strings.Contains(body, `"kafka":"down"`)
		time.Sleep(time.Second)
	}
	if !sawDown {
		t.Error(`/readyz chưa lần nào nói kafka "down" trong 60 giây nghẽn`)
	}
	if rows, _ := run.stored(t); rows != 50 {
		t.Fatalf("kho có %d dòng khi Kafka đang nghẽn, muốn 50: đường Kafka không bị nghẽn", rows)
	}

	kafka.Restore()
	run.waitEvents(t, sent)
}

// request gửi một yêu cầu HTTP, đòi mã want rồi trả thân.
func request(t *testing.T, client *http.Client, method, url, token, contentType, body string, want int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc thân %s %s: %v", method, url, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d %s, muốn %d", method, url, resp.StatusCode, raw, want)
	}
	return string(raw)
}

// get hỏi một đường của cổng quản trị, trả mã và thân.
func (r *running) get(t *testing.T, path string) (int, string) {
	t.Helper()
	return httpGet(t, "http://"+r.admin+path)
}

// httpGet gửi GET tới url, trả mã và thân. Hạn 5 giây: cổng quản trị không được treo theo hệ nó
// đang chờ.
func httpGet(t *testing.T, url string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc thân %s: %v", url, err)
	}
	return resp.StatusCode, strings.TrimSpace(string(body))
}

// waitEvents chờ tới khi kho có đủ want sự kiện khác nhau và hai nhóm đọc đã đọc hết, tối đa 2
// phút, rồi đòi đúng want. Số dòng được phép lớn hơn: dòng trùng cùng event_id (INV-11).
func (r *running) waitEvents(t *testing.T, want int) {
	t.Helper()
	w := uint64(want) //nolint:gosec // G115: không âm
	names := kafkax.NewNames(r.in.prefix)
	adm := testkit.Admin(t)
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		rows, unique := r.stored(t)
		if unique >= w && drained(t, adm, kafkax.Group(r.in.prefix, normalize.Group), names.IngestRaw) &&
			drained(t, adm, kafkax.Group(r.in.prefix, sink.Group), names.EventsNorm) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 2 phút: kho có %d dòng, %d sự kiện khác nhau, muốn %d", rows, unique, want)
		}
	}
	rows, unique := r.stored(t)
	if unique != w {
		t.Errorf("kho có %d sự kiện khác nhau, đã gửi %d", unique, want)
	}
	t.Logf("đã gửi %d, kho có %d sự kiện khác nhau trong %d dòng", want, unique, rows)
}

// install là một bản cài riêng của một bài: kho đã áp lược đồ, topic đã tạo, chứng chỉ và nguồn.
type install struct {
	prefix string // tiền tố topic và nhóm đọc
	chDB   string
	env    []string       // biến môi trường của siem-go
	admin  []string       // biến môi trường của siemctl: quyền quản trị PostgreSQL
	pg     logging.Secret // DSN quản trị của database của bản cài, cho bài đọc thẳng trạng thái luật
	flags  []string       // cờ thêm cho siem-go, ví dụ -config=…
	quiet  bool           // bài dựng hàng trăm tiến trình: đừng đổ log của từng cái vào kết quả
	pki    *testkit.PKI
	client testkit.Pair // chứng chỉ của nguồn web-01
	token  string       // token của nguồn web-01
	apiKey string       // khoá API của người trực "truc-1", cho REST
}

// newInstall dựng mọi thứ một bản cài cần trước khi chạy, như người cài làm: chạy siemctl migrate
// up (tạo cả topic), cấp chứng chỉ, khai nguồn web-01 cùng chứng chỉ và token của nó, rồi tạo người trực và khoá API
// cho REST, tất cả bằng siemctl. rules là thư mục luật mà migrate up gieo vào bảng; bỏ trống là luật đi kèm repo.
func newInstall(t *testing.T, rules ...string) *install {
	t.Helper()
	in := &install{prefix: testkit.Name(t, "e2e") + "-", chDB: testkit.ClickHouseDatabase(t), pki: testkit.NewPKI(t)}
	in.client = in.pki.Client(t, "web-01", time.Now().Add(24*time.Hour))

	pg, _ := testkit.PostgresDatabase(t)
	in.pg = pg
	dir := "../../content/rules"
	if len(rules) == 1 {
		dir = rules[0]
	}
	in.migrate(t, pg, dir)

	// Cửa nhận và normalizer tra nguồn trong PostgreSQL; chứng chỉ và token là danh tính của web-01
	// ở đó.
	in.admin = []string{"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal()}
	in.siemctl(t, "source", "create", "web-01", "-parser", "sshd")
	in.siemctl(t, "source", "cert", "add", "web-01", "-file", in.client.CertFile)
	in.token, _ = in.siemctl(t, "token", "create", "web-01")
	var out, errOut bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"user", "create", "truc-1", "-role", "analyst", "-password-stdin"}, in.admin,
		siemctl.Stdin{Reader: strings.NewReader("mat khau du dai cho bai\n")}, &out, &errOut); err != nil {
		t.Fatalf("siemctl user create: %v\n%s", err, errOut.String())
	}
	in.apiKey, _ = in.siemctl(t, "apikey", "create", "script-1", "-user", "truc-1",
		"-perm", "alerts.read", "-perm", "alerts.triage", "-perm", "events.search", "-expires-in", "1d")

	server := in.pki.Server(t)
	in.env = []string{
		"SIEM_INSTALL_ID=" + installID,
		"SIEM_INSTALL_PROFILE=lab",
		// Bản cài của bài không có máy cân bằng tải: không chờ 8 giây của kiểu lab mỗi lần tắt (LLD 15c mục 3.5).
		// Bài của việc tắt (shutdown_test.go) ghi đè dòng này.
		"SIEM_SHUTDOWN_DRAIN_DELAY=0s",
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + in.prefix,
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + in.chDB,
		"SIEM_SINK_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_API_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_INGEST_SYSLOG_TLS_ADDR=127.0.0.1:0",
		"SIEM_INGEST_HTTP_ADDR=127.0.0.1:0",
		"SIEM_INGEST_TLS_CERT=" + server.CertFile,
		"SIEM_INGEST_TLS_KEY=" + server.KeyFile,
		"SIEM_INGEST_CLIENT_CA=" + in.pki.CAFile,
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, pg, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_LISTEN_ADDR=127.0.0.1:0",
		// api dẫn xuất khoá ký con trỏ từ đây. Bài nào cần khoá riêng thì thêm một dòng nữa, dòng sau thắng.
		"SIEM_INSTALL_KEY=" + strings.Repeat("1ab0", 16),
		"SIEM_API_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, pg, "siem_api", testkit.PostgresServicePassword).Reveal(),
		// Tiến trình con nhận cả môi trường của shell. Shell đã chạy `make lab-env` thì có khoá này, và jobs từ chối khởi
		// động vì mục archive.* khai dở; bản cài của bài không có bản lưu.
		"SIEM_ARCHIVE_SECRET_KEY=",
	}
	// Nhóm đọc không xoá được khi còn thành viên, nên đăng ký trước start: chạy sau khi app đã tắt.
	t.Cleanup(func() {
		groups := []string{
			kafkax.Group(in.prefix, normalize.Group), kafkax.Group(in.prefix, sink.Group),
			kafkax.Group(in.prefix, match.Group), kafkax.Group(in.prefix, "alerts"),
		}
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), groups...); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	return in
}

// siemctl chạy một lệnh quản trị trên bản cài và trả phần ra chuẩn cùng phần ra lỗi, đã bỏ khoảng
// trắng hai đầu. Với `token create`, ra chuẩn là chính token, ra lỗi có mã ngắn để thu hồi.
func (in *install) siemctl(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := siemctl.Run(t.Context(), args, in.admin, siemctl.Stdin{}, &out, &errOut); err != nil {
		t.Fatalf("siemctl %v: %v\n%s", args, err, errOut.String())
	}
	return strings.TrimSpace(out.String()), strings.TrimSpace(errOut.String())
}

// installID là mã bản cài của các bài e2e. Mỗi bài có database riêng nên dùng chung được.
const installID = "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"

// migrate chạy `siemctl migrate up` lên Kafka, ClickHouse và PostgreSQL của bản cài, rồi chờ mọi
// broker biết năm topic nó tạo. Đăng ký xoá topic khi bài xong. Mật khẩu là giá trị công khai của
// lab: tài khoản thuộc cả máy chủ, mọi bài phải đặt cùng một giá trị.
func (in *install) migrate(t *testing.T, pg logging.Secret, rules string) {
	t.Helper()
	user, password := testkit.ClickHouseAdmin()
	env := []string{
		"SIEM_INSTALL_ID=" + installID,
		"SIEM_INSTALL_PROFILE=lab",
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + in.prefix,
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + in.chDB,
		"SIEM_CLICKHOUSE_ADMIN_USER=" + user,
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD=" + password.Reveal(),
		"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal(),
		"SIEM_JOBS_RULES_DIR=" + rules,
		"SIEM_PASSWORD_SIEM_APP=" + testkit.PostgresServicePassword.Reveal(),
		"SIEM_PASSWORD_SIEM_API=" + testkit.PostgresServicePassword.Reveal(),
	}
	for _, account := range []string{"WRITER", "READER", "SEARCH", "LOOKUP_SOURCE", "LOOKUP_WRITER"} {
		env = append(env, "SIEM_PASSWORD_SIEM_"+account+"="+chtest.Password.Reveal())
	}
	names := kafkax.NewNames(in.prefix)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteTopics(context.Background(),
			names.IngestRaw, names.EventsNorm, names.Alert, names.IngestRawDLQ, names.EventsNormDLQ); err != nil {
			t.Logf("xoá topic: %v", err)
		}
	})
	defer testkit.LockPostgresRoles(t)()
	var out bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"migrate", "up"}, env, siemctl.Stdin{}, &out, &out); err != nil {
		t.Fatalf("siemctl migrate up: %v\n%s", err, out.String())
	}
	for _, spec := range kafkax.Topics(names, pinstall.Lab, kafkax.Load{EPS: 5, LogBytes: 310}) {
		testkit.WaitTopic(t, spec.Name, spec.Partitions, int(spec.Replicas))
	}
}

// running là một tiến trình siem-go (app.Run trong goroutine) đang chạy trên một bản cài.
type running struct {
	in     *install
	syslog string // địa chỉ cửa syslog TLS; rỗng khi target được chạy không có ingest
	http   string // địa chỉ cửa HTTP; rỗng như syslog
	api    string // địa chỉ cổng REST và trang web; rỗng khi target được chạy không có api
	admin  string // địa chỉ cổng quản trị (/readyz, /metrics)
	search *chquery.Client
	logs   *syncBuffer // mọi dòng log của tiến trình, để bài quét bí mật
}

// start chạy mọi target của bản cài trong một app.Run, như bản cài một tiến trình.
func (in *install) start(t *testing.T, opts ...app.Option) *running {
	t.Helper()
	return in.startTarget(t, "all", opts...)
}

// startTarget chạy app.Run với -target=target trong một goroutine, chờ /readyz 200, rồi trả địa chỉ
// syslog đọc từ log, như người vận hành đọc (chỉ khi target có ingest). Lúc test xong thì huỷ ctx và
// đòi Run trả nil: tắt êm cũng là một phần bài.
func (in *install) startTarget(t *testing.T, target string, opts ...app.Option) *running {
	t.Helper()
	var lc net.ListenConfig
	admin, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	opts = append(opts, app.WithListen(func(string) (net.Listener, error) { return admin, nil }))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = app.Run(ctx, append([]string{"-target=" + target}, in.flags...), in.env, logs, opts...)
		_ = admin.Close() // để yêu cầu /readyz đang chờ không treo khi Run hỏng lúc khởi động
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if runErr != nil {
			t.Errorf("app.Run = %v, muốn nil", runErr)
		}
		if t.Failed() {
			t.Logf("log của siem-go (%s):\n%s", in.prefix, logs.String())
		}
	})
	waitReady(t, "http://"+admin.Addr().String()+"/readyz", done)

	search, err := chquery.Open(t.Context(), chtest.Config(in.chDB, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = search.Close() })
	r := &running{in: in, admin: admin.Addr().String(), search: search, logs: logs}
	if target == "all" || target == "ingest" {
		r.syslog = listenAddr(t, logs.String(), "syslog tls listening")
		r.http = listenAddr(t, logs.String(), "http ingest listening")
	}
	if target == "all" || target == "api" {
		r.api = listenAddr(t, logs.String(), "api listening")
	}
	return r
}

// waitReady thăm /readyz tới khi trả 200, tối đa 30 s; Run trả về trước thì hỏng ngay.
func waitReady(t *testing.T, url string, done <-chan struct{}) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case <-done:
			t.Fatal("app.Run trả về trước khi sẵn sàng")
		default:
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return
		}
	}
	t.Fatal("/readyz không trả 200 sau 30 s")
}

// listenAddr tìm trong log JSON của siem-go địa chỉ mà dòng msg báo đang nghe.
func listenAddr(t *testing.T, logs, msg string) string {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == msg {
			if addr, ok := rec[logging.KeyAddr].(string); ok {
				return addr
			}
		}
	}
	t.Fatalf("log không có dòng %q:\n%s", msg, logs)
	return ""
}

// send mở một kết nối TLS bằng chứng chỉ của nguồn web-01 và gửi n bản ghi sshd, đánh số từ first.
// Giờ sự kiện là giờ hiện tại: giờ cũ hơn hạn giữ 30 ngày thì kho xoá dòng ngay.
func (r *running) send(t *testing.T, first, n int) {
	t.Helper()
	var lines bytes.Buffer
	for i := first; i < first+n; i++ {
		fmt.Fprintf(&lines, "<86>1 %s web01 sshd 2211 - - Failed password for root from 45.9.1.2 port %d ssh2\n",
			time.Now().UTC().Format(time.RFC3339Nano), 40000+i)
	}
	r.sendRaw(t, lines.Bytes())
}

// sendRaw mở một kết nối syslog TLS bằng chứng chỉ của web-01, ghi nguyên data rồi đóng chiều gửi.
// Người gọi tự đóng khung: data là các bản ghi kết thúc bằng LF.
func (r *running) sendRaw(t *testing.T, data []byte) {
	t.Helper()
	caPEM, err := os.ReadFile(r.in.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	pair, err := tls.LoadX509KeyPair(r.in.client.CertFile, r.in.client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	d := tls.Dialer{Config: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", r.syslog)
	if err != nil {
		t.Fatalf("nối syslog %s: %v", r.syslog, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("gửi syslog: %v", err)
	}
	if err := conn.(*tls.Conn).CloseWrite(); err != nil {
		t.Fatalf("đóng chiều gửi: %v", err)
	}
}

// rows trả cột chuỗi duy nhất của mọi dòng mà sql chọn trong kho của bản cài.
func (r *running) rows(t *testing.T, sql string) []string {
	t.Helper()
	res, err := r.search.Query(t.Context(), sql, nil)
	if err != nil {
		t.Fatalf("đọc kho: %v", err)
	}
	defer func() { _ = res.Close() }()
	var out []string
	for res.Next() {
		var v string
		if err := res.Scan(&v); err != nil {
			t.Fatalf("đọc một dòng: %v", err)
		}
		out = append(out, v)
	}
	if err := res.Err(); err != nil {
		t.Fatalf("đọc kho: %v", err)
	}
	return out
}

// sentOnly bỏ khỏi một câu đọc kho những gì jobs tự ghi vào cùng đường với log: tín hiệu của luật và nhật ký kiểm toán.
const sentOnly = " WHERE source_id NOT IN ('" + query.FindingsSource + "', '" + contract.AuditSource + "')"

// stored đếm dòng log và số event_id khác nhau của chúng trong kho của bản cài, đọc bằng đường tìm kiếm của sản phẩm
// (tài khoản siem_reader). Không tính thứ jobs tự ghi: nó tới lúc nào tuỳ nhịp chạy, còn bài đếm thứ đã gửi.
func (r *running) stored(t *testing.T) (rows, unique uint64) {
	t.Helper()
	res, err := r.search.Query(t.Context(), "SELECT count(), uniqExact(event_id) FROM events"+sentOnly, nil)
	if err != nil {
		t.Fatalf("đếm trong kho: %v", err)
	}
	defer func() { _ = res.Close() }()
	for res.Next() {
		if err := res.Scan(&rows, &unique); err != nil {
			t.Fatalf("đọc số đếm: %v", err)
		}
	}
	if err := res.Err(); err != nil {
		t.Fatalf("đếm trong kho: %v", err)
	}
	return rows, unique
}

// waitStored chờ kho có ít nhất want dòng và hai target đã commit hết topic của chúng, rồi đòi đúng
// want ở cả ba chỗ: hai topic của bản cài, số dòng và số event_id trong kho. Chờ đọc hết trước khi
// đếm lần cuối để bản ghi thừa còn nằm trong Kafka không lọt qua.
func (r *running) waitStored(t *testing.T, want int) {
	t.Helper()
	w := uint64(want) //nolint:gosec // G115: không âm
	names := kafkax.NewNames(r.in.prefix)
	adm := testkit.Admin(t)
	deadline := time.Now().Add(60 * time.Second)
	for {
		rows, _ := r.stored(t)
		normalized := drained(t, adm, kafkax.Group(r.in.prefix, normalize.Group), names.IngestRaw)
		stored := drained(t, adm, kafkax.Group(r.in.prefix, sink.Group), names.EventsNorm)
		if rows >= w && normalized && stored {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 60 s: kho có %d dòng (muốn %d), normalizer đọc hết: %v, event-sink đọc hết: %v", rows, want, normalized, stored)
		}
		time.Sleep(200 * time.Millisecond)
	}
	ends, err := adm.ListEndOffsets(t.Context(), names.IngestRaw, names.EventsNorm)
	if err != nil {
		t.Fatalf("đọc offset cuối: %v", err)
	}
	for _, topic := range []string{names.IngestRaw, names.EventsNorm} {
		n := int64(0)
		for _, p := range ends[topic] {
			n += p.Offset
		}
		if topic == names.EventsNorm {
			n -= ownRecords(t, topic, ends[topic]) // jobs ghi tín hiệu và nhật ký kiểm toán vào cùng topic với log
		}
		if n != int64(want) {
			t.Errorf("topic %s có %d bản ghi, muốn %d", topic, n, want)
		}
	}
	if rows, unique := r.stored(t); rows != w || unique != w {
		t.Errorf("kho có %d dòng, %d event_id khác nhau; muốn cả hai là %d", rows, unique, want)
	}
}

// ownRecords đếm những gì jobs tự ghi trong topic sự kiện, tính tới offset cuối end của từng partition. Offset của topic mới
// tạo bắt đầu từ 0 và không có giao dịch Kafka, nên tổng các offset cuối là đúng số bản ghi phải đọc.
func ownRecords(t *testing.T, topic string, end map[int32]kadm.ListedOffset) int64 {
	t.Helper()
	cl := testkit.Consumer(t, topic)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var left, found int64
	for _, p := range end {
		left += p.Offset
	}
	for left > 0 {
		fetches := cl.PollFetches(ctx)
		if err := fetches.Err(); err != nil {
			t.Fatalf("đọc %s: %v (còn %d bản ghi)", topic, err, left)
		}
		for _, r := range fetches.Records() {
			if r.Offset >= end[r.Partition].Offset {
				continue // bản ghi tới sau lúc chụp offset cuối
			}
			left--
			var event eventv1.NormalizedEvent
			if err := proto.Unmarshal(r.Value, &event); err != nil {
				t.Fatalf("giải bản ghi của %s: %v", topic, err)
			}
			if id := event.GetSourceId(); id == query.FindingsSource || id == contract.AuditSource {
				found++
			}
		}
	}
	return found
}

// drained báo nhóm đọc group đã commit tới cuối mọi partition của topic. Đòi nhóm thật sự đang đọc
// đúng topic đó: nhóm không tồn tại (target quên ghép tiền tố) cũng có tổng lag bằng 0.
func drained(t *testing.T, adm *kadm.Client, group, topic string) bool {
	t.Helper()
	lags, err := adm.Lag(t.Context(), group)
	if kerr.IsRetriable(err) {
		return false // cụm mới dựng: coordinator của nhóm chưa sẵn
	}
	if err != nil {
		t.Fatalf("đọc lag của %s: %v", group, err)
	}
	partitions := lags[group].Lag[topic]
	for _, p := range partitions {
		if p.Err != nil || p.Lag != 0 {
			return false
		}
	}
	return len(partitions) > 0
}

// syncBuffer gom log của siem-go: nhiều goroutine ghi trong lúc test đọc, nên cần khoá.
type syncBuffer struct {
	// mu bảo vệ các trường dưới
	mu sync.Mutex
	b  bytes.Buffer
}

// Write ghi p vào bộ đệm.
func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// String trả toàn bộ log tới lúc này.
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
