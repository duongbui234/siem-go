//go:build multi

// Package multi thử siem-go trên lab nhiều bản đang chạy (LLD 15 mục 9.3): ba ingest sau một HAProxy, hai bản mỗi loại
// tiến trình khác, từ image thật. Bài giết container, cắt đường tới Kafka, thu token rồi đối soát kho với sổ của người gửi.
//
//	make lab-up && make lab-multi-up
//	make lab-multi-test
//
// Các bài chạy lần lượt, không song song: chúng phá cùng một lab. Mọi bài chỉ đụng container siem-go-multi-*, và trả lab
// về đủ 13 tiến trình kể cả khi đỏ.
package multi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/platform/config"
)

// Địa chỉ cố định của lab, như bảng ở LLD 15 mục 3.1.
const (
	project      = "siem-go-multi"
	balancer     = "172.31.86.11"
	balancedURL  = "https://" + balancer + ":8444/ingest"
	labStore     = "http://127.0.0.1:8124/"
	storeUser    = "siem_lab"
	storePass    = "lab-only-clickhouse" //nolint:gosec // G101: giá trị công khai của lab (config/known-public-secrets.txt)
	sourceName   = "bastion"
	healTimeout  = 3 * time.Minute
	storeTimeout = time.Minute
)

// ingestHosts là địa chỉ của ingest-1, ingest-2, ingest-3.
var ingestHosts = [3]string{"172.31.86.21", "172.31.86.22", "172.31.86.23"}

// lab là lab nhiều bản đang chạy, cùng mọi thứ cần để gửi vào nó.
type lab struct {
	root    string // gốc cây mã
	certs   string // thư mục chứng chỉ của lab
	pool    *x509.CertPool
	token   string    // token của nguồn bastion
	install uuid.UUID // mã bản cài, một phần của event_id
	started time.Time // lúc bài bắt đầu: kho chỉ bị so từ đây
}

// open nối vào lab đang chạy và hẹn việc trả lab về nguyên trạng khi bài xong. Lab chưa dựng thì bài hỏng với lời nói thẳng
// là KHÔNG CHẠY: bỏ qua (t.Skip) thì một lượt không thử gì lại hiện màu xanh.
func open(t *testing.T) *lab {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{root: root, certs: os.Getenv("MULTI_CERTS")}
	if l.certs == "" {
		l.certs = filepath.Join(root, "deploy", "lab", "certs-multi")
	}
	probe := &http.Client{Timeout: 2 * time.Second}
	if _, _, err := get(t.Context(), probe, "http://"+balancer+":8404/ok"); err != nil {
		t.Fatalf("KHÔNG CHẠY: lab nhiều bản chưa dựng (make lab-multi-up): %v", err)
	}
	pem, err := os.ReadFile(filepath.Join(l.certs, "ca.crt"))
	if err != nil {
		t.Fatalf("KHÔNG CHẠY: lab do cây mã khác dựng? Đặt MULTI_CERTS: %v", err)
	}
	l.pool = x509.NewCertPool()
	if !l.pool.AppendCertsFromPEM(pem) {
		t.Fatal("ca.crt không có chứng chỉ nào")
	}
	raw, err := os.ReadFile(filepath.Join(l.certs, sourceName+".token"))
	if err != nil {
		t.Fatalf("KHÔNG CHẠY: %v", err)
	}
	l.token = strings.TrimSpace(string(raw))
	cfg, err := config.Load(nil, filepath.Join(root, "deploy", "lab", "multi", "siem.yaml"))
	if err != nil {
		t.Fatalf("đọc siem.yaml của lab: %v", err)
	}
	if l.install, err = uuid.Parse(cfg.Install.ID); err != nil {
		t.Fatal(err)
	}
	l.script(t.Context(), t, "ready")
	t.Cleanup(func() { l.heal(t) })
	l.started = time.Now()
	return l
}

// heal trả lab về đủ 13 tiến trình: nối lại Kafka của cả ba máy, bật thứ đã chết, dựng lại thứ bị đổi cấu hình. Chạy sau
// mọi bài, kể cả bài đỏ, nên dùng context riêng: context của bài đã bị huỷ lúc này.
func (l *lab) heal(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), healTimeout)
	defer cancel()
	for _, args := range [][]string{
		{"restore-kafka", "1"}, {"restore-kafka", "2"}, {"restore-kafka", "3"}, {"compose", "up", "-d"}, {"ready"},
	} {
		if _, _, err := l.run(ctx, nil, args...); err != nil {
			t.Errorf("trả lab về nguyên trạng: %v", err)
		}
	}
}

// run gọi scripts/lab-multi.sh với args, thêm env vào môi trường. Lỗi mang stderr của script; stdout thì không, vì nó có
// thể là một token.
func (l *lab) run(ctx context.Context, env []string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, filepath.Join(l.root, "scripts", "lab-multi.sh"), args...) //nolint:gosec // G204: script của cây mã này
	cmd.Dir = l.root
	cmd.Env = append(append(os.Environ(), "MULTI_CERTS="+l.certs), env...)
	var out, said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &said
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("lab-multi.sh %s: %w\n%s", strings.Join(args, " "), err, said.String())
	}
	return out.String(), said.String(), nil
}

// script là run mà lỗi làm hỏng bài ngay.
func (l *lab) script(ctx context.Context, t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	stdout, stderr, err := l.run(ctx, nil, args...)
	if err != nil {
		t.Fatal(err)
	}
	return stdout, stderr
}

// kill giết ngay (SIGKILL) container của một service. Nhãn dự án được kiểm trước: gõ nhầm tên không bao giờ giết được
// container của lab thường hay của bản cài hằng ngày.
func (l *lab) kill(t *testing.T, service string) {
	t.Helper()
	name := project + "-" + service + "-1"
	label, err := exec.CommandContext(t.Context(), "docker", "inspect", "-f", `{{index .Config.Labels "com.docker.compose.project"}}`, name).Output() //nolint:gosec // G204: tên do bài viết
	if err != nil || strings.TrimSpace(string(label)) != project {
		t.Fatalf("%s không thuộc dự án %s (%q, %v)", name, project, label, err)
	}
	if out, err := exec.CommandContext(t.Context(), "docker", "kill", name).CombinedOutput(); err != nil { //nolint:gosec // G204: vừa kiểm
		t.Fatalf("docker kill %s: %v: %s", name, err, out)
	}
}

// client trả client HTTPS tin CA của lab. conns là số kết nối tối đa tới một địa chỉ; h2 chọn HTTP/2 hay HTTP/1.1, không
// thương lượng sang cái kia. Kết nối rảnh được đóng khi bài xong.
func (l *lab) client(t *testing.T, conns int, h2 bool) *http.Client {
	t.Helper()
	var only http.Protocols
	only.SetHTTP1(!h2)
	only.SetHTTP2(h2)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: l.pool, MinVersion: tls.VersionTLS12},
		Protocols:       &only,
		MaxConnsPerHost: conns, MaxIdleConnsPerHost: conns,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// direct là URL gọi thẳng ingest thứ i (từ 0), không qua HAProxy.
func direct(i int) string { return "https://" + ingestHosts[i] + ":8444/ingest" }

// reply là câu trả lời cho một lô.
type reply struct {
	status     int
	retryAfter int // giây; 0 là không có header Retry-After
	proto      int // 1 hay 2
	body       string
	took       time.Duration
}

// send gửi một lô, đọc hết câu trả lời rồi đóng nó: thân chưa đóng thì http.Transport không trả kết nối HTTP/1.1 về kho rảnh,
// và lô sau mở kết nối mới.
func send(ctx context.Context, client *http.Client, to, token string, batch loggen.LedgerEntry) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(batch.Body))
	if err != nil {
		return reply{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", batch.Batch)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return reply{}, err
	}
	r := reply{status: resp.StatusCode, proto: resp.ProtoMajor, body: string(body), took: time.Since(start)}
	r.retryAfter, _ = strconv.Atoi(resp.Header.Get("Retry-After")) // thiếu hay hỏng là 0, và bài đòi số dương
	return r, nil
}

// batchOf dựng một lô một dòng, không trùng với lô nào của lượt trước. name giúp nhận ra nó khi đọc log.
func batchOf(name string) loggen.LedgerEntry {
	key := name + "-" + uuid.NewString()
	line := fmt.Sprintf("<86>1 %s web01 sshd 1 - - Accepted publickey for deploy from 10.0.0.5 port 50022 ssh2: %s\n",
		time.Now().UTC().Format(time.RFC3339Nano), key)
	return loggen.LedgerEntry{Batch: key, Lines: 1, Body: []byte(line)}
}

// get đọc một URL không cần token. Kết nối hỏng là lỗi; mã khác 200 thì không.
func get(ctx context.Context, client *http.Client, from string) (status int, body string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), err
}

// answered trả số yêu cầu mà mỗi ingest đã trả lời bằng mã code, đọc ở /metrics của từng máy.
func answered(t *testing.T, code int) [3]int {
	t.Helper()
	var out [3]int
	prefix := fmt.Sprintf("siem_ingest_http_requests_total{code=%q,", strconv.Itoa(code))
	for i, host := range ingestHosts {
		_, body, err := get(t.Context(), http.DefaultClient, "http://"+host+":9464/metrics")
		if err != nil {
			t.Fatalf("/metrics của ingest-%d: %v", i+1, err)
		}
		for line := range strings.Lines(body) {
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			n, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:len(line)-1], 64)
			if err != nil {
				t.Fatalf("số đo lạ: %q", line)
			}
			out[i] += int(n)
		}
	}
	return out
}

// minus trả phần tăng thêm của từng máy.
func minus(after, before [3]int) [3]int {
	for i := range after {
		after[i] -= before[i]
	}
	return after
}

// reconcile đòi kho có đúng những sự kiện trong sổ kể từ lúc bài bắt đầu: không thiếu, không lạ. Chờ tối đa storeTimeout vì
// log còn đi qua Kafka. Một sự kiện nằm hai dòng thì không hỏng: lô đã vào Kafka mà người gửi chưa nhận 200 sẽ được gửi
// lại, và INV-11 đòi event_id không đổi để đếm một lần, không đòi kho chỉ có một dòng. Số dòng thừa được trả ra để ghi lại.
func (l *lab) reconcile(t *testing.T, acked []loggen.LedgerEntry) (lines, repeated int) {
	t.Helper()
	want := map[string]bool{}
	for _, e := range acked {
		n := uint64(0)
		for line := range bytes.Lines(e.Body) {
			want[ids.HTTPEventID(l.install, sourceName, e.Batch, n, bytes.TrimSuffix(line, []byte("\n"))).String()] = true
			n++
		}
	}
	if len(want) == 0 {
		t.Fatal("sổ rỗng: bài này không gửi được gì")
	}
	have := l.stored(t)
	for deadline := time.Now().Add(storeTimeout); len(have) < len(want) && time.Now().Before(deadline); have = l.stored(t) {
		time.Sleep(time.Second)
	}
	missing, strange := 0, 0
	for id := range want {
		if have[id] == 0 {
			missing++
		}
	}
	for id, rows := range have {
		if !want[id] {
			strange++
		}
		repeated += rows - 1
	}
	if missing > 0 || strange > 0 {
		t.Errorf("đối soát lệch: sổ %d sự kiện, kho %d; thiếu %d, lạ %d", len(want), len(have), missing, strange)
	}
	return len(want), repeated
}

// stored đọc mọi event_id mà kho nhận của nguồn bastion kể từ lúc bài bắt đầu, kèm số dòng của từng mã.
func (l *lab) stored(t *testing.T) map[string]int {
	t.Helper()
	q := url.Values{
		"query": {"SELECT lower(hex(event_id)), count() FROM siem_multi.events " +
			"WHERE source_id = {source:String} AND received_at >= fromUnixTimestamp64Milli({since:Int64}) GROUP BY event_id FORMAT TSV"},
		"param_source": {sourceName},
		"param_since":  {strconv.FormatInt(l.started.UnixMilli(), 10)},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, labStore+"?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-ClickHouse-User", storeUser)
	req.Header.Set("X-ClickHouse-Key", storePass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("hỏi ClickHouse của lab: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("hỏi ClickHouse của lab: %s %v: %.300s", resp.Status, err, raw)
	}
	have := map[string]int{}
	for line := range strings.Lines(string(raw)) {
		id, count, _ := strings.Cut(strings.TrimSpace(line), "\t")
		n, err := strconv.Atoi(count)
		if err != nil {
			t.Fatalf("ClickHouse trả dòng lạ: %q", line)
		}
		have[id] = n
	}
	return have
}

// pause chờ d, hay hỏng bài khi bài hết giờ trước.
func pause(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-t.Context().Done():
		t.Fatal(errors.Join(errors.New("bài bị dừng giữa chừng"), context.Cause(t.Context())))
	case <-time.After(d):
	}
}
