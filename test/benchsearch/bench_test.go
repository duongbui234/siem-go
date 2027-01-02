//go:build benchsearch

// Package benchsearch_test đo NFR-21 (LLD 08 mục 8): 20 câu tìm trên 86,4 triệu sự kiện trong khi siem-go đang nhận
// 1.000 sự kiện mỗi giây, mỗi câu 20 lần, bỏ lần đầu. Chạy bằng `make bench-search` trên lab, sau
// `scripts/bench-search-data.sh load`.
//
// Bài chạy đúng chương trình người cài chạy (bin/siem-go, bin/loggen) và hỏi qua REST như một script của người trực.
// Chỉ một chỗ khác bản cài một máy: siem-go mang profile lab (mật khẩu công khai của lab không được dùng ở profile
// khác), còn trần của tài khoản tìm trong ClickHouse thì đặt đúng như kiểu một máy.
package benchsearch_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

const (
	benchDB     = "siem_bench"
	topicPrefix = "siembench-"
	// loadedDay là ngày (UTC) của dữ liệu do bench-search-data.sh sinh; dòng sau ngày này là của lượt đo trước.
	loadedDay  = "2026-12-21"
	minLoaded  = 80_000_000
	apiAddr    = "127.0.0.1:18446"
	ingestAddr = "127.0.0.1:18444"
	syslogAddr = "127.0.0.1:18514"
	adminAddr  = "127.0.0.1:19464"
	// root là gốc kho mã nhìn từ thư mục của gói: go test chạy trong thư mục gói.
	root = "../.."
)

// sources là bốn nguồn mà loggen giả, mỗi nguồn một token, chia đều tải.
var sources = []struct{ name, parser, loggen string }{
	{"bench-sshd", "sshd", "sshd"},
	{"bench-nginx", "syslog5424", "nginx"},
	{"bench-firewall", "syslog5424", "firewall"},
	{"bench-sysmon", "windows", "sysmon"},
}

// benchQuery là một dòng của queries.tsv.
type benchQuery struct {
	id, kind, from, to, text string
}

// sample là kết quả một lần chạy một câu.
type sample struct {
	took     time.Duration
	path     string
	rowsRead int64
	rows     int
	problem  string // rỗng khi câu xong
}

// envInt đọc một số nguyên từ biến môi trường, def khi không đặt.
func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		t.Fatalf("%s = %q: muốn số không âm", name, v)
	}
	return n
}

// readQueries đọc bộ câu; dòng trống và dòng bắt đầu bằng # là chú thích.
func readQueries(t *testing.T) []benchQuery {
	t.Helper()
	f, err := os.Open("queries.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []benchQuery
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c := strings.Split(line, "\t")
		if len(c) != 5 {
			t.Fatalf("queries.tsv: dòng %q không có 5 cột", line)
		}
		out = append(out, benchQuery{id: c[0], kind: c[1], from: c[2], to: c[3], text: c[4]})
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// checkData kiểm dữ liệu đo đã nạp, rồi xoá các phân vùng mà loggen của lượt đo trước để lại, để lượt nào cũng đo trên
// đúng một bộ dữ liệu.
func checkData(t *testing.T) uint64 {
	t.Helper()
	dropIngested(t)
	n, err := strconv.ParseUint(strings.TrimSpace(testkit.ClickHouseExec(t,
		"SELECT count() FROM "+benchDB+".events")), 10, 64)
	if err != nil || n < minLoaded {
		t.Fatalf("%s.events có %d dòng (%v), cần ít nhất %d: chạy scripts/bench-search-data.sh load", benchDB, n, err, minLoaded)
	}
	return n
}

// dropIngested xoá các phân vùng nhận sau ngày của dữ liệu đo.
func dropIngested(t *testing.T) {
	t.Helper()
	for id := range strings.FieldsSeq(testkit.ClickHouseExec(t, "SELECT DISTINCT _partition_id FROM "+benchDB+
		".events WHERE received_at >= '"+loadedDay+" 01:00:00'")) {
		testkit.ClickHouseExec(t, "ALTER TABLE "+benchDB+".events DROP PARTITION ID '"+id+"'")
	}
}

// cli chạy siemctl trong tiến trình test với env, nhét stdin vào nó, và trả stdout.
func cli(t *testing.T, env []string, stdin string, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := siemctl.Run(t.Context(), args, env, siemctl.Stdin{Reader: strings.NewReader(stdin)}, &out, &errOut); err != nil {
		t.Fatalf("siemctl %v: %v\n%s", args, err, errOut.String())
	}
	return strings.TrimSpace(out.String())
}

// commonEnv là phần cấu hình chung của siemctl và siem-go.
func commonEnv() []string {
	return []string{
		"SIEM_INSTALL_ID=" + testkit.InstallID.String(),
		"SIEM_INSTALL_PROFILE=lab",
		// Không có máy cân bằng tải: khỏi chờ 8 giây của kiểu lab mỗi lần tắt (LLD 15c mục 3.5).
		"SIEM_SHUTDOWN_DRAIN_DELAY=0s",
		"SIEM_INSTALL_DESIGN_EPS=1000",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + topicPrefix,
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + benchDB,
	}
}

// migrate áp lược đồ PostgreSQL và ClickHouse và tạo topic riêng của bản đo, rồi đặt lại topic sạch khi xong.
func migrate(t *testing.T, pg logging.Secret) {
	t.Helper()
	user, password := testkit.ClickHouseAdmin()
	env := append(commonEnv(),
		"SIEM_CLICKHOUSE_ADMIN_USER="+user,
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD="+password.Reveal(),
		"SIEM_POSTGRES_ADMIN_DSN="+pg.Reveal(),
		"SIEM_PASSWORD_SIEM_APP="+testkit.PostgresServicePassword.Reveal(),
		"SIEM_PASSWORD_SIEM_API="+testkit.PostgresServicePassword.Reveal(),
	)
	for _, account := range []string{"WRITER", "READER", "SEARCH", "LOOKUP_SOURCE", "LOOKUP_WRITER"} {
		env = append(env, "SIEM_PASSWORD_SIEM_"+account+"="+chtest.Password.Reveal())
	}
	names := kafkax.NewNames(topicPrefix)
	topics := []string{names.IngestRaw, names.EventsNorm, names.Alert, names.IngestRawDLQ, names.EventsNormDLQ}
	drop := func() {
		// Topic chưa có thì xoá báo lỗi từng topic, không sao.
		if _, err := testkit.Admin(t).DeleteTopics(context.Background(), topics...); err != nil {
			t.Logf("xoá topic: %v", err)
		}
	}
	drop()
	t.Cleanup(drop)
	// Xoá topic là việc nền của Kafka: tạo lại ngay có thể gặp topic đang xoá, nên hỏi tới khi không còn thấy topic nào.
	deadline := time.Now().Add(time.Minute)
	for {
		left, err := testkit.Admin(t).ListTopics(t.Context())
		if err != nil {
			t.Fatalf("liệt kê topic: %v", err)
		}
		if !slices.ContainsFunc(topics, left.Has) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Kafka không xoá xong topic cũ sau một phút")
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer testkit.LockPostgresRoles(t)()
	cli(t, env, "", "migrate", "up")
	for _, spec := range kafkax.Topics(names, install.Lab, kafkax.Load{EPS: 1000, LogBytes: 310}) {
		testkit.WaitTopic(t, spec.Name, spec.Partitions, int(spec.Replicas))
	}
}

// start chạy một chương trình trong bin/ với đúng env (không lấy biến của shell), ghi mọi đầu ra vào logPath, và hẹn
// tắt êm khi test xong.
func start(t *testing.T, logPath string, env []string, name string, args ...string) {
	t.Helper()
	log, err := os.Create(logPath) //nolint:gosec // G304: đường dẫn do test đặt
	if err != nil {
		t.Fatal(err)
	}
	// Context của test bị huỷ trước khi Cleanup chạy, và huỷ là giết ngay; tắt êm thì phải tự gửi tín hiệu.
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), filepath.Join(root, "bin", name), args...) //nolint:gosec // G204: chương trình của kho mã
	cmd.Dir = root
	cmd.Path, err = filepath.Abs(filepath.Join(root, "bin", name))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}, env...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatalf("chạy %s: %v (make build trước)", name, err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = cmd.Wait() // tắt bằng tín hiệu nên mã thoát không nói gì thêm
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGINT)
		select {
		case <-exited:
		case <-time.After(40 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
			t.Errorf("%s không tắt trong 40 giây", name)
		}
		_ = log.Close()
	})
}

// wait hỏi ok mỗi 200 ms tới khi đúng hay quá limit.
func wait(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("quá %s mà %s", limit, what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// api là REST của siem-go, hỏi bằng khoá API.
type api struct {
	key    string
	client *http.Client
}

// call gửi một yêu cầu và giải mã thân vào out khi mã trả về đúng want.
func (a api) call(ctx context.Context, method, path string, body any, want int, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+apiAddr+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	res, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != want {
		return fmt.Errorf("%s %s: status %d: %s", method, path, res.StatusCode, got)
	}
	return json.Unmarshal(got, out)
}

// run đặt một câu, chờ nó xong và đọc trang kết quả đầu: đúng quãng một người chờ trước khi thấy bảng.
func (a api) run(ctx context.Context, q benchQuery) (sample, error) {
	began := time.Now()
	var created struct {
		SearchID string `json:"search_id"`
	}
	if err := a.call(ctx, http.MethodPost, "/v1/searches", map[string]string{"query": q.text, "earliest": q.from, "latest": q.to}, http.StatusAccepted, &created); err != nil {
		return sample{}, err
	}
	var state struct {
		State    string `json:"state"`
		RowsRead int64  `json:"rows_read"`
		Path     string `json:"path"`
		Error    *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	for state.State != "done" && state.State != "failed" && state.State != "canceled" {
		time.Sleep(10 * time.Millisecond)
		if err := a.call(ctx, http.MethodGet, "/v1/searches/"+created.SearchID, nil, http.StatusOK, &state); err != nil {
			return sample{}, err
		}
	}
	s := sample{path: state.Path, rowsRead: state.RowsRead}
	if state.State != "done" {
		s.problem = state.State
		if state.Error != nil {
			s.problem = state.Error.Code
		}
		s.took = time.Since(began)
		return s, nil
	}
	var page struct {
		Rows [][]string `json:"rows"`
	}
	if err := a.call(ctx, http.MethodGet, "/v1/searches/"+created.SearchID+"/results", nil, http.StatusOK, &page); err != nil {
		return sample{}, err
	}
	s.rows, s.took = len(page.Rows), time.Since(began)
	return s, nil
}

// percentile trả giá trị hạng gần nhất: phần tử thứ ⌈p·n⌉ của dãy đã xếp tăng.
func percentile(sorted []time.Duration, p float64) time.Duration {
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[max(i, 0)]
}

// seconds viết một quãng thành giây với hai chữ số, cho bảng.
func seconds(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', 2, 64) }

// machine mô tả máy và phiên bản, để báo cáo đọc lại được sau này.
func machine(t *testing.T) string {
	t.Helper()
	field := func(path, key string) string {
		b, err := os.ReadFile(path) //nolint:gosec // G304: tệp của /proc
		if err != nil {
			return "?"
		}
		for line := range strings.Lines(string(b)) {
			if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == key {
				return strings.TrimSpace(value)
			}
		}
		return "?"
	}
	git := func(args ...string) string {
		out, err := exec.CommandContext(t.Context(), "git", args...).Output() //nolint:gosec // G204: lệnh cố định
		if err != nil {
			return "?"
		}
		return strings.TrimSpace(string(out))
	}
	commit := git("rev-parse", "--short", "HEAD")
	if git("status", "--porcelain") != "" {
		commit += " (cây làm việc có sửa chưa commit)"
	}
	return fmt.Sprintf("- Máy: %s, %d luồng, RAM %s, %s/%s.\n- ClickHouse %s, Go %s, commit %s.\n",
		field("/proc/cpuinfo", "model name"), runtime.NumCPU(), field("/proc/meminfo", "MemTotal"), runtime.GOOS, runtime.GOARCH,
		strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT version()")), runtime.Version(), commit)
}

// TestBenchSearch đo NFR-21 và viết báo cáo ra SIEM_BENCH_REPORT (mặc định tmp/bench-search.md ở gốc kho mã). Bài hỏng
// khi 95% không dưới 3 giây, 99% không dưới 10 giây, hay có câu không xong: đó là lúc hỏi ddevtk (ticket 25).
func TestBenchSearch(t *testing.T) {
	queries := readQueries(t)
	runs := envInt(t, "SIEM_BENCH_RUNS", 20)
	eps := envInt(t, "SIEM_BENCH_EPS", 1000)
	if runs < 2 || len(queries) == 0 {
		t.Fatalf("cần ít nhất 2 lượt và 1 câu, có %d lượt, %d câu", runs, len(queries))
	}
	loaded := checkData(t)
	logDir := filepath.Join(root, "tmp", "bench-search")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatal(err)
	}

	pg, _ := testkit.PostgresDatabase(t)
	migrate(t, pg)
	// Trần của tài khoản tìm như kiểu một máy; trả lại trần của lab khi xong, vì tài khoản dùng chung cả lab. Mã bản cài
	// trong kho là mã của testkit, nên installID ở trên cũng phải là mã đó.
	chtest.Apply(t.Context(), t, benchDB, install.Single)
	t.Cleanup(func() { chtest.Apply(context.Background(), t, benchDB, install.Lab) })
	t.Cleanup(func() { dropIngested(t) })

	pki := testkit.NewPKI(t)
	server := pki.Server(t)
	admin := []string{"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal()}
	tokens := map[string]string{}
	for _, s := range sources {
		cli(t, admin, "", "source", "create", s.name, "-parser", s.parser)
		path := filepath.Join(t.TempDir(), s.name+".token")
		if err := os.WriteFile(path, []byte(cli(t, admin, "", "token", "create", s.name)), 0o600); err != nil {
			t.Fatal(err)
		}
		tokens[s.name] = path
	}
	cli(t, admin, "mat khau du dai cho bai do\n", "user", "create", "bench", "-role", "analyst", "-password-stdin")
	client := api{
		key:    cli(t, admin, "", "apikey", "create", "bench", "-user", "bench", "-perm", "events.search", "-expires-in", "1d"),
		client: &http.Client{Timeout: time.Minute},
	}

	env := append(commonEnv(),
		"SIEM_INSTANCE=bench",
		"SIEM_SINK_CLICKHOUSE_PASSWORD="+chtest.Password.Reveal(),
		"SIEM_JOBS_CLICKHOUSE_PASSWORD="+chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD="+chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD="+chtest.Password.Reveal(),
		"SIEM_API_CLICKHOUSE_PASSWORD="+chtest.Password.Reveal(),
		"SIEM_INGEST_SYSLOG_TLS_ADDR="+syslogAddr,
		"SIEM_INGEST_HTTP_ADDR="+ingestAddr,
		"SIEM_INGEST_TLS_CERT="+server.CertFile,
		"SIEM_INGEST_TLS_KEY="+server.KeyFile,
		"SIEM_INGEST_CLIENT_CA="+pki.CAFile,
		"SIEM_STATE_DIR="+t.TempDir(),
		"SIEM_POSTGRES_DSN="+testkit.PostgresDSNAs(t, pg, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_POSTGRES_DSN="+testkit.PostgresDSNAs(t, pg, "siem_api", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_LISTEN_ADDR="+apiAddr,
		"SIEM_ADMIN_ADDR="+adminAddr,
		"SIEM_JOBS_RULES_DIR=content/rules",
		"SIEM_INSTALL_KEY="+strings.Repeat("1ab0", 16),
	)
	start(t, filepath.Join(logDir, "siem-go.log"), env, "siem-go", "-target=all")
	wait(t, time.Minute, "siem-go chưa sẵn sàng (xem tmp/bench-search/siem-go.log)", func() bool {
		res, err := client.client.Get("http://" + adminAddr + "/readyz") //nolint:noctx // địa chỉ cố định, có timeout
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
	began := time.Now()
	for _, s := range sources {
		start(t, filepath.Join(logDir, s.name+".log"), nil, "loggen", "-url", "https://"+ingestAddr+"/ingest",
			"-token-file", tokens[s.name], "-ca-file", pki.CAFile, "-sources", s.loggen, "-scenarios", "none",
			"-rate", strconv.Itoa(eps/len(sources)))
	}

	// Đường đếm nhanh cần việc nền duplicate-scan xong lượt đầu: nó quét cả 86,4 triệu dòng một lần.
	db, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	wait(t, 30*time.Minute, "duplicate-scan chưa xong lượt đầu (xem tmp/bench-search/siem-go.log)", func() bool {
		var n int
		return db.QueryRow(t.Context(), "SELECT count(*) FROM siem.duplicate_scan").Scan(&n) == nil && n == 1
	})
	firstScan := time.Since(began)
	var dirtyHours int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM siem.duplicate_hours").Scan(&dirtyHours); err != nil {
		t.Fatal(err)
	}
	t.Logf("duplicate-scan lượt đầu xong sau %s, %d giờ có trùng", firstScan.Round(time.Second), dirtyHours)

	// Đồng hồ của ClickHouse, để đếm số dòng nhận trong quãng đo và đọc query_log của đúng quãng đó.
	now := func() string {
		return strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT toString(now64(3, 'UTC'))"))
	}
	from, clock := now(), time.Now()
	results := make([][]sample, len(queries))
	for round := range runs {
		for i, q := range queries {
			s, err := client.run(t.Context(), q)
			if err != nil {
				t.Fatalf("lượt %d, câu %s: %v", round+1, q.id, err)
			}
			if round > 0 {
				results[i] = append(results[i], s)
			}
		}
		t.Logf("xong lượt %d/%d sau %s", round+1, runs, time.Since(clock).Round(time.Second))
	}
	elapsed := time.Since(clock)
	ingested, err := strconv.ParseFloat(strings.TrimSpace(testkit.ClickHouseExec(t,
		"SELECT count() FROM "+benchDB+".events WHERE ingest_time >= '"+from+"'")), 64)
	if err != nil {
		t.Fatal(err)
	}
	rate := ingested / elapsed.Seconds()

	testkit.ClickHouseExec(t, "SYSTEM FLUSH LOGS")
	usage := strings.Fields(testkit.ClickHouseExec(t, "SELECT countIf(position(query, 'UNION ALL') > 0), count(), max(memory_usage)"+
		" FROM system.query_log WHERE user = 'siem_search' AND type = 'QueryFinish' AND current_database = '"+benchDB+"' AND event_time >= toDateTime('"+from[:19]+"', 'UTC')"))
	disk := strings.TrimSpace(testkit.ClickHouseExec(t,
		"SELECT formatReadableSize(sum(bytes_on_disk)) FROM system.parts WHERE active AND database = '"+benchDB+"' AND table = 'events'"))
	limit := strings.TrimSpace(testkit.ClickHouseExec(t,
		"SELECT value FROM system.settings_profile_elements WHERE profile_name = 'siem_search' AND setting_name = 'max_memory_usage'"))

	var report strings.Builder
	fmt.Fprintf(&report, "# Kết quả make bench-search, %s\n\n", time.Now().Format("2006-01-02 15:04"))
	report.WriteString(machine(t))
	fmt.Fprintf(&report, "- Dữ liệu: %d dòng của ngày 20/12/2026, %s trên đĩa sau lượt đo.\n", loaded, disk)
	fmt.Fprintf(&report, "- Tải trong lúc đo: %.0f sự kiện mỗi giây vào kho (đặt %d). Trần của siem_search: max_memory_usage %s.\n", rate, eps, limit)
	fmt.Fprintf(&report, "- duplicate-scan lượt đầu: %s, %d giờ có trùng.\n", firstScan.Round(time.Second), dirtyHours)
	if len(usage) == 3 {
		fmt.Fprintf(&report, "- Câu của siem_search: %s, trong đó %s đi đường đếm nhanh; bộ nhớ đỉnh lớn nhất %s byte.\n", usage[1], usage[0], usage[2])
	}
	fmt.Fprintf(&report, "- Mỗi câu %d lần, bỏ lần đầu; thời gian tính từ lúc gửi câu tới lúc đọc xong trang kết quả đầu.\n\n", runs)
	report.WriteString("| # | Loại | Câu | Đường | Dòng kho đọc | p50 (s) | p95 (s) | Cao nhất (s) | Lỗi |\n|---|---|---|---|---|---|---|---|---|\n")
	var all []time.Duration
	failed := 0
	for i, q := range queries {
		took := make([]time.Duration, len(results[i]))
		problems := map[string]int{}
		for j, s := range results[i] {
			took[j] = s.took
			if s.problem != "" {
				problems[s.problem]++
				failed++
			}
		}
		slices.Sort(took)
		all = append(all, took...)
		last := results[i][len(results[i])-1]
		why := ""
		for code, n := range problems {
			why += fmt.Sprintf("%s × %d ", code, n)
		}
		fmt.Fprintf(&report, "| %s | %s | `%s` | %s | %d | %s | %s | %s | %s |\n", q.id, q.kind, strings.ReplaceAll(q.text, "|", "\\|"),
			last.path, last.rowsRead, seconds(percentile(took, 0.5)), seconds(percentile(took, 0.95)), seconds(took[len(took)-1]), strings.TrimSpace(why))
	}
	slices.Sort(all)
	p95, p99 := percentile(all, 0.95), percentile(all, 0.99)
	fmt.Fprintf(&report, "\nCả %d lần: p50 %s s, p95 %s s, p99 %s s, cao nhất %s s, %d lần lỗi. NFR-21 cần p95 dưới 3 s và p99 dưới 10 s.\n",
		len(all), seconds(percentile(all, 0.5)), seconds(p95), seconds(p99), seconds(all[len(all)-1]), failed)

	out := os.Getenv("SIEM_BENCH_REPORT")
	if out == "" {
		out = filepath.Join(root, "tmp", "bench-search.md")
	}
	if err := os.WriteFile(out, []byte(report.String()), 0o600); err != nil { //nolint:gosec // G703: đường dẫn do người chạy đặt
		t.Fatal(err)
	}
	t.Log("\n" + report.String())
	if p95 >= 3*time.Second || p99 >= 10*time.Second || failed > 0 {
		t.Errorf("NFR-21 không đạt: p95 %s, p99 %s, %d lần lỗi", p95, p99, failed)
	}
}
