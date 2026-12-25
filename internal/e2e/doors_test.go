//go:build integration && e2e

package e2e_test

// Bốn bài của `make e2e`, đi đúng những cửa người dùng đi: log vào bằng POST /ingest, cảnh báo đọc
// bằng REST. Mỗi target là một tiến trình riêng, như bản cài nhiều máy. "Dừng" một kho là cắt đường
// từ từng tiến trình tới kho đó (công tắc nằm trong tiến trình con), vì container của lab dùng chung
// cho mọi bài đang chạy.
//
// Tag e2e tách bốn bài khỏi `make test-integration`: chúng phần lớn thời gian là chờ, và chạy chung
// thì chiếm chỗ chạy song song của các bài khác.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// downtimeEnv đặt thời gian một hệ bị dừng ở các bài e2e, dạng của time.ParseDuration. Lượt mỗi lần
// push dùng mặc định 1 phút; lượt đêm đặt 10m.
const downtimeEnv = "E2E_DOWNTIME"

// labReachable thử mở một kết nối TCP tới Kafka, ClickHouse và PostgreSQL của lab, một lần cho cả bốn
// bài. Chỉ để phân biệt "không có lab" với "bài hỏng"; lab dựng dở thì các bài tự báo.
var labReachable = sync.OnceValue(func() error {
	pg, err := url.Parse(testkit.PostgresDSN().Reveal())
	if err != nil {
		return errors.New("postgres dsn: not a URL") // không bọc err: nó chép cả DSN có mật khẩu
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var d net.Dialer
	for _, addr := range []string{testkit.KafkaBrokers()[0], testkit.ClickHouseAddr()[0], pg.Host} {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("dial %s: %w", addr, err)
		}
		_ = conn.Close()
	}
	return nil
})

// door mở đầu một bài cửa: chạy song song, và đòi lab đang chạy. Lab chưa dựng thì bài nói thẳng là nó
// KHÔNG CHẠY rồi hỏng: để từng bài hỏng sau 30 giây chờ thì người đọc tưởng sản phẩm hỏng, còn bỏ qua
// (t.Skip) thì một lượt không thử gì lại hiện màu xanh. Trả một bản cài mới.
func door(t *testing.T) *install {
	t.Helper()
	t.Parallel()
	if err := labReachable(); err != nil {
		t.Fatalf("e2e: KHÔNG CHẠY: lab chưa dựng (make lab-up): %v", err)
	}
	return newInstall(t)
}

// downtime trả thời gian dừng của lượt này. Giá trị hỏng làm bài hỏng thay vì lặng lẽ dùng mặc định:
// lượt đêm tưởng đã thử 10 phút trong khi chỉ thử 1 phút là một kết quả sai.
func downtime(t *testing.T) time.Duration {
	t.Helper()
	v := os.Getenv(downtimeEnv)
	if v == "" {
		return time.Minute
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		t.Fatalf("%s=%q: muốn một khoảng thời gian dương như 10m", downtimeEnv, v)
	}
	return d
}

// cluster là một bản cài chạy bằng năm tiến trình thật, mỗi target một tiến trình.
type cluster struct {
	in                                  *install
	ingest, normalizer, sink, jobs, api *child
	ingestState                         string   // thư mục trạng thái riêng của ingest, giữ qua lần khởi động lại
	reader                              *running // chỉ dùng để đếm trong kho, nối thẳng, không bị cắt
}

// startCluster bật năm tiến trình của bản cài in, tiến trình nào cũng có tên cố định. readerEnv đi
// riêng vào normalizer và event-sink, hai tiến trình đọc Kafka.
func startCluster(t *testing.T, in *install, readerEnv ...string) *cluster {
	t.Helper()
	search, err := chquery.Open(t.Context(), chtest.Config(in.chDB, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = search.Close() })
	c := &cluster{in: in, ingestState: t.TempDir(), reader: &running{in: in, search: search}}
	c.ingest = c.startIngest(t)
	readers := append([]string{instanceEnv}, readerEnv...)
	c.normalizer = in.startChild(t, "normalizer", readers...)
	c.sink = in.startChild(t, "event-sink", readers...)
	c.jobs = in.startChild(t, "jobs", instanceEnv)
	c.api = in.startChild(t, "api", instanceEnv)
	return c
}

// startIngest bật tiến trình ingest với thư mục trạng thái riêng của nó. Riêng, để bản khởi động lại
// lúc PostgreSQL chết chỉ có đúng tệp bản chụp mà chính ingest đã ghi, như trên một máy của nó.
func (c *cluster) startIngest(t *testing.T, env ...string) *child {
	t.Helper()
	return c.in.startChild(t, "ingest", append([]string{instanceEnv, "SIEM_STATE_DIR=" + c.ingestState}, env...)...)
}

// answer là đáp án của một đợt tấn công.
type answer struct {
	ip     string // IP kẻ tấn công, đọc từ tệp đáp án của loggen
	events int    // số dòng đã gửi
	failed int    // số lần đăng nhập hỏng, tức số sự kiện luật phải đếm
}

// attackSeed cố định để mọi lượt gửi cùng một đợt.
const attackSeed = 7

// attack sinh một đợt dò mật khẩu bằng loggen, gửi qua cửa HTTP tới khi được 200 (loggen tự gửi lại
// khi 503), và trả đáp án. Giờ sự kiện nằm trọn trong một cửa sổ 5 phút đã đóng: đợt bị cắt đôi ở
// ranh cửa sổ sẽ ra hai cảnh báo hay không cảnh báo nào, tuỳ giờ chạy bài.
func (c *cluster) attack(t *testing.T) answer {
	t.Helper()
	sc, ok := loggen.ScenarioByName("ssh-bruteforce")
	if !ok {
		t.Fatal("loggen không còn kịch bản ssh-bruteforce")
	}
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-9 * time.Minute)
	recs := sc.Build(start, rand.New(rand.NewPCG(attackSeed, 0))) //nolint:gosec // G404: dữ liệu thử lặp lại được
	want := answer{events: len(recs)}
	in := make(chan loggen.Record, len(recs))
	for _, r := range recs {
		if strings.HasPrefix(r.Message, "Failed password") {
			want.failed++
		}
		in <- r
	}
	close(in)

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(c.in.token), 0o600); err != nil {
		t.Fatal(err)
	}
	sender, err := loggen.NewHTTPSender(loggen.HTTPConfig{
		URL: "https://" + c.ingest.http + "/ingest", TokenFile: tokenFile, CAFile: c.in.pki.CAFile,
		Batch: 100, Clients: 1, Resend: 1, Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var truth bytes.Buffer
	if _, err := sender.Send(ctx, &truth, loggen.RFC5424{}, in); err != nil {
		t.Fatalf("gửi đợt tấn công qua HTTP: %v", err)
	}
	for dec := json.NewDecoder(&truth); dec.More(); {
		var line loggen.TruthLine // dòng tóm tắt lô cũng giải vào đây, với SrcIP rỗng
		if err := dec.Decode(&line); err != nil {
			t.Fatalf("đọc tệp đáp án: %v", err)
		}
		if line.SrcIP != "" {
			want.ip = line.SrcIP
		}
	}
	if want.ip == "" || want.failed < 10 {
		t.Fatalf("đáp án không đủ để thử luật: %+v", want)
	}
	t.Logf("đợt tấn công: IP %s, %d dòng, %d lần đăng nhập hỏng, giờ sự kiện từ %s", want.ip, want.events, want.failed, start.Format(time.TimeOnly))
	return want
}

// apiAlert là phần của một cảnh báo trả về từ REST mà bài cần so.
type apiAlert struct {
	RuleID     string `json:"rule_id"`
	EventCount int    `json:"event_count"`
	Entity     []struct {
		Field string `json:"field"`
		Value string `json:"value"`
	} `json:"entity"`
}

// alerts gọi GET /v1/alerts như người trực, trả mã HTTP và, khi 200, danh sách cảnh báo.
func (c *cluster) alerts(t *testing.T) (int, []apiAlert) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.api.api+"/v1/alerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Alerts []apiAlert `json:"alerts"`
	}
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("đọc thân /v1/alerts: %v", err)
		}
	}
	return resp.StatusCode, body.Alerts
}

// waitAlert chờ API trả đúng một cảnh báo đã đếm đủ đợt tấn công, rồi so luật, thực thể và số đếm.
// Hai cảnh báo trở lên là hỏng ngay: số đó không bao giờ giảm lại.
func (c *cluster) waitAlert(t *testing.T, want answer) {
	t.Helper()
	var code int
	var got []apiAlert
	// jobs chạy mỗi phút một lần; hạn đủ cho vài lượt sau khi kho sống lại.
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		code, got = c.alerts(t)
		if len(got) > 1 {
			t.Fatalf("có %d cảnh báo, muốn đúng một: %+v", len(got), got)
		}
		if len(got) == 1 && got[0].EventCount >= want.failed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 3 phút: API trả %d %+v, muốn một cảnh báo đếm %d", code, got, want.failed)
		}
	}
	type row struct {
		Rule, Entity string
		Count        int
	}
	var entity []string
	for _, e := range got[0].Entity {
		entity = append(entity, e.Field+"="+e.Value)
	}
	if diff := cmp.Diff(row{"do-mat-khau", "src_endpoint.ip=" + want.ip, want.failed},
		row{got[0].RuleID, strings.Join(entity, ","), got[0].EventCount}); diff != "" {
		t.Errorf("cảnh báo (-đáp án +API):\n%s", diff)
	}
}

// waitStored chờ kho có đủ mọi dòng của đợt, đếm theo event_id khác nhau.
func (c *cluster) waitStored(t *testing.T, want answer) {
	t.Helper()
	eventually(t, "kho có đủ sự kiện của đợt", 3*time.Minute, func() bool {
		_, unique := c.reader.stored(t)
		return unique >= uint64(want.events) //nolint:gosec // G115: không âm
	})
	if rows, unique := c.reader.stored(t); unique != uint64(want.events) { //nolint:gosec // G115: không âm
		t.Errorf("kho có %d dòng, %d sự kiện khác nhau, đã gửi %d", rows, unique, want.events)
	}
}

// dependencyUp là tên chuỗi số siem_dependency_up của một target với một hệ.
func dependencyUp(target, dependency string) string {
	return fmt.Sprintf("siem_dependency_up{dependency=%q,target=%q}", dependency, target)
}

// hold giữ lúc hệ dependency bị dừng tới đủ d kể từ since. Mỗi giây nó đòi mọi tiến trình trong procs
// (tên target → tiến trình) còn sống, /healthz và /readyz 200 (ADR-0029), và ghi lại tiến trình nào đã
// báo hệ đó chết. Hết giờ thì tiến trình nào cũng phải đã báo: không thì công tắc không cắt gì cả, và
// bài chẳng thử được gì.
func hold(t *testing.T, since time.Time, d time.Duration, dependency string, procs map[string]*child) {
	t.Helper()
	down := map[string]bool{}
	for {
		for target, p := range procs {
			select {
			case <-p.done:
				t.Fatalf("%s thoát trong lúc %s bị dừng:\n%s", target, dependency, tail(p.out.String(), 30))
			default:
			}
			for _, path := range []string{"/healthz", "/readyz"} {
				if code, body := httpGet(t, "http://"+p.admin+path); code != http.StatusOK {
					t.Fatalf("%s %s = %d %s sau %s %s bị dừng, muốn 200 suốt", target, path, code, body, time.Since(since).Round(time.Second), dependency)
				}
			}
			if v, ok := p.gauge(t, dependencyUp(target, dependency)); ok && v == 0 {
				down[target] = true
			}
		}
		if time.Since(since) >= d && len(down) == len(procs) {
			return
		}
		// Lượt ngắn: tiến trình chỉ báo từ lần dùng thật, nên cho thêm một nhịp của jobs trước khi kết luận.
		if time.Since(since) >= d+90*time.Second {
			t.Fatalf("sau %s: mới có %v báo %s chết, muốn đủ %d tiến trình", time.Since(since).Round(time.Second), down, dependency, len(procs))
		}
		time.Sleep(time.Second)
	}
}

// waitUp chờ mọi tiến trình trong procs báo hệ dependency đã sống lại.
func waitUp(t *testing.T, dependency string, procs map[string]*child) {
	t.Helper()
	for target, p := range procs {
		eventually(t, target+" báo "+dependency+" sống lại", 2*time.Minute, func() bool {
			v, ok := p.gauge(t, dependencyUp(target, dependency))
			return ok && v == 1
		})
	}
}

// TestE2E_BruteForce_F07: một đợt dò mật khẩu gửi qua HTTP ra đúng một cảnh báo ở REST, đúng IP kẻ
// tấn công của tệp đáp án và đếm đủ số lần sai (bài thoát 1).
func TestE2E_BruteForce_F07(t *testing.T) {
	c := startCluster(t, door(t))
	want := c.attack(t)
	c.waitStored(t, want)
	c.waitAlert(t, want)
}

// TestE2E_ClickHouseDown_F04: ClickHouse chết thì cửa nhận vẫn 200, API vẫn trả lời, không tiến trình
// nào chết; kho sống lại thì đủ dòng và đúng một cảnh báo, không ai khởi động lại gì (bài thoát 2).
func TestE2E_ClickHouseDown_F04(t *testing.T) {
	c := startCluster(t, door(t))
	c.sink.tell(t, "cut clickhouse")
	c.jobs.tell(t, "cut clickhouse")
	since := time.Now()
	want := c.attack(t)

	// jobs không báo phụ thuộc ClickHouse (TD ghi ở sổ nợ), nên chỉ event-sink được hỏi.
	hold(t, since, downtime(t), "clickhouse", map[string]*child{"event-sink": c.sink})
	if rows, _ := c.reader.stored(t); rows != 0 {
		t.Fatalf("kho có %d dòng trong lúc ClickHouse bị dừng: công tắc không cắt đường ghi", rows)
	}
	if code, got := c.alerts(t); code != http.StatusOK || len(got) != 0 {
		t.Errorf("GET /v1/alerts = %d %+v, muốn 200 và chưa có cảnh báo", code, got)
	}

	c.sink.tell(t, "restore clickhouse")
	c.jobs.tell(t, "restore clickhouse")
	c.waitStored(t, want)
	c.waitAlert(t, want)
	waitUp(t, "clickhouse", map[string]*child{"event-sink": c.sink})
}

// TestE2E_PostgresDown_INV15: PostgreSQL chết thì đường nhận và lưu vẫn chạy, kể cả khi ingest khởi
// động lại giữa lúc đó (INV-15); API trả 503 và chưa có cảnh báo. PostgreSQL sống lại thì cảnh báo
// ra, đúng một (bài thoát 3).
func TestE2E_PostgresDown_INV15(t *testing.T) {
	c := startCluster(t, door(t))
	for _, p := range []*child{c.ingest, c.normalizer, c.jobs, c.api} {
		p.tell(t, "cut postgres")
	}
	since := time.Now()
	c.ingest.kill(t)
	c.ingest = c.startIngest(t, cutEnv+"=postgres")

	want := c.attack(t)
	eventually(t, "API trả 503 khi PostgreSQL bị dừng", time.Minute, func() bool {
		code, _ := c.alerts(t)
		return code == http.StatusServiceUnavailable
	})
	hold(t, since, downtime(t), "postgres", map[string]*child{"jobs": c.jobs, "api": c.api})
	c.waitStored(t, want) // trong lúc PostgreSQL vẫn chết
	if code, _ := c.alerts(t); code != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/alerts = %d sau khi giữ, muốn 503: công tắc không còn cắt", code)
	}

	for _, p := range []*child{c.ingest, c.normalizer, c.jobs, c.api} {
		p.tell(t, "restore postgres")
	}
	c.waitAlert(t, want)
	waitUp(t, "postgres", map[string]*child{"jobs": c.jobs, "api": c.api})
}

// TestE2E_KafkaStartsLate: normalizer và event-sink bật khi chưa tới được Kafka, chờ ít nhất 2 phút,
// báo siem_dependency_up 0; Kafka tới được thì chúng tự làm tiếp và báo 1, không ai khởi động lại gì.
func TestE2E_KafkaStartsLate(t *testing.T) {
	c := startCluster(t, door(t), cutEnv+"=kafka")
	readers := map[string]*child{"normalizer": c.normalizer, "event-sink": c.sink}
	since := time.Now()
	want := c.attack(t) // ingest tới được Kafka nên vẫn nhận; dữ liệu chờ trong topic

	hold(t, since, max(downtime(t), 2*time.Minute), "kafka", readers)
	if rows, _ := c.reader.stored(t); rows != 0 {
		t.Fatalf("kho có %d dòng khi hai tiến trình đọc chưa tới được Kafka", rows)
	}

	c.normalizer.tell(t, "restore kafka")
	c.sink.tell(t, "restore kafka")
	c.waitStored(t, want)
	waitUp(t, "kafka", readers)
	c.waitAlert(t, want)
}
