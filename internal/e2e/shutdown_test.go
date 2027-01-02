//go:build integration

package e2e_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kadm"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Tắt có thứ tự trên tiến trình thật nhận SIGTERM thật (LLD 15c mục 3.5). Thứ tự và từng giây của nó được kiểm bằng đồng hồ
// giả ở internal/app/shutdown_test.go; ở đây kiểm điều đồng hồ giả không nói được: dưới tải, qua TLS và Kafka thật.

// drainDelay là khoảng chờ mà các bài này bật lại; newInstall đặt 0 cho mọi bài khác.
const drainDelay = 8 * time.Second

// withDrain là dòng môi trường bật khoảng chờ đó.
const withDrain = "SIEM_SHUTDOWN_DRAIN_DELAY=8s"

// Tải của bài dưới: mỗi người gửi nối đuôi các lô, mỗi lô một mã riêng, không bao giờ gửi lại.
const (
	termSenders = 8
	termLines   = 20
)

// termBatch là một lô đã gửi và kết cục của nó.
type termBatch struct {
	id      string
	lines   []string
	start   time.Time
	end     time.Time
	status  int   // 0 khi không có câu trả lời
	closing bool  // máy chủ bảo đóng kết nối
	err     error // lỗi của kết nối; nil khi có câu trả lời
}

// sendUntilRefused gửi lô nối đuôi tới khi một lô không có câu trả lời, tức cổng đã đóng, và trả mọi lô. Mỗi người gửi giữ kết
// nối của riêng mình như HAProxy giữ kết nối tới máy phía sau. Yêu cầu không có GetBody nên http.Transport không lặng lẽ gửi
// lại hộ: mọi lỗi kết nối đều hiện ra (bài học 14 của giai đoạn 3C).
func sendUntilRefused(ctx context.Context, client *http.Client, url, token string, sender int) []termBatch {
	var out []termBatch
	for n := 0; ctx.Err() == nil; n++ {
		b := termBatch{id: fmt.Sprintf("term-%d-%d", sender, n)}
		for i := range termLines {
			b.lines = append(b.lines, fmt.Sprintf("<86>1 %s web01 sshd 1 - - Failed password for root from 45.9.1.2 port %d ssh2",
				time.Now().UTC().Format(time.RFC3339Nano), 1024+i))
		}
		b.start = time.Now()
		b.status, b.closing, b.err = postOnce(ctx, client, url, token, b.id, strings.Join(b.lines, "\n")+"\n")
		b.end = time.Now()
		out = append(out, b)
		if b.err != nil {
			return out
		}
	}
	return out
}

// postOnce gửi đúng một lần một lô tới cửa HTTP, và trả mã cùng việc máy chủ có bảo đóng kết nối không.
func postOnce(ctx context.Context, client *http.Client, url, token, batch, body string) (status int, closing bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return 0, false, err
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", batch)
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Close, err
}

// rawEvents đọc ingest.raw từ đầu tới hết chỗ hiện có và trả event_id của mọi bản ghi.
func (in *install) rawEvents(t *testing.T) map[ids.EventID]bool {
	t.Helper()
	topic := kafkax.NewNames(in.prefix).IngestRaw
	ends, err := testkit.Admin(t).ListEndOffsets(t.Context(), topic)
	if err != nil {
		t.Fatalf("hỏi điểm cuối của %s: %v", topic, err)
	}
	var left int64
	ends.Each(func(o kadm.ListedOffset) { left += o.Offset })
	consumer := testkit.Consumer(t, topic)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	found := map[ids.EventID]bool{}
	for left > 0 {
		fs := consumer.PollFetches(ctx)
		if err := fs.Err(); err != nil {
			t.Fatalf("đọc %s, còn %d bản ghi: %v", topic, left, err)
		}
		for _, r := range fs.Records() {
			var rec ingestv1.RawRecord
			if err := proto.Unmarshal(r.Value, &rec); err != nil {
				t.Fatalf("giải mã bản ghi: %v", err)
			}
			found[ids.EventID(rec.GetEventId())] = true
			left--
		}
	}
	return found
}

// TestIngest_SIGTERMUnderLoad_INV01: một ingest thật đang nhận tải thì bị SIGTERM. Trong 8 giây sau đó không yêu cầu nào lỗi,
// /readyz đã là 503, và câu trả lời bảo đóng kết nối; rồi cổng đóng, tiến trình thoát mã 0 trước hạn. Cuối cùng đối soát:
// mọi dòng của mọi lô đã trả 200, kể cả lô đang bay lúc cổng đóng, phải có trong ingest.raw (INV-01).
func TestIngest_SIGTERMUnderLoad_INV01(t *testing.T) {
	in := newInstall(t)
	c := in.startChild(t, "ingest", withDrain)
	client := in.httpsClient(t, termSenders)
	c.waitAccepting(t, client, in.token, "warmup")
	url := "https://" + c.http + "/ingest"

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	batches := make([][]termBatch, termSenders)
	var wg sync.WaitGroup
	for i := range batches {
		wg.Go(func() { batches[i] = sendUntilRefused(ctx, client, url, in.token, i) })
	}
	time.Sleep(2 * time.Second) // tải chạy đều trước khi tắt

	term := c.terminate(t)
	eventually(t, "/readyz thành 503", 2*time.Second, func() bool {
		code, _ := httpGet(t, "http://"+c.admin+"/readyz")
		return code == http.StatusServiceUnavailable
	})
	if seen := time.Since(term); seen > time.Second {
		t.Errorf("/readyz thành 503 sau %v, muốn ngay", seen)
	}
	select {
	case <-c.done:
	case <-time.After(30 * time.Second):
		t.Fatal("tiến trình con còn sống 30 giây sau SIGTERM")
	}
	took := time.Since(term)
	if c.err != nil {
		t.Errorf("tiến trình con thoát %v, muốn mã 0", c.err)
	}
	if took < drainDelay {
		t.Errorf("thoát sau %v, sớm hơn khoảng chờ %v", took, drainDelay)
	}
	wg.Wait()

	stored := in.rawEvents(t)
	installUUID := uuid.MustParse(installID)
	var acked, draining, lines, missing, refused int
	for _, sender := range batches {
		for _, b := range sender {
			at := b.start.Sub(term)
			if b.status != http.StatusOK {
				refused++
				// Dư một giây cho sai lệch giữa đồng hồ của bài và lúc tiến trình con thật sự đóng cổng.
				if b.end.Sub(term) < drainDelay-time.Second {
					t.Errorf("lô %s gửi ở giây %.1f: mã %d, lỗi %v; muốn 200 trong cả khoảng chờ", b.id, at.Seconds(), b.status, b.err)
				}
				continue
			}
			acked++
			if at > time.Second && !b.closing {
				t.Errorf("lô %s gửi ở giây %.1f: 200 mà không kèm Connection: close", b.id, at.Seconds())
			}
			if at > 0 {
				draining++
			}
			for i, line := range b.lines {
				lines++
				if !stored[ids.HTTPEventID(installUUID, "web-01", b.id, uint64(i), []byte(line))] { //nolint:gosec // G115: chỉ số không âm
					missing++
				}
			}
		}
	}
	if missing > 0 {
		t.Errorf("%d trên %d dòng đã trả 200 không có trong ingest.raw (INV-01)", missing, lines)
	}
	if draining < termSenders*10 {
		t.Errorf("chỉ %d lô được nhận trong khoảng chờ: bài chưa thử gì", draining)
	}
	t.Logf("%d lô được 200 (%d sau SIGTERM), %d dòng, thiếu %d; %d lô cuối không được nhận; thoát sau %v",
		acked, draining, lines, missing, refused, took.Round(time.Millisecond))
}

// TestIngest_SIGTERMWhileKafkaStalled_INV01: Kafka nghẽn từ trước khi SIGTERM và không tỉnh lại. Tiến trình vẫn phải thoát trong
// hạn 30 giây, bằng mã lỗi, và nói còn bao nhiêu bản ghi chưa được xác nhận; không lô nào trong đó được trả 200.
func TestIngest_SIGTERMWhileKafkaStalled_INV01(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	c := in.startChild(t, "ingest", withDrain)
	client := in.httpsClient(t, 1)
	c.waitAccepting(t, client, in.token, "warmup")
	c.tell(t, "stall kafka")

	statuses := make(chan string, 1)
	go func() {
		status, _, err := postOnce(t.Context(), client, "https://"+c.http+"/ingest", in.token, "stalled", strings.Repeat("x\n", 7))
		statuses <- fmt.Sprintf("%d %v", status, err)
	}()
	eventually(t, "lô nằm trong hàng đợi", 5*time.Second, func() bool {
		held, ok := c.gauge(t, "siem_ingest_queue_total_bytes")
		return ok && held > 0
	})
	term := c.terminate(t)
	out := c.exited(t, 35*time.Second)
	if took := time.Since(term); took < drainDelay || took > 31*time.Second {
		t.Errorf("thoát sau %v, muốn trong khoảng 8 tới 30 giây", took)
	}
	if got := <-statuses; got != "503 <nil>" {
		t.Errorf("lô gửi lúc Kafka nghẽn nhận %s, muốn 503", got)
	}
	if want := regexp.MustCompile(`drain ingest queue: 7 records \(\d+ bytes\) not confirmed by kafka`); !want.MatchString(out) {
		t.Errorf("tiến trình con không nói còn 7 bản ghi; log:\n%s", tail(out, 20))
	}
}

// progressStream mở luồng tiến độ của câu id ở cổng REST addr. Trả một kênh có giá trị mỗi khi một sự kiện tới và đóng khi
// luồng hết, như EventSource của trình duyệt nhìn thấy.
func (in *install) progressStream(t *testing.T, addr, id string) <-chan string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/searches/"+id+"/events", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+in.apiKey)
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // goroutine đọc luồng ở dưới đóng nó
	if err != nil {
		t.Fatalf("mở luồng tiến độ: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("mở luồng tiến độ: mã %d", resp.StatusCode)
	}
	events := make(chan string, 64)
	go func() {
		defer close(events)
		defer func() { _ = resp.Body.Close() }()
		for lines := bufio.NewScanner(resp.Body); lines.Scan(); {
			if name, ok := strings.CutPrefix(lines.Text(), "event: "); ok {
				events <- name
			}
		}
	}()
	return events
}

// TestRun_StreamDoesNotHoldShutdown: hai api thật, một câu tìm còn chạy rất lâu, và một người đang mở luồng tiến độ của nó ở
// api thứ nhất. Câu đó được cho là do một bản api khác nữa đang chạy (quyền chạy còn hạn trong PostgreSQL): hai api của bài
// chỉ đọc tiến độ, nên trạng thái đứng yên đúng như bài cần. SIGTERM api đó: luồng còn sống suốt khoảng chờ (đóng sớm thì trình duyệt nối lại
// đúng vào api đang tắt), rồi đóng ngay cùng cổng, tiến trình thoát mã 0 dưới 30 giây. Nối lại vào api kia thì vẫn theo được câu đó.
func TestRun_StreamDoesNotHoldShutdown(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	first, second := in.startChild(t, "api", withDrain), in.startChild(t, "api")
	url := "http://" + first.api + "/v1/searches"
	posted := request(t, http.DefaultClient, http.MethodPost, url, in.apiKey, "application/json",
		`{"query":"class_uid=3002","earliest":"-1h","latest":"now"}`, http.StatusAccepted)
	var created struct {
		SearchID string `json:"search_id"`
	}
	if err := json.Unmarshal([]byte(posted), &created); err != nil {
		t.Fatalf("POST /v1/searches trả %q: %v", posted, err)
	}
	eventually(t, "câu tìm chạy xong lần đầu", 30*time.Second, func() bool {
		var state string
		in.sql(t, "SELECT state FROM siem.searches", &state)
		return state == "done"
	})
	in.sql(t, `UPDATE siem.searches SET state = 'running', lease = gen_random_uuid(), lease_until = now() + interval '10 minutes', finished_at = NULL`)
	events := in.progressStream(t, first.api, created.SearchID)
	if name := <-events; name != "progress" {
		t.Fatalf("sự kiện đầu %q, muốn progress: câu phải còn chạy", name)
	}

	term := first.terminate(t)
	var during int // sự kiện tới sau SIGTERM
	for name := range events {
		during++
		if name == "done" {
			t.Error("câu tìm đã xong: bài cần một câu còn chạy")
		}
	}
	closed := time.Since(term)
	if closed < drainDelay-time.Second || during < 5 {
		t.Errorf("luồng đóng sau %v với %d sự kiện, muốn sống suốt khoảng chờ 8 giây", closed, during)
	}
	// Không ai bảo luồng dừng thì http.Server.Shutdown chờ nó tới hết hạn 10 giây của cửa api rồi cắt ngang.
	if closed > drainDelay+3*time.Second {
		t.Errorf("luồng đóng sau %v, muốn đóng ngay khi cổng đóng ở giây thứ 8", closed)
	}
	select {
	case <-first.done:
	case <-time.After(30*time.Second - closed):
		t.Fatal("api còn sống 30 giây sau SIGTERM: luồng tiến độ giữ việc tắt")
	}
	if first.err != nil {
		t.Errorf("api thoát %v, muốn mã 0", first.err)
	}
	t.Logf("luồng đóng sau %v (%d sự kiện), api thoát sau %v", closed.Round(time.Millisecond), during, time.Since(term).Round(time.Millisecond))

	again := in.progressStream(t, second.api, created.SearchID)
	select {
	case name := <-again:
		if name != "progress" {
			t.Errorf("api thứ hai nói %q, muốn progress", name)
		}
	case <-time.After(10 * time.Second):
		t.Error("nối lại vào api thứ hai mà không thấy sự kiện nào")
	}
}
