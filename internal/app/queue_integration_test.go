//go:build integration

package app_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/source"
)

// sampleOf đọc giá trị của đúng một chuỗi số trong thân /metrics, ví dụ `siem_queue_stopped{topic="t"}`;
// ok = false khi chuỗi đó vắng.
func sampleOf(body, series string) (v float64, ok bool) {
	for line := range strings.Lines(body) {
		if rest, found := strings.CutPrefix(line, series+" "); found {
			v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			return v, err == nil
		}
	}
	return 0, false
}

// Cả chương trình: ingest và normalizer trong một tiến trình cùng phơi số đo hàng đợi của topic mình ghi,
// không trùng tên nhau. PostgreSQL chết thì log vẫn vào kho và phép đo vẫn chạy: đường nhận chỉ phụ thuộc
// Kafka (INV-15). Bài cũng canh chỗ ghép của từng target: producer mang Hook của đúng phép đo, và phép đo
// hỏi đúng nhóm đọc.
func TestFill_PostgresDown_INV15(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	seedSource(t, db, web01)
	dsn, postgres := behind(t, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	names := kafkax.NewNames(testkit.Name(t, "fill") + "-")
	createTopics(t, identity.Profile, names, nil,
		names.IngestRaw, names.EventsNorm, names.Alert, names.IngestRawDLQ, names.EventsNormDLQ)
	a := newAllTargets(t,
		"SIEM_INSTALL_ID="+identity.ID.String(),
		"SIEM_INSTALL_PROFILE="+string(identity.Profile),
		"SIEM_KAFKA_TOPIC_PREFIX="+strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
		"SIEM_CLICKHOUSE_ADDR="+strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_POSTGRES_DSN="+dsn,
		"SIEM_API_POSTGRES_DSN="+apiDSN(t, dsn))
	seedCert(t, db, "web-01", a.web)
	adm, logs, stop := a.run(t)
	waitUntil(t, "/readyz 200", func() bool { code, _ := adm.get("/readyz"); return code == http.StatusOK })

	topics := []string{names.IngestRaw, names.EventsNorm}
	series := func(name, topic string) string { return "siem_queue_" + name + `{topic="` + topic + `"}` }
	empty := func() bool { // cả hai hàng đợi trống hẳn
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			if v, ok := sampleOf(body, series("fill_ratio", topic)); !ok || v != 0 {
				return false
			}
		}
		return true
	}
	waitUntil(t, "cả hai topic đã đo xong lần đầu", func() bool {
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			if stopped, ok := sampleOf(body, series("stopped", topic)); !ok || stopped != 0 {
				return false
			}
		}
		return true
	})
	if _, body := adm.get("/metrics"); !empty() {
		t.Errorf("chưa có log nào mà mức đầy khác 0:\n%s", grep(body, "siem_queue_fill_ratio"))
	}
	_, body := adm.get("/metrics")
	if v, ok := sampleOf(body, "siem_disk_usable_bytes"); !ok || v <= 0 {
		t.Errorf("siem_disk_usable_bytes = %v, %v; muốn chỗ trống của ổ Kafka:\n%s", v, ok, grep(body, "siem_disk"))
	}

	postgres.Cut()
	cut := time.Now()
	waitUntil(t, `/readyz nói postgres "down"`, func() bool {
		_, body := adm.get("/readyz")
		return strings.Contains(body, `"postgres":"down"`)
	})
	conn := dialSyslog(t, logValue(logs, "syslog tls listening", "addr"), a.pki, a.web)
	// Mỗi vòng gửi một dòng lúc cả hai hàng đợi trống. Mức đầy lên trên 0 mà chưa có lần đo nào mới thì chỉ
	// có thể do producer tự báo; một lần đo chen vào giữa thì thử vòng nữa.
	counted := map[string]bool{}
	lines := 0
	for ; len(counted) < len(topics); lines++ {
		if lines == 6 {
			t.Fatalf("sau %d dòng, chỉ các topic %v có mức đầy tăng trước lần đo kế: producer của target không báo cho phép đo", lines, counted)
		}
		waitUntil(t, "hai nhóm đọc hết thì mức đầy về 0", empty)
		sent := time.Now()
		sendLine(t, conn, lines)
		waitUntil(t, "mức đầy tăng, hay một lần đo mới", func() bool {
			_, body := adm.get("/metrics")
			measured := false
			for _, topic := range topics {
				age, _ := sampleOf(body, series("measure_age_seconds", topic))
				if age < time.Since(sent).Seconds() {
					measured = true
				} else if v, _ := sampleOf(body, series("fill_ratio", topic)); v > 0 {
					counted[topic] = true
				}
			}
			return measured || len(counted) == len(topics)
		})
	}
	waitUntil(t, "hai nhóm đọc hết thì mức đầy về 0", empty)
	waitUntil(t, "mọi dòng thành sự kiện khi PostgreSQL chết", func() bool { return endOffsets(t, names.EventsNorm) == int64(lines) })
	waitUntil(t, "một lần đo mới sau khi PostgreSQL chết, có giờ của bản ghi vừa ghi", func() bool {
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			age, ok := sampleOf(body, series("measure_age_seconds", topic))
			held, kept := sampleOf(body, series("held_hours", topic))
			if !ok || age >= time.Since(cut).Seconds() || !kept || held > 0.1 {
				return false
			}
		}
		return true
	})
	if err := stop(); err != nil {
		t.Errorf("Run khi tắt = %v, muốn nil", err)
	}
}

// seedToken cấp cho nguồn sourceID một token mà bài biết giá trị, như `siemctl token create`.
func seedToken(t *testing.T, admin logging.Secret, sourceID string) (token string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	token = source.NewToken()
	if err := source.NewStore(conn, normalize.ParserNames()).AddIdentity(t.Context(), source.KindToken, source.Sum([]byte(token)), sourceID); err != nil {
		t.Fatalf("tạo token của %s: %v", sourceID, err)
	}
	return token
}

// randomLines trả một lô n dòng sshd, mỗi dòng dài khoảng size ký tự ngẫu nhiên nên nén gần như không nhỏ đi.
func randomLines(n, size int) string {
	var b strings.Builder
	raw := make([]byte, size*3/4)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for range n {
		_, _ = rand.Read(raw) // crypto/rand.Read không bao giờ trả lỗi
		b.WriteString("<86>1 " + now + " web-01 sshd 1 - - " + base64.RawStdEncoding.EncodeToString(raw) + "\n")
	}
	return b.String()
}

// sender gửi lô qua cửa HTTP, và gửi lại đúng lô đó tới khi được 200, như một bộ chuyển log.
type sender struct {
	client *http.Client
	url    string
	token  string
}

// newSender dựng sender nói chuyện với cửa HTTP ở addr, tin CA của pki.
func newSender(t *testing.T, pki *testkit.PKI, addr, token string) sender {
	t.Helper()
	pem, err := os.ReadFile(pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return sender{client: &http.Client{Transport: tr, Timeout: 40 * time.Second}, url: "https://" + addr + "/ingest", token: token}
}

// post gửi một lô một lần. full là 503 vì hàng đợi gần đầy, phân biệt với 503 của một lúc bận.
func (s sender) post(ctx context.Context, batch, body string) (code int, full bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, strings.NewReader(body))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Idempotency-Key", batch)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") == "30", err
}

// fullestUnread trả số byte chưa đọc của partition đầy nhất, và đòi Kafka chưa được phép xoá gì trong phần đó: nó xoá từ đoạn cũ nhất và luôn để lại ít nhất limit byte, nên phần chưa đọc còn dưới limit là chưa bị đụng. Mọi bản ghi của bài cùng cỡ, nên chia cỡ theo số
// bản ghi là đúng.
func fullestUnread(t *testing.T, insp *kafkax.Inspector, group, topic string, limit int64) (fullest int64) {
	t.Helper()
	committed := func() map[int32]int64 {
		read, err := insp.Committed(t.Context(), group, topic)
		if err != nil {
			t.Fatalf("Committed: %v", err)
		}
		return read
	}
	// Hỏi "đã đọc tới đâu" cả trước lẫn sau: nhóm đọc thêm rồi Kafka xoá đúng phần vừa đọc, giữa hai câu hỏi, không phải là mất gì.
	before := committed()
	sizes, err := insp.Sizes(t.Context(), topic)
	if err != nil {
		t.Fatalf("Sizes: %v", err)
	}
	bounds, err := insp.Bounds(t.Context(), topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	after := committed()
	for p, size := range sizes.Bytes {
		unread := size * (bounds.End[p] - max(before[p], bounds.Start[p])) / max(1, bounds.End[p]-bounds.Start[p])
		fullest = max(fullest, unread)
		if unread >= limit || bounds.Start[p] > after[p] {
			t.Errorf("%s partition %d còn %d byte chưa đọc trên trần %d; đã đọc tới %d, offset đầu %d: Kafka được phép xoá phần chưa đọc",
				topic, p, unread, limit, after[p], bounds.Start[p])
		}
	}
	return fullest
}

// TestQueue_StopsBothWriters_INV01 (bài thoát 2 của giai đoạn 2): ClickHouse chết và log vẫn tới. events.norm
// gần đầy thì normalizer dừng, rồi ingest.raw gần đầy thì ingest dừng: người gửi nhận 503 kèm giờ gửi lại.
// Không partition nào của hai topic chạm trần dung lượng, là lúc Kafka bắt đầu xoá, dù người gửi cứ thử
// tiếp. /readyz vẫn 200 và nói vì sao. ClickHouse sống lại thì cả hai tự chạy tiếp, và mọi dòng đã nhận 200
// có trong kho.
//
// Bản cài khai 1 EPS, nên mỗi partition nhỏ nhất có thể: 6 MB ở ingest.raw, 12 MB ở events.norm.
func TestQueue_StopsBothWriters_INV01(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	// Bài gửi hết tốc lực để làm đầy hàng đợi, nên nguồn của nó khai hạn mức cao nhất: không thì cửa trả 429 trước.
	loud := web01
	loud.MaxBytesPerSecond = source.MaxBytesPerSecond
	seedSource(t, db, loud)
	token := seedToken(t, db, "web-01")
	names := kafkax.NewNames(testkit.Name(t, "full") + "-")
	limits := map[string]int64{}
	small := kafkax.Topics(names, identity.Profile, kafkax.Load{EPS: 1, LogBytes: 100})
	createTopics(t, identity.Profile, names, func(s *kafkax.TopicSpec) {
		for _, want := range small {
			if want.Name == s.Name {
				*s = want
				limits[s.Name] = s.RetentionBytes
			}
		}
	}, names.IngestRaw, names.EventsNorm, names.Alert, names.IngestRawDLQ, names.EventsNormDLQ)
	store := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	a := newAllTargets(t,
		"SIEM_INSTALL_ID="+identity.ID.String(),
		"SIEM_INSTALL_PROFILE="+string(identity.Profile),
		"SIEM_INSTALL_DESIGN_EPS=1",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=100",
		"SIEM_KAFKA_TOPIC_PREFIX="+strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
		"SIEM_CLICKHOUSE_ADDR="+store.Addr(),
		"SIEM_POSTGRES_DSN="+testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_POSTGRES_DSN="+testkit.PostgresDSNAs(t, db, "siem_api", testkit.PostgresServicePassword).Reveal())
	seedCert(t, db, "web-01", a.web)
	adm, logs, stop := a.run(t)
	waitUntil(t, "/readyz 200", func() bool { code, _ := adm.get("/readyz"); return code == http.StatusOK })
	send := newSender(t, a.pki, logValue(logs, "http ingest listening", "addr"), token)

	store.Cut()
	const linesPerBatch = 32
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		pending = map[string]string{} // lô đang bị trả lại
		sent    int                   // số lô đã được 200
	)
	restored := make(chan struct{})
	// gentle: mỗi người gửi nhiều nhất một lô mỗi giây. Bật khi events.norm qua một nửa, tắt khi normalizer đã dừng.
	//
	// Phép đo tính trọn mẫu 10 giây chứa chỗ đang đọc. Gửi hết tốc lực thì một mẫu là 90% của partition 6 MB này; normalizer dừng gần cuối mẫu đó thì không ai đọc tiếp để con số giảm, nên cửa nhận đứng ở "90%" trong khi phần chưa đọc thật có lúc chỉ 3%. Với hàng đợi
	// cỡ thật thì mười giây ghi không đáng kể. Bốn lô mỗi giây là khoảng 35% mỗi mẫu: normalizer dừng ở đâu thì vẫn còn chỗ để hàng đợi đầy thật. Bật từ một nửa, vì một ingest.raw đang đầy đẩy events.norm lên thêm khoảng 36% trong vài giây.
	var gentle atomic.Bool
	for w := range 4 {
		wg.Go(func() {
			for n := 0; ; n++ {
				begun := time.Now()
				batch, body := fmt.Sprintf("b-%d-%d", w, n), randomLines(linesPerBatch, 16<<10)
				for stopped := false; ; {
					code, full, err := send.post(ctx, batch, body)
					if err != nil {
						t.Errorf("lô %s: %v", batch, err)
						return
					}
					mu.Lock()
					if code == http.StatusOK {
						sent++
						delete(pending, batch)
						mu.Unlock()
						break
					}
					if full {
						stopped = true
						pending[batch] = body
					}
					mu.Unlock()
					pause := 200 * time.Millisecond
					if stopped {
						pause = time.Second // người gửi thật chờ 30 giây; ở đây thử dày hơn để tìm khe
					}
					select {
					case <-time.After(pause):
					case <-ctx.Done():
						t.Errorf("lô %s chưa được 200 khi hết giờ", batch)
						return
					}
				}
				var rest time.Duration
				if gentle.Load() {
					rest = time.Until(begun.Add(time.Second))
				}
				select {
				case <-restored: // lô đang bị trả lại đã được nhận: xong
					return
				case <-time.After(rest):
				}
			}
		})
	}
	defer func() { cancel(); wg.Wait() }()

	paused := func() map[string]bool {
		_, body := adm.get("/readyz")
		return map[string]bool{
			"ingest":     strings.Contains(body, `"ingest":"kafka queue `+names.IngestRaw),
			"normalizer": strings.Contains(body, `"normalizer":"kafka queue `+names.EventsNorm),
		}
	}
	// Máy CI có thể chậm gấp nhiều lần máy dev, nên không đòi xong trong một khoảng cố định: chỉ đỏ khi mức đầy của cả hai hàng đợi đứng yên một phút.
	levels := func() string {
		_, metrics := adm.get("/metrics")
		norm, _ := sampleOf(metrics, `siem_queue_fill_ratio{topic="`+names.EventsNorm+`"}`)
		gentle.Store(norm >= 0.5 && !paused()["normalizer"])
		return grep(metrics, "siem_queue_fill_ratio{")
	}
	for last, since := "", time.Now(); ; time.Sleep(200 * time.Millisecond) {
		mu.Lock()
		all := len(pending) == 4
		mu.Unlock()
		if p := paused(); all && p["ingest"] && p["normalizer"] {
			break
		}
		if now := levels(); now != last {
			last, since = now, time.Now()
		}
		if time.Since(since) > time.Minute || ctx.Err() != nil {
			t.Fatalf("hai người ghi chưa cùng dừng: %v, mức đầy đứng yên %s:\n%s", paused(), time.Since(since).Round(time.Second), last)
		}
	}
	gentle.Store(false)
	code, body := adm.get("/readyz")
	t.Logf("/readyz khi cả hai dừng: %d %s", code, body)
	if code != http.StatusOK {
		t.Errorf("/readyz = %d khi hàng đợi đầy, muốn 200", code)
	}
	insp, err := kafkax.NewInspector(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()
	// Người gửi còn đập cửa qua ít nhất hai lần đo, và mẫu nào cũng phải an toàn. Mức đầy thì lấy đỉnh, không lấy một lúc: cửa nhận có thể vừa đóng vì một mẫu tính trọn, rồi lần đo sau mở lại và hàng đợi đầy tiếp.
	prefix := strings.TrimSuffix(names.IngestRaw, "ingest.raw")
	readers, peak := map[string]string{names.IngestRaw: normalize.Group, names.EventsNorm: sink.Group}, map[string]int64{}
	full := func() bool { return peak[names.IngestRaw] >= 25 && peak[names.EventsNorm] >= 25 }
	for begin := time.Now(); time.Since(begin) < 22*time.Second || !full() && time.Since(begin) < 2*time.Minute; time.Sleep(2 * time.Second) {
		for topic, reader := range readers {
			peak[topic] = max(peak[topic], 100*fullestUnread(t, insp, kafkax.Group(prefix, reader), topic, limits[topic])/limits[topic])
		}
	}
	t.Logf("đỉnh của phần chưa đọc, %% của trần: %v", peak)
	if !full() {
		t.Errorf("đỉnh mới %v%%: bài chưa làm hàng đợi đầy thật", peak)
	}

	close(restored)
	store.Restore()
	wg.Wait()
	want := strconv.Itoa(sent * linesPerBatch)
	waitUntilFor(t, "mọi dòng đã nhận 200 có trong kho: "+want, 2*time.Minute, func() bool {
		return strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT uniqExact(event_id) FROM "+a.database()+".events")) == want
	})
	waitUntil(t, "/readyz thôi nói đang dừng", func() bool { p := paused(); return !p["ingest"] && !p["normalizer"] })
	if err := stop(); err != nil {
		t.Errorf("Run khi tắt = %v, muốn nil", err)
	}
}
