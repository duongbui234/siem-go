//go:build integration

package e2e_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Cỡ của bài Kafka đứng. 12 nguồn, mỗi nguồn gửi nối đuôi các lô khoảng 2 MiB: bản gửi lại nào cũng
// bị giữ tới khi Kafka trả lời, nên trần 64 MiB của tiến trình đầy trong khoảng nửa phút, còn phần
// 8 MiB của từng nguồn không bao giờ đầy. Ít dòng và dòng dài: thứ cần thử là số byte bị giữ, còn
// 500 dòng ngắn mỗi lô làm bản -race tốn thêm tới 2 giây CPU mỗi yêu cầu khi máy đang bận, lẫn vào
// mốc 11 giây.
const (
	stallFor       = 60 * time.Second
	stallSources   = 12
	stallBatches   = 2
	stallLines     = 128
	stallLineBytes = 16 << 10
	// stallBatchBytes là số byte một lô chiếm trong trần: thân cộng phần cố định của mỗi dòng.
	stallBatchBytes = stallLines * (stallLineBytes + publish.LineOverhead)
	stallStagger    = 300 * time.Millisecond
	// stallSlowest là mốc của bài: không yêu cầu nào treo lâu hơn (hạn chờ Kafka là 10 giây).
	stallSlowest = 11 * time.Second
	// stallMaxHeap là mốc bộ nhớ: heap Go của tiến trình ingest trong lúc Kafka đứng. Đo cao nhất
	// được 155 MiB khi trần 64 MiB đầy (LLD 03 mục 3.7); mốc để dư cho máy chậm thu gom rác muộn.
	stallMaxHeap = 256 << 20
)

// answered là một câu trả lời của POST /ingest.
type answered struct {
	status     int
	retryAfter int // giây; 0 là không có header
	took       time.Duration
	// whileStalled: câu trả lời về tới trước khi Kafka được thông lại.
	whileStalled bool
}

// TestIngest_KafkaStalled60s_INV10 (bài thoát 6 của giai đoạn 1): Kafka đứng 60 giây trong lúc 12
// nguồn gửi qua HTTPS. Không yêu cầu nào treo quá 11 giây; mọi câu trả lời lúc đó là 503 kèm
// Retry-After, không có 200 và không có 429; khi trần 64 MiB đầy thì 503 ngay; /healthz và /readyz
// 200 suốt; heap của tiến trình ingest dưới mốc. Kafka tỉnh và nguồn gửi lại cùng mã lô thì kho có
// đủ từng sự kiện.
//
// ingest là tiến trình con, để số đo bộ nhớ là của riêng nó; normalizer và event-sink chạy trong
// tiến trình test và không bị nghẽn.
//
// Bài cố ý KHÔNG gọi t.Parallel: mốc 11 giây chỉ để dư 1 giây cho phần đọc thân và dựng bản ghi, mà
// phần đó chậm đi khi bài khác trong gói tranh CPU. Chạy chung với các bài giết tiến trình (mỗi bài
// năm tiến trình -race) đã ra 11,109 giây trên CI. Go chạy xong mọi bài tuần tự rồi mới thả các bài
// song song, nên lúc này trong gói chỉ có nó. Gói khác cũng không được chạy cùng lúc: chúng đã làm bài
// ra 11,38 giây trên CI, nên make test-integration để gói này chạy sau cùng, một mình.
func TestIngest_KafkaStalled60s_INV10(t *testing.T) {
	in := newInstall(t)
	tokens := make([]string, stallSources)
	for i := range tokens {
		name := fmt.Sprintf("load-%d", i)
		in.siemctl(t, "source", "create", name, "-parser", "sshd")
		tokens[i], _ = in.siemctl(t, "token", "create", name)
	}
	in.startTarget(t, "normalizer")
	sink := in.startTarget(t, "event-sink")
	front := in.startChild(t, "ingest")
	client := in.httpsClient(t, stallSources)
	url := "https://" + front.http + "/ingest"

	front.waitAccepting(t, client, tokens[0], "warmup")
	front.tell(t, "stall kafka")
	restored := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), stallFor+2*time.Minute)
	defer cancel()

	var (
		mu      sync.Mutex
		answers []answered
		wg      sync.WaitGroup
	)
	for i, token := range tokens {
		wg.Go(func() {
			// Các nguồn bắt đầu lệch nhau như ngoài đời: 12 lô 2 MiB đổ vào đúng cùng mili giây làm
			// bản -race mất gần 1 giây chỉ để dựng bản ghi, lẫn vào mốc 11 giây.
			time.Sleep(time.Duration(i) * stallStagger)
			for b := range stallBatches {
				body, batch := stallBody(), fmt.Sprintf("stall-%d-%d", i, b)
				// Gửi lại cùng mã lô và cùng thân tới khi được 200, như một bộ chuyển log.
				for {
					a, err := postBatch(ctx, client, url, token, batch, body)
					if err != nil {
						t.Errorf("lô %s: %v", batch, err)
						return
					}
					select {
					case <-restored:
					default:
						a.whileStalled = true
					}
					mu.Lock()
					answers = append(answers, a)
					mu.Unlock()
					if a.status == http.StatusOK {
						break
					}
					select {
					case <-ctx.Done():
						t.Errorf("lô %s chưa được 200 khi hết giờ", batch)
						return
					case <-time.After(time.Duration(max(a.retryAfter, 1)) * time.Second):
					}
				}
			}
		})
	}

	var maxHeap, maxQueued, maxRSS float64
	sawDown := false
	for start, tick := time.Now(), 0; time.Since(start) < stallFor; tick++ {
		maxHeap = max(maxHeap, front.metric(t, "go_memstats_heap_alloc_bytes"))
		maxQueued = max(maxQueued, front.metric(t, "siem_ingest_queue_total_bytes"))
		maxRSS = max(maxRSS, front.metric(t, "process_resident_memory_bytes"))
		if tick%4 == 0 {
			if code, body := httpGet(t, "http://"+front.admin+"/healthz"); code != http.StatusOK {
				t.Errorf("/healthz = %d %s sau %v nghẽn", code, body, time.Since(start))
			}
			code, body := httpGet(t, "http://"+front.admin+"/readyz")
			if code != http.StatusOK {
				t.Errorf("/readyz = %d %s sau %v nghẽn, muốn 200 suốt", code, body, time.Since(start))
			}
			sawDown = sawDown || strings.Contains(body, `"kafka":"down"`)
		}
		time.Sleep(250 * time.Millisecond)
	}
	close(restored) // đóng TRƯỚC khi thông: câu trả lời về sau đây không còn tính là "lúc nghẽn"
	front.tell(t, "restore kafka")
	wg.Wait()

	var stalled, fast int
	var slowest time.Duration
	for _, a := range answers {
		slowest = max(slowest, a.took)
		if a.status != http.StatusOK && (a.status != http.StatusServiceUnavailable || a.retryAfter < 1) {
			t.Errorf("câu trả lời %d, Retry-After %d; muốn 200 hay 503 kèm Retry-After", a.status, a.retryAfter)
		}
		if !a.whileStalled {
			continue
		}
		stalled++
		if a.status == http.StatusOK {
			t.Errorf("200 trong lúc Kafka đứng: chưa bền mà đã nhận (INV-01)")
		}
		if a.took < time.Second {
			fast++
		}
	}
	t.Logf("%d câu trả lời, %d lúc nghẽn (%d trả ngay); chậm nhất %v; heap cao nhất %.0f MiB, RSS %.0f MiB; đang giữ cao nhất %.0f MiB",
		len(answers), stalled, fast, slowest.Round(time.Millisecond), maxHeap/(1<<20), maxRSS/(1<<20), maxQueued/(1<<20))
	if slowest > stallSlowest {
		t.Errorf("yêu cầu chậm nhất %v, muốn không quá %v", slowest, stallSlowest)
	}
	// Không có câu trả lời ngay thì trần của tiến trình chưa đầy, và số đo bộ nhớ chưa chứng minh gì.
	if fast == 0 {
		t.Error("không có 503 nào trả ngay: trần 64 MiB chưa bao giờ đầy")
	}
	// Lô đã giao cho Kafka phải còn được đếm tới khi Kafka trả lời, dù handler đã thoát. Trả chỗ sớm
	// thì số này tụt xuống còn phần của các yêu cầu đang chờ.
	if maxQueued < publish.DefaultTotalQueueBytes-stallBatchBytes {
		t.Errorf("đang giữ cao nhất %.0f MiB, muốn gần trần %d MiB", maxQueued/(1<<20), publish.DefaultTotalQueueBytes>>20)
	}
	if maxHeap > stallMaxHeap {
		t.Errorf("heap cao nhất %.0f MiB, muốn không quá %d MiB", maxHeap/(1<<20), stallMaxHeap>>20)
	}
	if !sawDown {
		t.Error(`/readyz chưa lần nào nói kafka "down" trong 60 giây nghẽn`)
	}
	sink.waitEvents(t, stallSources*stallBatches*stallLines+1) // cộng một dòng của lô thử
}

// stallBody dựng thân một lô: stallLines dòng sshd đăng nhập hỏng, mỗi dòng stallLineBytes byte, giờ
// là giờ hiện tại để kho không xoá ngay. Các lô giống nội dung vẫn khác event_id vì khác nguồn hay
// khác mã lô.
func stallBody() []byte {
	var b strings.Builder
	b.Grow(stallLines * stallLineBytes)
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for i := range stallLines {
		line := fmt.Sprintf("<86>1 %s web01 sshd 2211 - - Failed password for root from 45.9.1.2 port %d ssh2 ", stamp, 40000+i)
		b.WriteString(line)
		b.WriteString(strings.Repeat("x", stallLineBytes-len(line)-1))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// postBatch gửi một lô và đo thời gian tới khi đọc xong câu trả lời.
func postBatch(ctx context.Context, client *http.Client, url, token, batch string, body []byte) (answered, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return answered{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", batch)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return answered{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return answered{}, err
	}
	a := answered{status: resp.StatusCode, took: time.Since(start)}
	a.retryAfter, _ = strconv.Atoi(resp.Header.Get("Retry-After"))
	return a, nil
}
