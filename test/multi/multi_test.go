//go:build multi

package multi

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/loggen"
)

// Mốc của các bài (LLD 15 mục 9.3).
const (
	revokeLimit  = 10 * time.Second // INV-09
	stallFor     = 60 * time.Second
	stallSlowest = 15 * time.Second // đúng bằng `timeout server` của HAProxy: quá nó là 504 thay vì 503 của ingest
	stallBack    = 30 * time.Second
	stallClients = 6
	killEPS      = 1000
	killBatch    = 5 // 200 yêu cầu mỗi giây: lô 100 dòng thì chỉ 10, và cú giết hiếm khi trúng một yêu cầu đang bay
	killSend     = 40 * time.Second
	killAt       = 10 * time.Second
	killFor      = 15 * time.Second
)

// TestMulti_NineRequestsOneConn: chín lô gửi lần lượt trên một kết nối TCP vẫn tới cả ba ingest, với HTTP/1.1 và HTTP/2. Đó
// là điều chia ở tầng 7 cho mà chia ở tầng 4 không cho (G3C-1). httptrace đếm kết nối thật đã dùng, vì chỉ đặt
// MaxConnsPerHost thì một kết nối bị đóng rồi mở lại vẫn lọt.
//
// leastconn không xoay vòng: gửi lần lượt thì lúc nào ba máy cũng cùng 0 yêu cầu dở, và HAProxy chọn gần như ngẫu nhiên. Đo 30
// lượt chín yêu cầu: máy ít nhất nhận từ 1 tới 3. Có lượt một máy không nhận gì là bình thường, nên gửi thêm chín nữa trên
// đúng kết nối đó, tối đa ba lượt; cả 27 yêu cầu cùng tránh một máy thì chia đã hỏng (ngẫu nhiên thì 1 trên 20.000 lần).
func TestMulti_NineRequestsOneConn(t *testing.T) {
	l := open(t)
	var acked []loggen.LedgerEntry
	for _, tt := range []struct {
		name string
		h2   bool
	}{{"HTTP/1.1", false}, {"HTTP/2", true}} {
		t.Run(tt.name, func(t *testing.T) {
			client, conns := l.client(t, 1, tt.h2), map[string]bool{}
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { conns[info.Conn.LocalAddr().String()] = true },
			})
			before := answered(t, http.StatusOK)
			sent, got := 0, [3]int{}
			for sent < 27 && min(got[0], got[1], got[2]) == 0 {
				for range 9 {
					b := batchOf("nine")
					r, err := send(ctx, client, balancedURL, l.token, b)
					if err != nil || r.status != http.StatusOK {
						t.Fatalf("lô %d: %d %s %v", sent, r.status, r.body, err)
					}
					if want := map[bool]int{false: 1, true: 2}[tt.h2]; r.proto != want {
						t.Fatalf("trả lời bằng HTTP/%d, muốn HTTP/%d", r.proto, want)
					}
					acked = append(acked, b)
					sent++
				}
				got = minus(answered(t, http.StatusOK), before)
			}
			t.Logf("%d yêu cầu, %d kết nối; mỗi ingest nhận %v", sent, len(conns), got)
			if len(conns) != 1 {
				t.Errorf("dùng %d kết nối, muốn 1: bài không thử điều nó nói", len(conns))
			}
			if got[0]+got[1]+got[2] != sent || min(got[0], got[1], got[2]) < 1 {
				t.Errorf("mỗi ingest nhận %v, muốn ba máy đều nhận và tổng là %d", got, sent)
			}
		})
	}
	l.reconcile(t, acked)
}

// TestMulti_WrongIngestCert_T21: ingest-2 đưa chứng chỉ của ingest-3, tức một máy khác trong cùng mạng, có chứng chỉ do đúng
// CA ký, đứng vào địa chỉ của nó. HAProxy không được gửi token và log cho máy đó: ingest-2 không nhận yêu cầu nào dù /readyz
// của nó là 200. Yêu cầu bị chia vào đó nhận 503 kèm Retry-After, vì HAProxy không thử máy khác khi tên trong chứng chỉ sai;
// gửi lại thì tới một trong hai máy kia.
func TestMulti_WrongIngestCert_T21(t *testing.T) {
	l := open(t)
	wrong := t.TempDir()
	if err := os.CopyFS(wrong, os.DirFS(l.certs)); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{".crt", ".key"} {
		raw, err := os.ReadFile(filepath.Join(l.certs, "ingest-3"+ext)) //nolint:gosec // G304: thư mục chứng chỉ của lab
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wrong, "ingest-2"+ext), raw, 0o600); err != nil { //nolint:gosec // G703: thư mục tạm của bài
			t.Fatal(err)
		}
	}
	// CopyFS không giữ quyền 0644 mà uid 65532 trong container cần.
	if err := os.Chmod(filepath.Join(wrong, "ingest-2.crt"), 0o644); err != nil { //nolint:gosec // G302: chứng chỉ là thứ công khai
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(wrong, "ca.crt"), 0o644); err != nil { //nolint:gosec // G302: như trên
		t.Fatal(err)
	}
	if _, _, err := l.run(t.Context(), []string{"MULTI_CERTS=" + wrong}, "replace", "ingest-2"); err != nil {
		t.Fatal(err)
	}
	l.script(t.Context(), t, "ready") // cả ba "UP": phép kiểm của HAProxy hỏi /readyz ở cổng khác, không qua TLS
	client, before := l.client(t, 1, true), answered(t, http.StatusOK)
	var acked []loggen.LedgerEntry
	refused := 0
	for b := batchOf("cert"); len(acked) < 12; {
		r, err := send(t.Context(), client, balancedURL, l.token, b)
		switch {
		case err == nil && r.status == http.StatusOK:
			acked = append(acked, b)
			b = batchOf("cert")
		case err == nil && r.status == http.StatusServiceUnavailable && r.retryAfter > 0 && refused < 24:
			refused++ // không chờ Retry-After: bài muốn nhiều yêu cầu bị chia vào ingest-2
		default:
			t.Fatalf("sau %d lô: %d %s %v", len(acked), r.status, r.body, err)
		}
	}
	got := minus(answered(t, http.StatusOK), before)
	t.Logf("mười hai lô, %d lần 503; mỗi ingest nhận %v", refused, got)
	if got[1] != 0 || got[0]+got[2] != 12 {
		t.Errorf("mỗi ingest nhận %v, muốn ingest-2 không nhận gì", got)
	}
	if refused == 0 {
		t.Error("không lần nào HAProxy thử ingest-2: bài không thử điều nó nói")
	}
	l.reconcile(t, acked)
}

// TestE2E_RevokeAcrossThreeIngest_INV09: thu một token bằng siemctl, rồi hỏi thẳng từng ingest cho tới khi cả ba trả 401. Hỏi
// thẳng chứ không qua HAProxy: qua đó thì một máy còn nhận token cũ bị che sau hai máy đã từ chối. Giờ đo từ trước khi lệnh
// chạy, khắt khe hơn lời hứa 10 giây. Token khác của cùng nguồn phải còn dùng được.
func TestE2E_RevokeAcrossThreeIngest_INV09(t *testing.T) {
	l := open(t)
	token, said := l.script(t.Context(), t, "ctl", "token", "create", sourceName)
	token = strings.TrimSpace(token)
	fields := strings.Fields(said) // "token <mã> of source bastion created; …"
	if len(fields) < 2 || token == "" {
		t.Fatalf("siemctl token create nói: %q", said)
	}
	client := l.client(t, 2, false)
	// until gửi bằng token mới tới ingest i cho tới khi nhận mã want, tối đa limit kể từ from. Mã nào khác while trước đó làm
	// hỏng bài. Trả quãng đã chờ.
	until := func(i, want, while int, from time.Time, limit time.Duration) time.Duration {
		for {
			r, err := send(t.Context(), client, direct(i), token, batchOf("revoke"))
			took := time.Since(from)
			switch {
			case err != nil:
				t.Errorf("ingest-%d: %v", i+1, err)
				return took
			case r.status == want:
				return took
			case r.status != while || took > limit:
				t.Errorf("ingest-%d trả %d sau %v, muốn %d trong %v", i+1, r.status, took, want, limit)
				return took
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// all chạy until cho cả ba máy cùng lúc.
	all := func(want, while int, from time.Time) (took [3]time.Duration) {
		var wg sync.WaitGroup
		for i := range took {
			wg.Go(func() { took[i] = until(i, want, while, from, revokeLimit) })
		}
		wg.Wait()
		return took
	}
	all(http.StatusOK, http.StatusUnauthorized, time.Now())
	if t.Failed() {
		t.Fatal("token mới không được cả ba ingest nhận: chưa có gì để thu")
	}

	revoked := time.Now()
	l.script(t.Context(), t, "ctl", "token", "revoke", fields[1])
	command := time.Since(revoked)
	took := all(http.StatusUnauthorized, http.StatusOK, revoked)
	t.Logf("lệnh thu chạy %v; ba ingest trả 401 sau %v", command.Round(time.Millisecond), took)

	for i := range 9 {
		for _, tt := range []struct {
			token string
			want  int
		}{{token, http.StatusUnauthorized}, {l.token, http.StatusOK}} {
			if r, err := send(t.Context(), client, balancedURL, tt.token, batchOf("after")); err != nil || r.status != tt.want {
				t.Errorf("qua HAProxy, lần %d: %d %v, muốn %d", i, r.status, err, tt.want)
			}
		}
	}
}

// TestE2E_KafkaStalled60s: cắt đường tới Kafka của cả ba ingest trong 60 giây. Trong lúc đó không máy nào bị loại (/readyz 200
// suốt, ADR-0029), mọi yêu cầu qua HAProxy nhận 503 của chính ingest kèm Retry-After trong 15 giây, không yêu cầu nào nhận
// 200 (INV-01). Nối lại thì mọi lô gửi lại cùng mã được 200 trong 30 giây, và kho có đủ.
func TestE2E_KafkaStalled60s(t *testing.T) {
	l := open(t)
	client := l.client(t, stallClients, false)
	var (
		mu    sync.Mutex
		acked []loggen.LedgerEntry
		// refused là các câu trả lời 503; slowest là câu chậm nhất, kể cả 200.
		refused int
		slowest time.Duration
	)
	for i := range ingestHosts { // kết nối tới Kafka đã mở sẵn, như một máy đang làm việc
		b := batchOf("warm")
		if r, err := send(t.Context(), client, direct(i), l.token, b); err != nil || r.status != http.StatusOK {
			t.Fatalf("ingest-%d trước khi cắt: %d %v", i+1, r.status, err)
		}
		acked = append(acked, b)
	}
	// each gọi script cho cả ba máy cùng lúc: cắt lần lượt thì có quãng một máy còn nhận.
	each := func(cmd string) {
		var wg sync.WaitGroup
		for _, n := range []string{"1", "2", "3"} {
			wg.Go(func() {
				if _, _, err := l.run(t.Context(), nil, cmd, n); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	each("cut-kafka")
	if t.Failed() {
		t.FailNow()
	}
	cut := time.Now()
	restoring, giveUp := make(chan struct{}), time.Time{} // giveUp đọc được sau khi restoring đóng

	var wg sync.WaitGroup
	for c := range stallClients {
		wg.Go(func() {
			b := batchOf(fmt.Sprintf("stall-%d", c))
			for {
				r, err := send(t.Context(), client, balancedURL, l.token, b)
				if err != nil {
					t.Errorf("lô %s: %v", b.Batch, err)
					return
				}
				during := true // câu trả lời về trước khi bắt đầu nối lại
				select {
				case <-restoring:
					during = false
				default:
				}
				mu.Lock()
				slowest = max(slowest, r.took)
				if r.status == http.StatusOK {
					acked = append(acked, b)
				} else {
					refused++
				}
				mu.Unlock()
				switch {
				case r.took > stallSlowest:
					t.Errorf("yêu cầu treo %v, muốn dưới %v", r.took, stallSlowest)
				case r.status == http.StatusOK && during:
					t.Errorf("200 sau %v mất Kafka: lô này nằm ở đâu? (INV-01)", time.Since(cut))
				case r.status == http.StatusOK:
					return
				case r.status != http.StatusServiceUnavailable || r.retryAfter < 1:
					t.Errorf("trả %d, Retry-After %d giây; muốn 503 kèm Retry-After", r.status, r.retryAfter)
				case strings.Contains(r.body, "No server available"):
					t.Error("503 do HAProxy trả: nó đã loại hết máy")
				}
				if !during && time.Now().After(giveUp) {
					t.Errorf("lô %s chưa được 200 sau %v nối lại", b.Batch, stallBack)
					return
				}
				time.Sleep(time.Duration(max(r.retryAfter, 1)) * time.Second)
			}
		})
	}

	var down [3]time.Duration // lần đầu thân /readyz của từng máy nói Kafka "down"
	for time.Since(cut) < stallFor {
		for i, host := range ingestHosts {
			code, body, err := get(t.Context(), http.DefaultClient, "http://"+host+":9464/readyz")
			if err != nil || code != http.StatusOK {
				t.Errorf("/readyz của ingest-%d = %d %v sau %v mất Kafka, muốn 200", i+1, code, err, time.Since(cut))
			}
			if down[i] == 0 && strings.Contains(body, `"kafka":"down"`) {
				down[i] = time.Since(cut).Round(time.Second)
			}
		}
		pause(t, time.Second)
	}
	giveUp = time.Now().Add(stallBack)
	close(restoring)
	restored := time.Now()
	each("restore-kafka")
	wg.Wait()
	back := time.Since(restored)
	for i, d := range down {
		if d == 0 {
			t.Errorf("thân /readyz của ingest-%d không lần nào nói Kafka down: HAProxy và keepalived không có gì để nhìn", i+1)
		}
	}
	lines, repeated := l.reconcile(t, acked)
	t.Logf("%d lần 503, câu chậm nhất %v; /readyz nói down sau %v; nối lại %v thì mọi lô được 200; kho đủ %d dòng, %d dòng lặp",
		refused, slowest.Round(time.Millisecond), down, back.Round(100*time.Millisecond), lines, repeated)
	if refused < stallClients {
		t.Errorf("chỉ %d lần 503: bài không thử điều nó nói", refused)
	}
}

// TestMulti_KillIngest: docker kill một ingest khi loggen đang gửi 1.000 sự kiện mỗi giây, bật lại sau 15 giây. loggen gửi
// lại lô nào chưa được 200 và phải xong với 0 lô bỏ; kho có đúng những dòng trong sổ của nó.
func TestMulti_KillIngest(t *testing.T) {
	l := open(t)
	dir := t.TempDir()
	bin, ledger := filepath.Join(dir, "loggen"), filepath.Join(dir, "so.jsonl")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/loggen") //nolint:gosec // G204: mã của repo
	build.Dir = l.root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build loggen: %v: %s", err, out)
	}
	// Dư hai phút cho các lần gửi lại; quá đó thì bị giết và bài đỏ.
	ctx, cancel := context.WithTimeout(t.Context(), killSend+2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-url", balancedURL, "-ca-file", filepath.Join(l.certs, "ca.crt"), //nolint:gosec // G204: binary vừa build
		"-token-file", filepath.Join(l.certs, sourceName+".token"), "-sources", "sshd", "-scenarios", "none",
		"-rate", strconv.Itoa(killEPS), "-batch", strconv.Itoa(killBatch), "-duration", killSend.String(), "-ledger", ledger)
	var said bytes.Buffer
	cmd.Stderr = &said
	before := answered(t, http.StatusOK)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pause(t, killAt)
	carried := minus(answered(t, http.StatusOK), before)
	l.kill(t, "ingest-2")
	pause(t, killFor)
	l.script(t.Context(), t, "start", "ingest-2")
	err := cmd.Wait()
	after := answered(t, http.StatusOK) // của tiến trình mới: đếm từ 0
	summary := said.String()
	if i := strings.Index(summary, `msg="loggen stopped"`); i >= 0 {
		summary = strings.TrimSpace(summary[i:])
	}
	if err != nil {
		t.Errorf("loggen không gửi hết: %v: %.500s", err, summary)
	}
	if min(carried[0], carried[1], carried[2]) < 1 {
		t.Errorf("trước khi giết, ba ingest nhận %v: máy bị giết không mang tải nào", carried)
	}
	if after[1] < 1 {
		t.Error("ingest-2 bật lại rồi mà không nhận thêm yêu cầu nào")
	}

	f, err := os.Open(ledger) //nolint:gosec // G304: tệp của bài
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	acked, err := loggen.ReadLedger(f)
	if err != nil {
		t.Fatal(err)
	}
	lines, repeated := l.reconcile(t, acked)
	t.Logf("trước khi giết mỗi máy nhận %v lô; %s", carried, summary)
	t.Logf("%d lô, %d dòng trong sổ; kho lệch 0 khi không có lỗi ở trên, %d dòng lặp", len(acked), lines, repeated)
	if want := int(killSend.Seconds()) * killEPS * 9 / 10; lines < want {
		t.Errorf("sổ có %d dòng, muốn ít nhất %d: loggen không đạt tốc độ", lines, want)
	}
}
