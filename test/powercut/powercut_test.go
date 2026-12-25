//go:build powercut

package powercut

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/loggen"
)

// Lệnh chạy trong máy ảo.
const (
	compose    = "/root/deploy/single/compose.sh /etc/siem-go --progress quiet "
	siemctl    = compose + "run --rm -T siemctl "
	kafka      = "docker exec siem-go-single-kafka-1 /opt/kafka/bin/"
	clickhouse = `docker exec siem-go-single-clickhouse-1 sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$(cat /run/secrets/password)" -q "$1"' _ `
	postgres   = "docker exec siem-go-single-postgres-1 psql -U siem_admin -d siem -AtX -v ON_ERROR_STOP=1 -c "
)

// Một vòng gửi bao lâu và nhanh cỡ nào (LLD 05 mục 3.9).
const (
	noiseEPS = 200
	minSend  = 10 * time.Second
	maxSend  = 40 * time.Second
	// roundLimit là hạn của một vòng: quá nó thì bài hỏng, thay vì đứng tới hết hạn của cả lượt.
	roundLimit = 20 * time.Minute
)

// plan là kịch bản của một vòng. Chỉ phụ thuộc hạt giống và số vòng, nên chạy lại được đúng một vòng bằng FROM.
type plan struct {
	attackAt time.Duration // kể từ lúc bắt đầu gửi
	cutAt    time.Duration
	seed     uint64 // của loggen
}

// planOf sinh kịch bản của vòng n. Kịch bản tấn công được gửi ở một lúc bất kỳ trước cú cắt, có khi chỉ trước
// nửa giây, nên có vòng nó nằm đúng trong phần đang bay.
func planOf(seed uint64, n int) plan {
	r := rand.New(rand.NewPCG(seed, uint64(n))) //nolint:gosec // G404, G115: kịch bản lặp lại được; n không âm
	cut := minSend + time.Duration(r.Int64N(int64(maxSend-minSend)))
	return plan{
		cutAt:    cut,
		attackAt: time.Second + time.Duration(r.Int64N(int64(cut-1500*time.Millisecond))),
		seed:     r.Uint64(),
	}
}

// TestPlan_Deterministic: cùng hạt giống ra cùng kịch bản, và tấn công luôn đi trước cú cắt.
func TestPlan_Deterministic(t *testing.T) {
	t.Parallel()
	for n := range 1000 {
		p := planOf(7, n)
		if p != planOf(7, n) {
			t.Fatalf("vòng %d ra hai kịch bản khác nhau", n)
		}
		if p.cutAt < minSend || p.cutAt >= maxSend || p.attackAt < time.Second || p.attackAt >= p.cutAt {
			t.Fatalf("vòng %d: %+v nằm ngoài khoảng", n, p)
		}
	}
}

// TestPowerCut_ControlLoses là phép đối chứng: bỏ hai cấu hình fsync của Kafka rồi cắt điện thì phải mất. Không mất
// thì bài kia xanh cũng không nói lên gì.
//
// Một vòng cắt trúng lúc kho vừa đuổi kịp có thể không mất dòng nào, nên thử tối đa ba vòng.
func TestPowerCut_ControlLoses(t *testing.T) {
	in := ready(t)
	seed := number(t, "POWERCUT_SEED", 1)
	for n := range 3 {
		r := round(t, in, fmt.Sprintf("doi-chung-%d", n), planOf(uint64(seed), 1_000_000+n), false) //nolint:gosec // G115: number không trả số âm
		if r.missing > 0 {
			return
		}
	}
	t.Error("ba vòng không có fsync mà không mất dòng nào: máy ảo này không cắt điện thật")
}

// TestPowerCut_SingleNode_INV01: cắt điện giữa lúc đang nhận log, bật lại đúng ổ đó. Mọi dòng đã nhận 200 đều có
// trong kho mà không nhờ đọc bù, và đợt dò mật khẩu ra đúng một cảnh báo. Đây là bài thoát 6 của giai đoạn 2.
func TestPowerCut_SingleNode_INV01(t *testing.T) {
	in := ready(t)
	seed, from := number(t, "POWERCUT_SEED", 1), number(t, "POWERCUT_FROM", 0)
	for n := from; n < from+number(t, "POWERCUT_ROUNDS", 3); n++ {
		t.Run(fmt.Sprintf("vong-%d", n), func(t *testing.T) {
			t.Parallel()                                                                // trần số máy ảo cùng lúc là cờ -parallel, do VMS của Makefile đặt
			r := round(t, in, fmt.Sprintf("vong-%d", n), planOf(uint64(seed), n), true) //nolint:gosec // G115: number không trả số âm
			if r.missing > 0 {
				t.Errorf("mất %d trên %d dòng đã nhận 200, ví dụ %s", r.missing, r.acked, r.example)
			}
			if r.refilled != 0 {
				t.Errorf("đối soát đã phải đọc bù %d dòng: kho mất chúng lúc cắt điện", r.refilled)
			}
			if r.alerts != 1 {
				t.Errorf("có %d cảnh báo, muốn đúng 1", r.alerts)
			}
			if t.Failed() {
				t.Logf("chạy lại đúng vòng này: make powercut ROUNDS=1 FROM=%d SEED=%d", n, seed)
			}
		})
	}
}

// result là kết quả của một vòng.
type result struct {
	acked    int    // số dòng trong sổ
	missing  int    // số dòng trong sổ mà kho không có
	example  string // một event_id bị mất
	repeated int    // số dòng nằm trong kho nhiều hơn một lần
	refilled int    // số dòng đối soát phải đọc bù sau khi bật lại
	alerts   int
}

// round chạy một vòng: bật máy, gửi từ ngoài, cắt điện, bật lại đúng ổ đó, so sổ với kho. durable là false ở phép
// đối chứng: Kafka trả lời trước khi fsync, và phần cảnh báo, đọc bù không được xét.
func round(t *testing.T, in *install, name string, p plan, durable bool) result {
	t.Helper()
	ctx, cancel := context.WithTimeoutCause(t.Context(), roundLimit, fmt.Errorf("vòng %s quá %v", name, roundLimit))
	defer cancel()
	start := time.Now()
	needMemory(t)

	dir := filepath.Join(in.work, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) // chạy sau khi máy ảo đã chết: Cleanup đi ngược thứ tự đăng ký
	disk := filepath.Join(dir, "disk.qcow2")
	overlay(ctx, t, in.disk, disk)

	v := boot(ctx, t, disk, in.key, "")
	v.waitReady(ctx, t, 5*time.Minute)
	up := time.Since(start)
	if !durable {
		v.setFlush(ctx, t, false)
	}
	sendUntilCut(ctx, t, v, in, dir, p)

	cut := time.Now()
	again := boot(ctx, t, disk, in.key, "")
	if !durable {
		// Guard không cho siem-go chạy khi hai topic thiếu flush.messages, nên trả lại trước khi chờ nó.
		again.wait(ctx, t, "Kafka lên lại", 2*time.Minute, 2*time.Second, func(ctx context.Context) (bool, string) {
			out, err := again.ssh(ctx, nil, kafka+"kafka-topics.sh --bootstrap-server localhost:9092 --list 2>&1")
			return err == nil && strings.Contains(out, "ingest.raw"), out
		})
		again.setFlush(ctx, t, true)
	}
	again.waitReady(ctx, t, 5*time.Minute)
	back := time.Since(cut)
	again.waitDrained(ctx, t)

	want := in.ledgerIDs(t, filepath.Join(dir, "nen.jsonl"), sourceNoise)
	want = append(want, in.ledgerIDs(t, filepath.Join(dir, "tan-cong.jsonl"), sourceAttack)...)
	r := again.compare(ctx, t, want)
	if durable {
		r.alerts = again.waitAlert(ctx, t)
		said := again.must(ctx, t, "đối soát", nil, siemctl+"reconcile run 2>&1")
		r.refilled = again.refilled(ctx, t)
		if r.refilled != 0 {
			t.Logf("đối soát nói: %s", said)
		}
	}
	used := again.must(ctx, t, "đo RAM", nil, "free -m | awk '/^Mem:/ { print $3 }'")
	t.Logf("%s: gửi %.1f giây rồi cắt, %d dòng đã nhận 200, mất %d, trùng %d, đọc bù %d, cảnh báo %d; "+
		"lên lần đầu %.0f giây, lên lại sau khi cắt %.0f giây, cả vòng %.0f giây; RAM trong máy ảo %s MB, QEMU giữ %d MB",
		name, p.cutAt.Seconds(), r.acked, r.missing, r.repeated, r.refilled, r.alerts,
		up.Seconds(), back.Seconds(), time.Since(start).Seconds(), used, again.residentMiB())
	again.kill()
	return r
}

// sendUntilCut gửi log nền và một đợt dò mật khẩu từ ngoài máy ảo, rồi cắt điện đúng lúc p.cutAt. Đợt tấn công phải
// được nhận trọn trước cú cắt; log nền thì bị cắt ngang, đó là ý của bài.
func sendUntilCut(ctx context.Context, t *testing.T, v *vm, in *install, dir string, p plan) {
	t.Helper()
	url := fmt.Sprintf("https://127.0.0.1:%d/ingest", v.ingest)
	// args là phần chung của hai lần gọi loggen.
	args := func(source, ledger string, extra ...string) []string {
		return append([]string{
			"-url", url, "-ca-file", in.ca, "-token-file", in.tokens[source],
			"-ledger", filepath.Join(dir, ledger), "-seed", strconv.FormatUint(p.seed, 10),
		}, extra...)
	}
	noise := exec.CommandContext(ctx, in.loggen, args(sourceNoise, "nen.jsonl", "-sources", "sshd", "-scenarios", "none", "-rate", strconv.Itoa(noiseEPS))...) //nolint:gosec // G204: binary bài vừa build
	var said bytes.Buffer
	noise.Stderr = &said
	begin := time.Now()
	if err := noise.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		_ = noise.Wait() // said chỉ được đọc sau khi hàm này về
		close(ended)
	}()
	defer func() {
		_ = noise.Process.Kill() // nó còn thử lại tới 15 phút; dòng dở trong sổ đã được ReadLedger bỏ qua
		<-ended
	}()

	sleep(ctx, t, time.Until(begin.Add(p.attackAt)))
	// Giờ của đợt tấn công nằm trọn trong cửa sổ 5 phút liền trước: vắt qua hai cửa sổ thì ra hai cảnh báo hay
	// không cái nào (TD-15), và đó không phải thứ bài này đo.
	window := time.Now().UTC().Truncate(5 * time.Minute).Add(-5 * time.Minute)
	attack := exec.CommandContext(ctx, in.loggen, args(sourceAttack, "tan-cong.jsonl", "-scenario-once", "ssh-bruteforce", "-scenario-start", window.Format(time.RFC3339))...) //nolint:gosec // G204: như trên
	if out, err := attack.CombinedOutput(); err != nil {
		t.Fatalf("gửi đợt tấn công: %v\n%s", err, tail(string(out)))
	}
	sleep(ctx, t, time.Until(begin.Add(p.cutAt)))
	v.cut(t)
	select {
	case <-ended:
		t.Fatalf("log nền dừng trước cú cắt:\n%s", tail(said.String()))
	default:
	}
}

// sleep chờ d, dừng bài khi ctx hết hạn. d âm thì về ngay.
func sleep(ctx context.Context, t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-time.After(d):
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
}

// waitReady chờ /readyz của siem-go trong máy ảo trả 200.
func (v *vm) waitReady(ctx context.Context, t *testing.T, limit time.Duration) {
	t.Helper()
	v.wait(ctx, t, "siem-go sẵn sàng", limit, time.Second, func(ctx context.Context) (bool, string) {
		out, err := v.ssh(ctx, nil, "curl -fsS --max-time 3 http://127.0.0.1:9465/readyz 2>&1 || { docker ps -a --format '{{.Names}} {{.Status}}'; docker logs --tail 5 siem-go-single-siem-go-1 2>&1; false; }")
		return err == nil, out
	})
}

// setFlush bật hay tắt fsync từng lô của Kafka, ở broker và ở hai topic mà Guard canh, trong lúc nó đang chạy.
func (v *vm) setFlush(ctx context.Context, t *testing.T, on bool) {
	t.Helper()
	broker, topic := "--alter --add-config log.flush.interval.messages=9223372036854775807", "--alter --delete-config flush.messages"
	if on {
		broker, topic = "--alter --delete-config log.flush.interval.messages", "--alter --add-config flush.messages=1"
	}
	const configs = kafka + "kafka-configs.sh --bootstrap-server localhost:9092 "
	v.must(ctx, t, "đổi cấu hình fsync của Kafka", nil, "set -e; "+
		configs+"--entity-type brokers --entity-default "+broker+"; "+
		configs+"--entity-type topics --entity-name ingest.raw "+topic+"; "+
		configs+"--entity-type topics --entity-name events.norm "+topic)
}

// waitDrained chờ cả hai nhóm Kafka đọc hết. Hỏi Kafka chứ không hỏi siem-go: số đo của siem-go còn trống trong
// vài giây đầu, và trống thì giống hệt đã đọc hết.
func (v *vm) waitDrained(ctx context.Context, t *testing.T) {
	t.Helper()
	calm := 0
	v.wait(ctx, t, "hai nhóm đọc hết", 6*time.Minute, time.Second, func(ctx context.Context) (bool, string) {
		out, err := v.ssh(ctx, nil, kafka+"kafka-consumer-groups.sh --bootstrap-server localhost:9092 --describe --all-groups 2>&1")
		if err != nil {
			return false, err.Error()
		}
		// Hai lần liền: normalizer đọc hết ở lần này thì phần nó vừa ghi mới hiện ra ở nhóm kia.
		if drained(out) {
			calm++
		} else {
			calm = 0
		}
		return calm >= 2, tail(out)
	})
}

// drained đọc đầu ra của kafka-consumer-groups: đủ hai nhóm, mỗi nhóm đủ 12 partition, và không partition nào có bản
// ghi chưa chốt. Partition chưa có mốc in "-" ở cột mốc và cột lag; nó xong khi cuối topic cũng là 0.
func drained(out string) bool {
	seen := map[string]int{}
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] == "GROUP" || (f[1] != "ingest.raw" && f[1] != "events.norm") {
			continue
		}
		if lag := f[5]; lag != "0" && (lag != "-" || f[4] != "0") {
			return false
		}
		seen[f[1]]++
	}
	return seen["ingest.raw"] == 12 && seen["events.norm"] == 12
}

// ledgerIDs đọc sổ và tính lại event_id của từng dòng, theo đúng công thức của cửa nhận.
func (in *install) ledgerIDs(t *testing.T, path, source string) []string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: sổ của vòng này
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	entries, err := loggen.ReadLedger(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		n := 0
		for line := range bytes.Lines(e.Body) {
			out = append(out, ids.HTTPEventID(in.id, source, e.Batch, uint64(n), bytes.TrimSuffix(line, []byte("\n"))).String()) //nolint:gosec // G115: n không âm
			n++
		}
		if n != e.Lines {
			t.Fatalf("sổ %s: lô %s có %d dòng, siem-go nhận %d", source, e.Batch, n, e.Lines)
		}
	}
	if len(out) == 0 {
		t.Fatalf("sổ của nguồn %s rỗng: vòng này không gửi được gì", source)
	}
	return out
}

// compare đọc mọi event_id trong kho và so với want.
func (v *vm) compare(ctx context.Context, t *testing.T, want []string) result {
	t.Helper()
	out := v.must(ctx, t, "đọc event_id trong kho", nil, clickhouse+`"SELECT lower(hex(event_id)), count() FROM siem.events GROUP BY event_id FORMAT TSV"`)
	have := map[string]int{}
	r := result{acked: len(want)}
	for line := range strings.Lines(out) {
		id, count, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if raw, err := hex.DecodeString(id); err != nil || len(raw) != len(ids.EventID{}) {
			t.Fatalf("kho trả event_id lạ: %q", id)
		}
		n, err := strconv.Atoi(count)
		if err != nil {
			t.Fatalf("kho trả số đếm lạ: %q", line)
		}
		have[id] = n
		if n > 1 {
			r.repeated++
		}
	}
	for _, id := range want {
		if have[id] == 0 {
			r.missing++
			r.example = id
		}
	}
	return r
}

// waitAlert chờ cảnh báo đầu tiên, rồi chờ thêm hơn một nhịp của luật (1 phút) và trả tổng số: cái thứ hai, nếu có,
// chỉ ra ở nhịp sau. Hết hạn mà chưa có thì trả 0 cho bài tự nói.
func (v *vm) waitAlert(ctx context.Context, t *testing.T) int {
	t.Helper()
	// count hỏi PostgreSQL có bao nhiêu cảnh báo.
	count := func() int {
		n, err := strconv.Atoi(v.must(ctx, t, "đếm cảnh báo", nil, postgres+`"SELECT count(*) FROM siem.alerts"`))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for deadline := time.Now().Add(5 * time.Minute); count() == 0; {
		if time.Now().After(deadline) {
			return 0
		}
		sleep(ctx, t, 2*time.Second)
	}
	sleep(ctx, t, 65*time.Second)
	return count()
}

// refilled cộng số dòng jobs đã đọc bù từ khi bật lại, đọc ở /metrics. Không thấy metric là lỗi, không phải 0.
func (v *vm) refilled(ctx context.Context, t *testing.T) int {
	t.Helper()
	out := v.must(ctx, t, "đọc /metrics", nil, "curl -fsS http://127.0.0.1:9465/metrics | grep '^siem_reconcile_refilled_total'")
	total := 0.0
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		n, err := strconv.ParseFloat(f[len(f)-1], 64)
		if err != nil {
			t.Fatalf("metric lạ: %q", line)
		}
		total += n
	}
	return int(total)
}

// pipe nối stdout của cmd trên máy chủ vào stdin của script trong máy ảo; bên nào hỏng cũng dừng bài.
func (v *vm) pipe(ctx context.Context, t *testing.T, cmd *exec.Cmd, script string) {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_, sshErr := v.ssh(ctx, out, script)
	if err := errors.Join(sshErr, cmd.Wait()); err != nil {
		t.Fatalf("%s vào máy ảo: %v", cmd, err)
	}
}

// number đọc biến môi trường name, mặc định def. Giá trị hỏng làm bài hỏng: tưởng đã chạy 20 vòng trong khi chỉ
// chạy 3 là một kết quả sai.
func number(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		t.Fatalf("%s=%q không phải số không âm", name, v)
	}
	return n
}
