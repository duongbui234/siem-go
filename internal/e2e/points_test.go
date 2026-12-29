//go:build integration

package e2e_test

// Mười ba điểm giết đặt tên của LLD 04 mục 3.12; bốn điểm của đọc bù ở reconcile_test.go. Mỗi ca dựng một bản cài năm tiến trình, giết đúng một
// tiến trình ở đúng một khe, bật lại, gửi tiếp, rồi đòi ba điều: mọi dòng đã nhận 200 có trong kho,
// mỗi đợt tấn công đúng một cảnh báo, và số đếm của cảnh báo bằng số dòng đã gửi.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
)

// TestKill_Points_INV01: mười điểm trên đường nhận, chuẩn hoá, lưu và trả lời. Giết ở đâu thì dòng đã
// nhận 200 vẫn đủ trong kho và vẫn đúng một cảnh báo.
func TestKill_Points_INV01(t *testing.T) {
	t.Parallel()
	for _, point := range []string{
		ingestBeforeProduce, ingestAfterProduce,
		normalizerBeforeProduce, normalizerBeforeCommit, normalizerAfterCommit,
		sinkBeforeDeclare, sinkBeforeInsert, sinkBeforeCommit, sinkAfterCommit,
	} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			killInPipeline(t, point)
		})
	}
	t.Run(apiDuringClose, func(t *testing.T) {
		t.Parallel()
		killDuringClose(t)
	})
}

// TestRule_KillEveryStep_INV05: jobs chết ở bất kỳ bước nào của một lần chạy thì lần chạy sau vẫn cho
// đúng một cảnh báo: chết trước khi ghi thì tính lại, chết sau khi ghi thì tính lại mà không thêm.
func TestRule_KillEveryStep_INV05(t *testing.T) {
	t.Parallel()
	for _, point := range []string{jobsAfterAcquire, jobsBeforeCommit, jobsAfterCommit} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			c := startKillable(t)
			// Lượt đầu chạy ngay lúc bật, trên kho rỗng. Chờ nó xong rồi mới đặt điểm: lượt kế cách một
			// phút, đủ để đợt tấn công nằm trong kho trước đó. Rồi mới kéo lượt kế về ngay, nên tiến trình
			// chết khi thật sự có việc để làm dở.
			c.waitRuleRan(t)
			c.jobs.arm(t, point)
			first := newWave(1)
			c.mustPost(t, first)
			c.waitDrained(t)
			c.runDue(t)
			c.jobs.diedAt(t, point)
			c.restart(t, point)
			second := newWave(2)
			c.mustPost(t, second)
			c.verify(t, first, second)
		})
	}
}

// TestRule_OverlapKillJobs_INV05_F07 là bài thoát 7 của kế hoạch 3A: đợt 20 phút, mỗi 30 giây một dòng, vắt qua nhiều
// ranh giới cửa sổ, và jobs bị giết giữa đợt, lúc cảnh báo đã gửi câu ghi mà chưa commit. Bật lại, nửa sau tới: vẫn đúng
// một cảnh báo, đếm đủ 40 (TD-15, F-07).
func TestRule_OverlapKillJobs_INV05_F07(t *testing.T) {
	t.Parallel()
	c := startKillable(t)
	c.waitRuleRan(t)
	first := newWave(1)
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-30 * time.Minute)
	lines := make([]string, 40)
	for i := range lines {
		lines[i] = fmt.Sprintf("<86>1 %s web01 sshd 1 - - Failed password for root from %s port %d ssh2",
			start.Add(time.Duration(i)*30*time.Second).Format(time.RFC3339), first.ip, 40000+i)
	}
	second := wave{ip: first.ip, batch: first.batch + "b", lines: lines[20:]}
	first.lines = lines[:20]

	c.jobs.arm(t, jobsBeforeCommit)
	c.mustPost(t, first)
	c.waitDrained(t)
	c.runDue(t)
	c.jobs.diedAt(t, jobsBeforeCommit)
	c.restart(t, jobsBeforeCommit)
	c.mustPost(t, second)

	// Số đếm của cảnh báo là số cuối khi mốc của luật đã vượt giờ nhận mới nhất, nên chờ đứng yên rồi mới đọc.
	c.settle(t)
	byIP := c.alertsByIP(t)
	if len(byIP) != 1 || len(byIP[first.ip]) != 1 || byIP[first.ip][0].EventCount != len(lines) {
		t.Fatalf("cảnh báo = %+v, muốn đúng một của %s đếm %d", byIP, first.ip, len(lines))
	}
}

// killInPipeline đặt point ở tiến trình của nó, gửi một đợt, chờ tiến trình chết đúng đó, bật lại, gửi
// lại đợt nếu chưa được 200, gửi thêm đợt thứ hai (tiến trình mới phải làm tiếp được), rồi kiểm.
func killInPipeline(t *testing.T, point string) {
	t.Helper()
	c := startKillable(t)
	victim := c.process(point)
	victim.arm(t, point)

	first := newWave(1)
	status, err := c.post(t, first)
	victim.diedAt(t, point)
	// Hai điểm của ingest chết trước khi trả lời, nên bên gửi không được 200. Các điểm khác nằm sau Kafka.
	if inIngest := strings.HasPrefix(point, "ingest."); inIngest == (err == nil && status == http.StatusOK) {
		t.Errorf("POST /ingest trả %d, %v khi giết ở %s", status, err, point)
	}
	c.restart(t, point)
	if err != nil || status != http.StatusOK {
		c.mustPost(t, first) // đúng byte, đúng mã lô
	}
	second := newWave(2)
	c.mustPost(t, second)
	c.verify(t, first, second)
}

// killDuringClose giết api sau khi câu đóng đã ghi mà người gọi chưa được trả lời. Bật lại thì cảnh
// báo đã đóng, và gửi lại đúng yêu cầu đó được 200, nên người gọi thử lại được.
func killDuringClose(t *testing.T) {
	t.Helper()
	c := startKillable(t)
	first := newWave(1)
	c.mustPost(t, first)
	c.verify(t, first)
	id := c.alertsByIP(t)[first.ip][0].ID

	c.api.arm(t, apiDuringClose)
	if status, body, err := c.closeAlert(t, id); err == nil {
		t.Errorf("close trả %d %s, muốn đứt kết nối vì api chết trước khi trả lời", status, body)
	}
	c.api.diedAt(t, apiDuringClose)
	c.restart(t, apiDuringClose)

	code, body := c.getAlert(t, id)
	if code != http.StatusOK || !strings.Contains(body, `"status":"closed"`) || !strings.Contains(body, `"verdict":"true_positive"`) {
		t.Errorf("sau khi bật lại: GET cảnh báo = %d %s, muốn đã đóng với true_positive", code, body)
	}
	if code, body, err := c.closeAlert(t, id); err != nil || code != http.StatusOK {
		t.Errorf("gửi lại yêu cầu đóng: %d %s %v, muốn 200", code, body, err)
	}
	// Cảnh báo và dòng kiểm toán cùng một giao dịch: chết giữa chừng không để lại cái này mà mất cái
	// kia, và gửi lại không thêm dòng thứ hai.
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `SELECT actor FROM siem.audit_log WHERE action = 'alert.close' AND object = $1`, id)
		if err != nil {
			return err
		}
		actors, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if !slices.Equal(actors, []string{"key:truc-1/script-1"}) {
			t.Errorf("sổ kiểm toán của lần đóng này: %v, muốn đúng một dòng key:truc-1/script-1", actors)
		}
		return nil
	})
	second := newWave(2)
	c.mustPost(t, second)
	c.verify(t, first, second)
}

// startKillable dựng một bản cài năm tiến trình mà tiến trình nào cũng đặt điểm giết được, và pgx gửi
// chữ của mọi câu trong mọi lần (default_query_exec_mode=exec) để bộ giết đọc được.
func startKillable(t *testing.T) *cluster {
	t.Helper()
	return startCluster(t, killableInstall(t))
}

// killableInstall dựng một bản cài với cấu hình mà bộ giết cần. Hai DSN đều phải đổi: jobs và bạn bè đăng nhập
// bằng SIEM_POSTGRES_DSN, còn api bằng SIEM_API_POSTGRES_DSN. Sót một cái thì tiến trình đó chỉ gửi chữ của câu
// lúc chuẩn bị, và bộ giết nổ trước khi câu được chạy.
func killableInstall(t *testing.T) *install {
	t.Helper()
	in := newInstall(t)
	var extra []string
	for _, name := range []string{"SIEM_POSTGRES_DSN", "SIEM_API_POSTGRES_DSN"} {
		var dsn string
		for _, kv := range in.env { // biến đứng sau đè biến đứng trước
			if v, ok := strings.CutPrefix(kv, name+"="); ok {
				dsn = v
			}
		}
		u, err := url.Parse(dsn)
		if err != nil || dsn == "" {
			t.Fatalf("bản cài không có %s dạng URL", name) // không in err: nó chép cả mật khẩu
		}
		q := u.Query()
		q.Set("default_query_exec_mode", "exec")
		u.RawQuery = q.Encode()
		extra = append(extra, name+"="+u.String())
	}
	in.env = append(append(in.env, killableEnv), extra...)
	return in
}

// arm đặt điểm giết point ở tiến trình con.
func (c *child) arm(t *testing.T, point string) {
	t.Helper()
	c.tell(t, "kill "+point)
}

// diedAt chờ tiến trình con chết và đòi nó chết đúng vì point: bị SIGKILL, và đã in dấu của điểm đó.
// Chờ đủ cho một lượt của jobs (mỗi phút một lần).
func (c *child) diedAt(t *testing.T, point string) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(150 * time.Second):
		t.Fatalf("tiến trình không chết ở %s; log:\n%s", point, tail(c.out.String(), 50))
	}
	c.gone = true
	var exit *exec.ExitError
	if !errors.As(c.err, &exit) {
		t.Fatalf("tiến trình kết thúc với %v, muốn SIGKILL ở %s:\n%s", c.err, point, tail(c.out.String(), 50))
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("tiến trình kết thúc với %v, muốn SIGKILL ở %s:\n%s", c.err, point, tail(c.out.String(), 50))
	}
	if !strings.Contains(c.out.String(), "\n"+killMarker+point+"\n") {
		t.Fatalf("tiến trình bị SIGKILL nhưng không phải ở %s:\n%s", point, tail(c.out.String(), 50))
	}
}

// process trả tiến trình mà point giết.
func (c *cluster) process(point string) *child {
	target, _, _ := strings.Cut(point, ".")
	return map[string]*child{"ingest": c.ingest, "normalizer": c.normalizer, "sink": c.sink, "jobs": c.jobs, "api": c.api, "all": c.ingest}[target]
}

// restart bật (lại) tiến trình mà point nói, cùng tên và cùng cấu hình, không còn điểm nào đặt.
func (c *cluster) restart(t *testing.T, point string) {
	t.Helper()
	switch target, _, _ := strings.Cut(point, "."); target {
	case "ingest":
		c.ingest = c.startIngest(t)
	case "normalizer":
		c.normalizer = c.in.startChild(t, "normalizer", instanceEnv)
	case "sink":
		c.sink = c.in.startChild(t, "event-sink", instanceEnv)
	case "jobs":
		c.jobs = c.in.startChild(t, "jobs", instanceEnv)
	case "api":
		c.api = c.in.startChild(t, "api", instanceEnv)
		c.waitServing(t)
	case "all":
		p := c.in.startChild(t, "all", instanceEnv, "SIEM_STATE_DIR="+c.ingestState)
		c.ingest, c.normalizer, c.sink, c.jobs, c.api = p, p, p, p, p
		c.waitServing(t)
	default:
		t.Fatalf("điểm %q không nói tiến trình nào", point)
	}
}

// waitServing chờ api của c đọc được kho cảnh báo. /readyz 200 chưa có nghĩa là vậy: api mở cổng và
// báo sẵn sàng trước khi kiểm xong PostgreSQL, để lúc PostgreSQL chết vẫn trả được 503 có giải thích
// (ADR-0029). Bài hỏi api ngay sau khi bật lại phải chờ bước đó, như waitAccepting chờ producer của
// cửa nhận. Chỉ gọi khi đường tới PostgreSQL của api đang thông.
func (c *cluster) waitServing(t *testing.T) {
	t.Helper()
	eventually(t, "api đọc được kho cảnh báo", 30*time.Second, func() bool {
		status, _, err := c.do(t, http.MethodGet, "/v1/alerts?limit=1", "")
		return err == nil && status == http.StatusOK
	})
}

// wave là một đợt dò mật khẩu: một địa chỉ riêng, đủ số lần sai để luật kêu, giờ sự kiện nằm trọn
// trong một cửa sổ 5 phút đã đóng. Gửi lại dùng đúng byte và đúng mã lô.
type wave struct {
	ip    string
	batch string
	lines []string
}

// waveLines là số dòng của một đợt, trên ngưỡng 10 của luật do-mat-khau.
const waveLines = 20

// waveSignals là số tín hiệu một đợt của newWave để lại: luật do-mat-khau đi kèm có cửa sổ 5 phút, bước 1 phút, và cả
// đợt nằm gọn trong một phút nên nằm trong năm cửa sổ.
const waveSignals = "5"

// newWave sinh đợt thứ n. Mỗi dòng mang một số cổng riêng, nên không hai dòng nào giống nhau và kho
// đối chiếu được từng dòng.
func newWave(n int) wave {
	var b [4]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read không bao giờ trả lỗi
	w := wave{ip: fmt.Sprintf("203.0.113.%d", n), batch: hex.EncodeToString(b[:])}
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-9 * time.Minute)
	for i := range waveLines {
		w.lines = append(w.lines, fmt.Sprintf("<86>1 %s web01 sshd 1 - - Failed password for root from %s port %d ssh2",
			start.Add(time.Duration(i)*time.Second).Format(time.RFC3339), w.ip, 40000+i))
	}
	return w
}

// post gửi đợt w một lần tới cửa ingest đang chạy.
func (c *cluster) post(t *testing.T, w wave) (status int, err error) {
	t.Helper()
	a, err := postBatch(t.Context(), c.client, "https://"+c.ingest.http+"/ingest", c.in.token, w.batch,
		[]byte(strings.Join(w.lines, "\n")+"\n"))
	return a.status, err
}

// mustPost gửi w tới khi được 200, như bộ chuyển log: ingest vừa bật lại trả 503 cho tới khi producer
// nối xong.
func (c *cluster) mustPost(t *testing.T, w wave) {
	t.Helper()
	eventually(t, "lô của đợt "+w.ip+" được 200", time.Minute, func() bool {
		status, err := c.post(t, w)
		return err == nil && status == http.StatusOK
	})
}

// database mở một kết nối quản trị tới PostgreSQL của bản cài cho đúng một việc.
func (c *cluster) database(t *testing.T, do func(ctx context.Context, conn *pgx.Conn) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.in.pg.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if err := do(ctx, conn); err != nil {
		t.Fatalf("PostgreSQL của bài: %v", err)
	}
}

// ruleState đọc mốc của luật và giờ lần chạy tốt gần nhất, thẳng từ PostgreSQL. ok false khi luật chưa
// chạy tốt lần nào.
func (c *cluster) ruleState(t *testing.T) (mark time.Time, ok bool) {
	t.Helper()
	var lastOK *time.Time
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		err := conn.QueryRow(ctx, `SELECT covered_until, last_ok_at FROM siem.rule_state WHERE rule_id = 'do-mat-khau'`).Scan(&mark, &lastOK)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // jobs chưa đăng ký luật
		}
		return err
	})
	return mark, lastOK != nil
}

// runDue kéo lần chạy kế của luật về bây giờ, để bài không phải chờ nhịp một phút; jobs thấy ở nhịp 5
// giây kế. Chỉ đổi lúc luật tới hạn, còn nhận quyền, tính và ghi vẫn đi đường thật. Một lần chạy đang dở
// sẽ ghi đè lại hạn khi nó xong, nên người gọi đang chờ kết quả phải gọi lại. Luật đã tới hạn thì không ghi gì:
// gọi lặp mà cứ khoá dòng thì Acquire của jobs, vốn bỏ qua dòng đang khoá, dễ trượt nhịp.
func (c *cluster) runDue(t *testing.T) {
	t.Helper()
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `UPDATE siem.rule_state SET next_run_at = now() WHERE rule_id = 'do-mat-khau' AND next_run_at > now()`)
		return err
	})
}

// reconcileDue kéo lượt đối soát kế về bây giờ, như runDue làm với luật. Bỏ luôn thời gian lùi sau một lần
// sập: bài giết jobs có chủ ý, và khoảng lùi đã có bài riêng ở gói lease.
func (c *cluster) reconcileDue(t *testing.T) {
	t.Helper()
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `UPDATE siem.job_state SET next_run_at = now(),
			started_at = CASE WHEN lease_until > now() THEN started_at ELSE started_at - interval '1 day' END WHERE job = 'reconcile'`)
		return err
	})
}

// waitRuleRan chờ luật chạy tốt lần đầu.
func (c *cluster) waitRuleRan(t *testing.T) {
	t.Helper()
	eventually(t, "luật chạy lần đầu", time.Minute, func() bool {
		_, ok := c.ruleState(t)
		return ok
	})
}

// waitDrained chờ hai nhóm đọc đã đọc hết, tức mọi dòng đã nhận 200 đã đi tới kho.
func (c *cluster) waitDrained(t *testing.T) {
	t.Helper()
	names := kafkax.NewNames(c.in.prefix)
	adm := testkit.Admin(t)
	eventually(t, "hai nhóm Kafka đọc hết", 2*time.Minute, func() bool {
		return drained(t, adm, kafkax.Group(c.in.prefix, normalize.Group), names.IngestRaw) &&
			drained(t, adm, kafkax.Group(c.in.prefix, sink.Group), names.EventsNorm)
	})
}

// settle chờ đường dữ liệu đứng yên: hai nhóm đọc đã đọc hết, rồi có một lượt luật bắt đầu sau lúc đó. Sau
// đó số cảnh báo và số đếm là số cuối, không phải số đang chạy dở.
//
// Mốc so sánh là giờ của kho đọc SAU khi hai nhóm đã đọc hết: lúc ấy mọi câu INSERT đã xong và dòng đã hiện ra,
// còn mốc của luật là giờ kho lúc lượt chạy bắt đầu. Không so với max(ingest_time): kho đóng giờ đó lúc INSERT
// bắt đầu còn dòng hiện ra lúc xong, nên một lượt rơi vào giữa cũng vượt nó mà không thấy gì, và bài kiểm cảnh
// báo sớm một nhịp (đỏ ngày 29/12/2026). Sản phẩm không sót vì lượt kế nhìn lùi thêm 2 phút.
func (c *cluster) settle(t *testing.T) {
	t.Helper()
	c.waitDrained(t)
	now := c.reader.rows(t, "SELECT toString(toUnixTimestamp64Milli(now64(3)))")
	ms, err := strconv.ParseInt(now[0], 10, 64)
	if err != nil {
		t.Fatalf("giờ của kho %q: %v", now, err)
	}
	eventually(t, "một lượt luật bắt đầu sau khi dòng đã vào kho", 2*time.Minute, func() bool {
		mark, ok := c.ruleState(t)
		if ok && mark.After(time.UnixMilli(ms)) {
			return true
		}
		c.runDue(t)
		return false
	})
}

// alertsByIP gom cảnh báo của API theo địa chỉ tấn công.
func (c *cluster) alertsByIP(t *testing.T) map[string][]apiAlert {
	t.Helper()
	code, alerts := c.alerts(t)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/alerts = %d", code)
	}
	byIP := map[string][]apiAlert{}
	for _, a := range alerts {
		for _, e := range a.Entity {
			byIP[e.Value] = append(byIP[e.Value], a)
		}
	}
	return byIP
}

// verify kiểm ba điều của LLD 04 mục 3.12 cho các đợt đã nhận 200: mọi dòng có trong kho; mỗi đợt đúng
// một cảnh báo; số đếm của cảnh báo bằng số event_id khác nhau trong kho và bằng số dòng đã gửi
// (INV-02). Dòng trùng trong kho là bình thường sau khi giết, đếm trùng thì không.
func (c *cluster) verify(t *testing.T, waves ...wave) {
	t.Helper()
	c.settle(t)
	stored := map[string]bool{}
	for _, line := range c.reader.rows(t, "SELECT DISTINCT raw_data FROM events") {
		stored[line] = true
	}
	byIP := c.alertsByIP(t)
	total := 0
	for _, alerts := range byIP {
		total += len(alerts)
	}
	if total != len(waves) {
		t.Errorf("có %d cảnh báo cho %d đợt: %+v", total, len(waves), byIP)
	}
	for _, w := range waves {
		missing := 0
		for _, line := range w.lines {
			if !stored[line] {
				missing++
			}
		}
		if missing > 0 {
			t.Errorf("đợt %s: %d/%d dòng đã nhận 200 không có trong kho", w.ip, missing, len(w.lines))
		}
		unique := c.reader.rows(t, fmt.Sprintf(
			"SELECT toString(uniqExact(event_id)) FROM events WHERE position(raw_data, 'from %s port ') > 0", w.ip))
		if len(byIP[w.ip]) != 1 {
			t.Errorf("đợt %s có %d cảnh báo, muốn đúng một", w.ip, len(byIP[w.ip]))
			continue
		}
		if got := byIP[w.ip][0].EventCount; got != len(w.lines) || unique[0] != strconv.Itoa(len(w.lines)) {
			t.Errorf("đợt %s: cảnh báo đếm %d, kho có %s sự kiện khác nhau, đã gửi %d", w.ip, got, unique[0], len(w.lines))
		}
		// Mỗi cửa sổ khớp để lại đúng một tín hiệu trong kho, kể cả khi jobs chết giữa lúc Kafka nhận tín hiệu và lúc cảnh
		// báo được ghi (INV-05). Nó đi qua events.norm, nên có toạ độ Kafka và đối soát, bản lưu phủ nó như mọi dòng.
		signals := fmt.Sprintf("SELECT toString(uniqExact(event_id)) FROM events WHERE source_id = 'findings' AND class_uid = 2004"+
			" AND src_ip = toIPv6('%s')", w.ip)
		eventually(t, "đợt "+w.ip+" có đủ tín hiệu trong kho", time.Minute, func() bool { return c.reader.rows(t, signals)[0] == waveSignals })
	}
}

// do gửi một yêu cầu REST tới api bằng khoá API của bài; trả mã và thân, hay lỗi của đường truyền.
func (c *cluster) do(t *testing.T, method, path, body string) (status int, response string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.api.api+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.in.apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), err
}

// closeAlert đóng cảnh báo id với kết luận true_positive.
func (c *cluster) closeAlert(t *testing.T, id string) (int, string, error) {
	t.Helper()
	return c.do(t, http.MethodPost, "/v1/alerts/"+id+"/close", `{"verdict":"true_positive","note":"bài thử"}`)
}

// getAlert đọc chi tiết cảnh báo id.
func (c *cluster) getAlert(t *testing.T, id string) (int, string) {
	t.Helper()
	code, body, err := c.do(t, http.MethodGet, "/v1/alerts/"+id, "")
	if err != nil {
		t.Fatalf("GET cảnh báo: %v", err)
	}
	return code, body
}
