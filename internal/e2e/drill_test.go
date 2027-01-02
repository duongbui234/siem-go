//go:build integration

// Bài diễn tập báo động: bài thoát 7 của giai đoạn 2. Mỗi kịch bản dựng một bản cài riêng trên lab, làm cho đúng loại hỏng của
// một dòng trong docs/van-hanh/bao-dong.md xảy ra, rồi chờ tới khi tin của khoá đó được gửi qua kênh đã khai. Cách phá không
// phải lúc nào cũng là cách người vận hành gặp: chỗ nào yếu hơn (cắt đường của một tiến trình thay vì dừng dịch vụ, ghi thẳng
// trạng thái, hạ trần) được kê ở mục "Đã kêu thật chưa" của tài liệu đó.
//
// Bài không chạy trong `make check`: nó mất hàng chục phút và có thể gửi thư thật. Cách chạy ở đầu scripts/alarm-drill.sh
// (`make alarm-drill`).
package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb/mmdbtest"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	pinstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestDrill_EveryAlarmSendsAMessage_INV06 chạy mọi kịch bản của một nhóm. SIEM_DRILL chọn nhóm, vì hai nhóm cần một máy chủ
// riêng được dựng sẵn: "lab" chạy trên lab thường; "disk" cần một ClickHouse có ổ nhỏ; "wal" cần một PostgreSQL bật lưu WAL mà
// lệnh lưu luôn hỏng. Để trống thì bỏ qua.
func TestDrill_EveryAlarmSendsAMessage_INV06(t *testing.T) {
	groups := map[string]map[string]func(*drill){
		"lab": {
			"cua-nhan-tu-choi":    (*drill).ingestFailing,
			"tim-thay-tre":        (*drill).searchLate,
			"chua-vao-kho":        (*drill).storeLate,
			"hang-doi-day":        (*drill).queueFilling,
			"khong-do-duoc":       (*drill).queueUnmeasured,
			"nguon-im":            (*drill).sourceSilent,
			"doi-dinh-dang":       (*drill).formatChanged,
			"doc-bu-khong-duoc":   (*drill).reconcileStuck,
			"doi-soat-dung-moc":   (*drill).reconcileLate,
			"mat-han":             (*drill).reconcileLost,
			"qua-nhieu-cho-thieu": (*drill).reconcileExcused,
			"han-giu-log-lech":    (*drill).retentionDrift,
			"luat-tre-viec-tre":   (*drill).storeCutForJobs,
			"luat-bi-ngat":        (*drill).ruleDisabledAndGap,
			"ban-luu-khong-khoa":  (*drill).archiveUnprotected,
			"ban-luu-day":         (*drill).archiveFull,
			"ban-luu-sap-day":     (*drill).archiveNearlyFull,
			"ban-luu-bi-pha":      (*drill).archiveDamaged,
			"ban-luu-tre":         (*drill).archiveLate,
			"sao-luu-tre":         (*drill).backupsLate,
			"kenh-hong":           (*drill).channelDown,
			"khan-cap-chua-thu":   (*drill).emergencyUntried,
			"khan-cap-thieu":      (*drill).emergencyMissing,
			"khoa-vang":           (*drill).apiKeyIdle,
			"chung-chi":           (*drill).certificates,
			"tep-geoip":           (*drill).geoIP,
			"mat-goi-udp":         (*drill).udpLost,
			"qua-han-muc":         (*drill).overQuota,
			"parser-hong":         (*drill).parserBroken,
			"log-vao-topic-loi":   (*drill).rawDeadLetter,
			"kiem-toan-gay":       (*drill).auditBroken,
			"kiem-toan-viet-lai":  (*drill).auditRewritten,
			"kiem-toan-tre":       (*drill).auditCopyLate,
			"matcher-ngat-luat":   (*drill).ruleDisabledByMatcher,
			"matcher-dung":        (*drill).matcherStuck,
			"alerts-dung":         (*drill).alertsStuck,
			"danh-sach-tai":       (*drill).feedsBroken,
			"bang-truong-day":     (*drill).fieldSeenFull,
			"bang-lan-dau-day":    (*drill).firstSeenFull,
			"lan-dau-thay-dung":   (*drill).firstSeenStalled,
		},
		"disk": {"o-dia-sap-het": (*drill).diskLow},
		"wal":  {"wal-va-phieu": (*drill).walLateAndKit},
	}
	scenarios, ok := groups[os.Getenv("SIEM_DRILL")]
	if !ok {
		t.Skip("bài diễn tập chạy hàng chục phút; đặt SIEM_DRILL=lab, disk hay wal để chạy")
	}
	for name, play := range scenarios {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			play(newDrill(t))
		})
	}
}

// drill là một bản cài đã khai kênh gửi, cùng kết nối quản trị để bài đọc và dựng trạng thái. Mỗi kịch bản giữ một drill riêng
// và chạy tuần tự trong nó, nên kết nối không cần khoá.
type drill struct {
	*install
	t       *testing.T
	db      *pgx.Conn
	batches int // số lô đã gửi, để mỗi lô có mã riêng
}

// newDrill dựng bản cài, gắn khoá bản cài và khai kênh "mail". Có SIEM_DRILL_MAIL (dạng smtp://người-dùng@máy:cổng/người-nhận)
// thì kênh là thư thật, mật khẩu đọc từ tệp SIEM_DRILL_MAIL_SECRET và đi vào siemctl qua stdin; không có thì kênh là một webhook
// chạy ngay trong bài, để chạy nháp mà không làm phiền hộp thư. Lúc kết thúc, nó in mọi sự cố bản cài đã mở và tin nào đã đi.
func newDrill(t *testing.T) *drill {
	t.Helper()
	d := &drill{install: newInstall(t), t: t}
	conn, err := pgx.Connect(t.Context(), d.pg.Reveal())
	if err != nil {
		t.Fatalf("PostgreSQL: %v", err)
	}
	d.db = conn
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	t.Cleanup(d.report) // đăng ký sau nên chạy trước khi đóng kết nối

	raw := secretbox.NewKey()
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := pinstall.BindKey(t.Context(), conn, uuid.MustParse(installID), key); err != nil {
		t.Fatalf("gắn khoá bản cài: %v", err)
	}
	d.env = append(d.env, "SIEM_INSTALL_KEY="+raw.Reveal(), "SIEM_EGRESS_ALLOW=127.0.0.1/32")
	d.admin = append(d.admin, "SIEM_INSTALL_KEY="+raw.Reveal())

	// -min-severity 5: cảnh báo của luật không đi vào hộp thư trong lúc diễn tập, chỉ sự cố của chính siem-go.
	if target := os.Getenv("SIEM_DRILL_MAIL"); target != "" {
		mail, err := notify.ParseEmailTarget(target)
		if err != nil {
			t.Fatal("SIEM_DRILL_MAIL: không đúng dạng smtp://người-dùng@máy:cổng/người-nhận")
		}
		secret, err := os.ReadFile(os.Getenv("SIEM_DRILL_MAIL_SECRET")) //nolint:gosec // G703: đường dẫn do người chạy bài nêu, trên máy của chính họ
		if err != nil {
			t.Fatalf("SIEM_DRILL_MAIL_SECRET: %v", err)
		}
		d.addChannel(string(secret), "mail", "-kind", "email", "-target", mail.To, "-server", mail.Server, "-user", mail.User, "-min-severity", "5")
		return d
	}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(sink.Close)
	d.addChannel(sink.URL+"/ khoa-ky-cua-bai-dien-tap-0123456789abcdef\n", "mail", "-kind", "webhook", "-min-severity", "5")
	return d
}

// addChannel chạy `siemctl notify add`, đưa bí mật vào stdin như một script làm: bí mật không bao giờ nằm trên dòng lệnh.
func (d *drill) addChannel(secret string, args ...string) {
	d.t.Helper()
	var out, errOut bytes.Buffer
	args = append([]string{"notify", "add"}, args...)
	if err := siemctl.Run(d.t.Context(), args, d.admin, siemctl.Stdin{Reader: strings.NewReader(secret)}, &out, &errOut); err != nil {
		d.t.Fatalf("siemctl notify add: %v\n%s", err, errOut.String())
	}
}

// run bật một target của bản cài trong tiến trình test, đợi /readyz trả 200, rồi trả log của nó và hàm tắt. Không dùng
// startTarget vì vài kịch bản phải tắt jobs giữa chừng rồi bật lại với cấu hình khác. extra đứng sau môi trường của bản cài nên
// đè lên nó.
func (d *drill) run(target string, extra []string, opts ...app.Option) (*syncBuffer, func()) {
	d.t.Helper()
	var lc net.ListenConfig
	admin, err := lc.Listen(d.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		d.t.Fatal(err)
	}
	logs := &syncBuffer{}
	opts = append(opts, app.WithListen(func(string) (net.Listener, error) { return admin, nil }))
	env := slices.Concat(d.env, extra)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = app.Run(ctx, append([]string{"-target=" + target}, d.flags...), env, logs, opts...)
		_ = admin.Close()
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		<-done
		if runErr != nil {
			d.t.Errorf("app.Run %s = %v, muốn nil", target, runErr)
		}
	})
	d.t.Cleanup(stop)
	waitReady(d.t, "http://"+admin.Addr().String()+"/readyz", done)
	return logs, stop
}

// pipeline bật ba chặng của đường log, mỗi chặng một tiến trình, rồi trả địa chỉ cửa HTTP. Tách ra để kịch bản chọn được lúc
// nào jobs bắt đầu chạy, và chặng nào bị làm hỏng.
func (d *drill) pipeline(sinkEnv ...string) string {
	d.t.Helper()
	logs, _ := d.run("ingest", nil)
	d.run("normalizer", nil)
	d.run("event-sink", sinkEnv)
	return d.door(logs)
}

// door là địa chỉ cửa HTTP mà tiến trình nhận đã in vào log của nó lúc mở cổng.
func (d *drill) door(logs *syncBuffer) string {
	d.t.Helper()
	return listenAddr(d.t, logs.String(), "http ingest listening")
}

// runCuttable như run, nhưng đường nối mà via chọn (Kafka hay ClickHouse) đi qua một Dialer kịch bản cắt được. Restore đăng ký
// sau run nên Cleanup gọi nó trước lúc tắt tiến trình: tắt khi đường còn cắt thì tiến trình chờ hết hạn của từng lệnh.
func (d *drill) runCuttable(target string, via func(func(context.Context, string, string) (net.Conn, error)) app.Option) (*testkit.Dialer, *syncBuffer) {
	d.t.Helper()
	dialer := testkit.NewDialer(d.t)
	logs, _ := d.run(target, nil, via(dialer.Dial))
	d.t.Cleanup(dialer.Restore)
	return dialer, logs
}

// stored chờ tới khi kho có ít nhất n sự kiện. Kịch bản sắp phá dữ liệu đã lưu phải chờ nó thật sự nằm đó: phá sớm hơn thì
// event-sink ghi lại sau lưng và không mất gì cả.
func (d *drill) stored(n int) {
	d.t.Helper()
	d.waitFor(2*time.Minute, fmt.Sprintf("thấy %d sự kiện trong kho", n), func() bool {
		got, err := strconv.Atoi(strings.TrimSpace(testkit.ClickHouseExec(d.t, "SELECT count() FROM "+d.chDB+".events"+sentOnly)))
		if err != nil {
			d.t.Fatalf("đếm sự kiện: %v", err)
		}
		return got >= n
	})
}

// send gửi n dòng sshd đăng nhập hỏng qua POST /ingest, mỗi lô tối đa 2.000 dòng, và đòi lô nào cũng được 200.
func (d *drill) send(addr string, n int) {
	d.t.Helper()
	door := &running{in: d.install, http: addr}
	for sent := 0; sent < n; {
		var body bytes.Buffer
		for range min(2000, n-sent) {
			fmt.Fprintf(&body, "%s bastion sshd[811]: Failed password for root from 203.0.113.9 port %d ssh2\n",
				time.Now().UTC().Format(time.Stamp), 1024+sent%60000)
			sent++
		}
		d.batches++
		door.post(d.t, fmt.Sprintf("dien-tap-%d", d.batches), body.Bytes())
	}
}

// waitFor hỏi done mỗi 5 giây tới khi nó đúng, hỏng bài nếu hết within. what là câu nói đang chờ gì.
func (d *drill) waitFor(within time.Duration, what string, done func() bool) {
	d.t.Helper()
	for deadline := time.Now().Add(within); ; time.Sleep(5 * time.Second) {
		if done() {
			return
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("hết %s mà vẫn chưa %s", within, what)
		}
	}
}

// count chạy một câu đếm trên PostgreSQL của bản cài.
func (d *drill) count(sql string, args ...any) int {
	d.t.Helper()
	var n int
	if err := d.db.QueryRow(d.t.Context(), sql, args...).Scan(&n); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// exec chạy một câu lệnh trên PostgreSQL của bản cài bằng quyền quản trị, dùng để dựng trạng thái mà bài không chờ được.
func (d *drill) exec(sql string, args ...any) {
	d.t.Helper()
	if _, err := d.db.Exec(d.t.Context(), sql, args...); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
}

// sentKeys là khoá của mọi sự cố đã có tin đi qua kênh "mail". Tin chỉ được đánh dấu đã gửi sau khi máy nhận trả lời nhận.
func (d *drill) sentKeys() []string {
	d.t.Helper()
	rows, err := d.db.Query(d.t.Context(), `SELECT DISTINCT i.issue_key FROM siem.outbox o
		JOIN siem.notify_channels c ON c.id = o.channel_id AND c.name = 'mail'
		JOIN siem.health_issues i ON starts_with(o.ref_id, i.id::text || ':')
		WHERE o.kind = 'issue' AND o.sent_at IS NOT NULL`)
	if err != nil {
		d.t.Fatalf("đọc hộp thư đi: %v", err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		d.t.Fatalf("đọc hộp thư đi: %v", err)
	}
	return keys
}

// waitSent chờ tới khi mỗi tiền tố trong prefixes có ít nhất một tin đã đi, và ghi ra khoá nào đi sau bao lâu. Khớp theo tiền tố
// vì nhiều khoá mang tên đi sau (rule-late:do-mat-khau).
func (d *drill) waitSent(within time.Duration, prefixes ...string) {
	d.t.Helper()
	start, waiting := time.Now(), map[string]bool{}
	for _, p := range prefixes {
		waiting[p] = true
	}
	for {
		for _, key := range d.sentKeys() {
			for p := range waiting {
				if strings.HasPrefix(key, p) {
					delete(waiting, p)
					d.t.Logf("ĐÃ GỬI %s, %s sau khi bắt đầu chờ", key, time.Since(start).Round(time.Second))
				}
			}
		}
		if len(waiting) == 0 {
			return
		}
		if time.Since(start) > within {
			d.t.Fatalf("hết %s mà chưa có tin cho %v", within, slices.Sorted(maps.Keys(waiting)))
		}
		time.Sleep(5 * time.Second)
	}
}

// noneYet đòi chưa có sự cố nào mang một trong các tiền tố đó. Gọi ngay trước lúc phá: báo động đã mở từ trước thì tin đi sau đó
// không chứng minh được gì về cách phá.
func (d *drill) noneYet(prefixes ...string) {
	d.t.Helper()
	for _, p := range prefixes {
		if d.count("SELECT count(*) FROM siem.health_issues WHERE starts_with(issue_key, $1)", p) != 0 {
			d.t.Fatalf("%s đã mở trước khi phá: kết quả giả", p)
		}
	}
}

// report in mọi sự cố bản cài đã mở trong kịch bản, sự cố nào thành tin và sự cố nào không. Đây là chỗ thấy tin thừa: một
// nguyên nhân mà ra nhiều tin. Chạy trong Cleanup nên dùng context riêng: context của bài đã bị huỷ.
func (d *drill) report() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := d.db.Query(ctx, `SELECT i.issue_key || ' | ' || CASE WHEN i.urgent THEN 'gấp' ELSE 'nhẹ' END || ' | ' ||
		CASE WHEN min(o.sent_at) IS NULL THEN 'không thành tin' ELSE 'có tin sau ' || round(extract(epoch FROM min(o.sent_at) - i.opened_at))::text || ' s' END
		FROM siem.health_issues i
		LEFT JOIN siem.notify_channels c ON c.name = 'mail'
		LEFT JOIN siem.outbox o ON o.channel_id = c.id AND o.kind = 'issue' AND starts_with(o.ref_id, i.id::text || ':')
		GROUP BY i.id ORDER BY i.opened_at`)
	if err != nil {
		d.t.Logf("đọc sự cố: %v", err)
		return
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		d.t.Logf("đọc sự cố: %v", err)
		return
	}
	for _, line := range lines {
		d.t.Log("SỰ CỐ " + line)
	}
}

// ask đặt yêu cầu cho một việc nền chạy ngay, thay vì chờ tới chu kỳ của nó.
func (d *drill) ask(job string) {
	d.t.Helper()
	if err := lease.Ask(d.t.Context(), d.db, job, struct{}{}); err != nil {
		d.t.Fatalf("gọi việc %s: %v", job, err)
	}
}

// pastRun ghi rằng siem-go đã chạy suốt quãng span vừa qua. Các điều kiện "quá lâu chưa…" trừ đi lúc siem-go không chạy, nên bản
// cài mới dựng muốn có chúng thì phải được coi là đã chạy từ lâu. Đây là giả mốc thời gian, không phải hỏng thật.
func (d *drill) pastRun(span time.Duration) {
	d.t.Helper()
	d.exec("INSERT INTO siem.run_spans (started_at, last_tick_at) VALUES (now() - $1::interval, now() - interval '30 seconds')", span)
}

// ingestFailing: cửa nhận mất Kafka. Sự kiện thử chạy khoẻ sáu phút trước đó để đủ mẫu, như một bản cài đang chạy.
func (d *drill) ingestFailing() {
	d.t.Helper()
	kafka, logs := d.runCuttable("ingest", app.WithKafkaDial)
	d.run("normalizer", nil)
	d.run("event-sink", nil)
	d.run("jobs", d.probeEnv(d.door(logs)))
	// 30 là số mẫu ít nhất mà ngân sách lỗi chịu xét (minSamples của internal/monitor), tức khoảng năm phút khoẻ.
	d.waitFor(10*time.Minute, "đủ 30 sự kiện thử khoẻ", func() bool {
		return d.count("SELECT coalesce(sum(sent), 0)::bigint FROM siem.probe_buckets") >= 30
	})
	d.noneYet("ingest-failing")
	kafka.Cut()
	d.waitSent(20*time.Minute, "ingest-failing")
}

// probeEnv cấp token cho nguồn smoke và trả môi trường để jobs gửi sự kiện thử vào cửa ở addr.
func (d *drill) probeEnv(addr string) []string {
	d.t.Helper()
	token, _ := d.siemctl(d.t, "smoke", "setup")
	return []string{"SIEM_PROBE_URL=https://" + addr + "/ingest", "SIEM_PROBE_CA_FILE=" + d.pki.CAFile, "SIEM_PROBE_TOKEN=" + token}
}

// searchLate: event-sink ghi nhầm sang một database khác. Cửa nhận vẫn trả 200 và hàng đợi vẫn vơi, chỉ có việc tìm là không
// thấy; đúng loại hỏng mà chỉ sự kiện thử phát hiện.
func (d *drill) searchLate() {
	d.t.Helper()
	other := *d.install
	other.chDB = testkit.ClickHouseDatabase(d.t)
	pg, _ := testkit.PostgresDatabase(d.t)
	other.migrate(d.t, pg, "../../content/rules")

	addr := d.pipeline("SIEM_CLICKHOUSE_DATABASE=" + other.chDB)
	d.run("jobs", d.probeEnv(addr))
	d.waitSent(20*time.Minute, "search-late")
}

// storeLate: ClickHouse không nối được trong khi log vẫn tới.
func (d *drill) storeLate() {
	d.t.Helper()
	store, logs := d.runCuttable("all", app.WithClickHouseDial)
	d.noneYet("store-late")
	store.Cut()
	d.send(d.door(logs), 20)
	d.waitSent(20*time.Minute, "store-late")
}

// queueFilling: không chặng nào đọc ingest.raw, và trần dung lượng của topic được hạ xuống để vài chục MB là quá nửa. Phải hạ
// sau khi các tiến trình đã chạy: lúc khởi động siem-go từ chối topic có trần nhỏ hơn mức tính từ tải thiết kế.
func (d *drill) queueFilling() {
	d.t.Helper()
	topic := kafkax.NewNames(d.prefix).IngestRaw
	logs, _ := d.run("ingest", nil)
	d.run("jobs", nil)
	d.noneYet("queue-filling:")
	small := "4194304"
	altered, err := testkit.Admin(d.t).AlterTopicConfigs(d.t.Context(), []kadm.AlterConfig{{Name: "retention.bytes", Value: &small}}, topic)
	if err != nil || len(altered) != 1 || altered[0].Err != nil {
		d.t.Fatalf("hạ retention.bytes của %s: %v %+v", topic, err, altered)
	}
	addr := d.door(logs)
	// Phần độn phải ngẫu nhiên: Kafka nén cả lô, nên chữ lặp lại chiếm gần như không chỗ nào. 32 lô 1 MB chia cho 12 partition
	// là quá nửa 4 MB; partition nào chạm ngưỡng dừng thì cửa nhận trả 503 và bài ngừng gửi, lúc đó báo động cũng đã đủ cớ.
	for i := range 32 {
		var body bytes.Buffer
		for range 64 {
			noise := make([]byte, 12<<10) // 12 KB ngẫu nhiên thành 16 KB base64
			_, _ = rand.Read(noise)
			fmt.Fprintf(&body, "<86>1 %s web01 sshd 1 - - %s\n", time.Now().UTC().Format(time.RFC3339), base64.StdEncoding.EncodeToString(noise))
		}
		// Không dùng send: hàng đợi đầy thì 503 là câu trả lời đúng, không phải lỗi của bài.
		if status, _, _ := d.postIngest(d.t, addr, fmt.Sprintf("day-%d", i), body.Bytes()); status != http.StatusOK {
			d.t.Logf("cửa nhận trả %d ở lô %d, ngừng gửi", status, i)
			break
		}
	}
	d.waitSent(20*time.Minute, "queue-filling:")
}

// queueUnmeasured: jobs mất Kafka, còn đường nhận thì vẫn chạy.
func (d *drill) queueUnmeasured() {
	d.t.Helper()
	kafka, _ := d.runCuttable("jobs", app.WithKafkaDial)
	d.waitFor(5*time.Minute, "đo hàng đợi được một lần", func() bool {
		return d.count("SELECT count(*) FROM siem.job_state WHERE job = $1 AND last_ok_at IS NOT NULL", monitor.QueueJobName) == 1
	})
	d.noneYet("queue-unmeasured")
	kafka.Cut()
	d.waitSent(20*time.Minute, "queue-unmeasured")
}

// sourceSilent: web-01 gửi vài dòng rồi im. Ngưỡng hạ xuống mức thấp nhất cho phép.
func (d *drill) sourceSilent() {
	d.t.Helper()
	d.siemctl(d.t, "source", "update", "web-01", "-silent-after", "2m")
	logs, _ := d.run("all", nil)
	d.noneYet("source-silent:")
	d.send(d.door(logs), 5)
	d.waitSent(20*time.Minute, "source-silent:")
}

// formatChanged: máy gửi của web-01 "được nâng cấp" trong khi parser thì chưa: sshd viết câu khác (đọc không ra user và địa
// chỉ) và đóng dấu giờ chậm một tiếng. Cả hai sự cố phải thành tin, rồi dòng đúng dạng trở lại thì cả hai phải đóng. Mốc bảy
// ngày và khoá đã biết được ghi thẳng vào PostgreSQL, vì không chờ được bảy ngày thật: đây là giả trạng thái.
func (d *drill) formatChanged() {
	d.t.Helper()
	logs, _ := d.run("all", nil)
	addr := d.door(logs)
	d.exec(`INSERT INTO siem.source_format_stats (source_id, bucket, events, unparsed, expected, classified, strange, skewed, skew_seconds, core)
		VALUES ('web-01', date_trunc('hour', now() - interval '1 day'), 1000, 0, 1000, 1000, 0, 0, 0, '{"user.name": 1000, "src_endpoint.ip": 1000}')`)
	// Dòng đăng nhập đúng dạng mang unmapped.ssh_version. Ở một nguồn đã chạy một tuần đó là khoá đã biết; thiếu nó thì dòng
	// đúng gửi lại ở cuối bài bị coi là "khoá lạ" và sự cố không đóng (đã thấy ở lượt chạy đầu của kịch bản này).
	key := strings.TrimSpace(testkit.ClickHouseExec(d.t, "SELECT reinterpretAsInt64(cityHash64('ssh_version'))"))
	d.exec(`INSERT INTO siem.source_format_keys (source_id, key_hash, first_seen, last_seen) VALUES ('web-01', $1::text::bigint, to_timestamp(0), now())`, key)
	d.noneYet("format-drift:", "source-clock:")

	// Một lô, cùng một giờ sai: không ca nào của parser sshd nhận câu này, nên dòng mang parse_error và không có trường nào.
	var changed bytes.Buffer
	stamp := time.Now().UTC().Add(-time.Hour).Format(time.Stamp)
	for i := range 300 {
		fmt.Fprintf(&changed, "%s bastion sshd[811]: Authentication failure for root from 203.0.113.9 port %d\n", stamp, 1024+i)
	}
	d.batches++
	(&running{in: d.install, http: addr}).post(d.t, fmt.Sprintf("dien-tap-%d", d.batches), changed.Bytes())
	d.waitSent(25*time.Minute, "format-drift:", "source-clock:")

	// Sửa lại: dòng đúng dạng và đúng giờ, đủ nhiều để 300 dòng hỏng còn dưới ngưỡng ra của cả hai (10% số dòng trong giờ).
	d.send(addr, 3000)
	d.waitFor(20*time.Minute, "đóng hai sự cố", func() bool {
		return d.count(`SELECT count(*) FROM siem.health_issues
			WHERE closed_at IS NULL AND (starts_with(issue_key, 'format-drift:') OR starts_with(issue_key, 'source-clock:'))`) == 0
	})
	d.t.Log("cả hai sự cố đã đóng sau khi log đúng dạng trở lại")
}

// reconcileStuck: kho nhận lệnh ghi nhưng việc nền đọc lại không thấy gì, do một row policy chặn tài khoản của nó. Đọc bù ghi
// xong mà lượt sau vẫn thiếu đúng chỗ đó.
func (d *drill) reconcileStuck() {
	d.t.Helper()
	policy := "dien_tap_an ON " + d.chDB + ".events"
	testkit.ClickHouseExec(d.t, "CREATE ROW POLICY "+policy+" FOR SELECT USING 0 TO siem_reader")
	d.t.Cleanup(func() { testkit.ClickHouseExec(d.t, "DROP ROW POLICY "+policy) })

	logs, _ := d.run("all", nil)
	d.send(d.door(logs), 50)
	// Lượt đối soát chạy trước khi event-sink chốt thì không thấy gì thiếu, nên gọi lại tới khi có tin.
	d.waitFor(15*time.Minute, "gửi được tin reconcile-stuck", func() bool {
		d.ask(reconcile.JobName)
		return slices.Contains(d.sentKeys(), "reconcile-stuck")
	})
	d.waitSent(time.Minute, "reconcile-stuck")
}

// reconcileLate: một mốc đối soát đứng hai tiếng trong khi việc đối soát vẫn chạy tốt. Chưa có cách nào làm một partition thật
// đứng mốc mà không kích luôn một báo động đứng che nó, nên bài ghi thẳng dòng mốc cũ của một partition không có thật: đây là
// giả trạng thái.
func (d *drill) reconcileLate() {
	d.t.Helper()
	addr := d.pipeline()
	d.run("jobs", nil)
	d.send(addr, 20)
	d.waitFor(5*time.Minute, "đối soát ghi được mốc đầu", func() bool {
		d.ask(reconcile.JobName)
		return d.count("SELECT count(*) FROM siem.reconcile_state WHERE verified_time IS NOT NULL") > 0
	})
	d.noneYet("reconcile-late")
	d.pastRun(3 * time.Hour)
	d.exec(`INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time)
		SELECT topic_id, 1000, 0, 0, now() - interval '2 hours' FROM siem.reconcile_state LIMIT 1`)
	d.waitSent(15*time.Minute, "reconcile-late")
}

// reconcileLost: xoá sự kiện khỏi kho rồi xoá cả bản ghi trong Kafka, sau đó người vận hành chạy đúng lệnh mà bảng báo động
// nói.
func (d *drill) reconcileLost() {
	d.t.Helper()
	logs, _ := d.run("all", nil)
	d.send(d.door(logs), 50)
	d.stored(50)
	d.siemctl(d.t, "reconcile", "run")
	d.noneYet("reconcile-lost")
	ends := d.loseEvents()
	for partition, end := range ends {
		d.siemctl(d.t, "reconcile", "run", "-partition", fmt.Sprint(partition), "-from", "0", "-to", fmt.Sprint(end), "-mark-lost")
	}
	d.waitSent(15*time.Minute, "reconcile-lost")
}

// loseEvents xoá mọi sự kiện của bản cài khỏi kho và mọi bản ghi của events.norm khỏi Kafka, trả offset cuối của từng partition
// có dữ liệu.
func (d *drill) loseEvents() map[int32]int64 {
	d.t.Helper()
	topic := kafkax.NewNames(d.prefix).EventsNorm
	adm := testkit.Admin(d.t)
	ends := d.ends(topic)
	testkit.ClickHouseExec(d.t, "ALTER TABLE "+d.chDB+".events DELETE WHERE 1 SETTINGS mutations_sync = 2")
	offsets := kadm.Offsets{}
	for partition, end := range ends {
		offsets.AddOffset(topic, partition, end, -1)
	}
	deleted, err := adm.DeleteRecords(d.t.Context(), offsets)
	if err == nil {
		err = deleted.Error()
	}
	if err != nil {
		d.t.Fatalf("xoá bản ghi của %s: %v", topic, err)
	}
	return ends
}

// ends là offset cuối của mọi partition có dữ liệu của topic.
func (d *drill) ends(topic string) map[int32]int64 {
	d.t.Helper()
	listed, err := testkit.Admin(d.t).ListEndOffsets(d.t.Context(), topic)
	if err == nil {
		err = listed.Error()
	}
	if err != nil {
		d.t.Fatalf("offset cuối của %s: %v", topic, err)
	}
	out := map[int32]int64{}
	listed.Each(func(o kadm.ListedOffset) {
		if o.Offset > 0 {
			out[o.Partition] = o.Offset
		}
	})
	return out
}

// reconcileExcused: hơn 10.000 dải thiếu có lý do trong một partition. Ngoài thực tế cần hơn mười nghìn bản ghi hỏng rải rác,
// nên bài ghi thẳng các dải đó vào bảng: đây là giả trạng thái.
func (d *drill) reconcileExcused() {
	d.t.Helper()
	topic := kafkax.NewNames(d.prefix).EventsNorm
	addr := d.pipeline()
	var partition int32
	d.waitFor(10*time.Minute, "có partition nào đủ 10.001 bản ghi", func() bool {
		for p, end := range d.ends(topic) {
			if end > 10_001 {
				partition = p
				return true
			}
		}
		d.send(addr, 20_000)
		return false
	})
	details, err := testkit.Admin(d.t).ListTopics(d.t.Context(), topic)
	if err != nil {
		d.t.Fatalf("topic %s: %v", topic, err)
	}
	d.exec(`INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason)
		SELECT $1, $2, g, g + 1, 'dead_letter' FROM generate_series(0, 10000) AS g`, uuid.UUID(details[topic].ID), partition)
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "reconcile-excused-")
}

// retentionDrift: ai đó đổi tay TTL của bảng, và đổi số ngày của lớp 0 trong PostgreSQL mà không qua siemctl.
func (d *drill) retentionDrift() {
	d.t.Helper()
	addr := d.pipeline()
	d.send(addr, 20)
	d.stored(20)
	testkit.ClickHouseExec(d.t, "ALTER TABLE "+d.chDB+".events MODIFY TTL received_at + INTERVAL 3 DAY SETTINGS materialize_ttl_after_modify = 0")
	// Lùi giờ đổi hai tiếng: dòng nhận trong một giờ sau lúc đổi hạn được phép còn mang hạn cũ nên không bị xét.
	d.exec("UPDATE siem.storage_classes SET retention_days = retention_days + 1, changed_at = now() - interval '2 hours' WHERE class = 0")
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "retention-ttl", "retention-class-")
}

// storeCutForJobs: jobs mất ClickHouse lúc không có log nào đang tới. Luật không xét được nên trễ, và vài việc nền không chạy
// được.
func (d *drill) storeCutForJobs() {
	d.t.Helper()
	store, _ := d.runCuttable("jobs", app.WithClickHouseDial)
	// Hai luật đi kèm phải xét được một lần khi kho còn nối, để thứ trễ sau đó là do cắt.
	d.waitFor(5*time.Minute, "xét mỗi luật được một lần", func() bool {
		return d.count("SELECT count(*) FROM siem.rule_state WHERE last_ok_at IS NOT NULL") >= 2
	})
	d.noneYet("rule-late:", "job-late:")
	store.Cut()
	// source-check đọc kho nên chắc chắn đứng. Chờ đúng tên nó: chờ "job-late:" suông thì một việc trễ vì lý do khác cũng cho đạt.
	d.waitSent(30*time.Minute, "rule-late:", "job-late:source-check")
}

// slowRule giả một luật luôn hết giờ; các luật khác vẫn chạy bộ đánh giá thật.
type slowRule struct {
	detect.Evaluator
	id string
}

// Evaluate trả lỗi hết giờ cho luật id, đúng loại lỗi mà kho trả khi một câu truy vấn chạm trần thời gian.
func (s slowRule) Evaluate(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error) {
	if r.ID == s.id {
		return detect.Result{}, &query.LimitError{Limit: query.LimitTime}
	}
	return s.Evaluator.Evaluate(ctx, r, mark, now)
}

// ruleDisabledAndGap: một luật hết giờ ba lần nên bị ngắt; luật kia bị lùi mốc 80 giờ, như sau khi máy tắt quá lâu, và
// được ghi thêm một khoảng hở "quá nhiều thực thể", như khi trần một lần chạy cắt mất vài máy.
func (d *drill) ruleDisabledAndGap() {
	d.t.Helper()
	d.run("jobs", nil, app.WithRuleEvaluator(func(e detect.Evaluator) detect.Evaluator { return slowRule{e, "do-mat-khau"} }))
	d.waitFor(3*time.Minute, "xét xong luật thu-duong-di", func() bool {
		return d.count("SELECT count(*) FROM siem.rule_state WHERE rule_id = 'thu-duong-di' AND last_ok_at IS NOT NULL") == 1
	})
	d.exec("UPDATE siem.rule_state SET covered_until = now() - interval '80 hours' WHERE rule_id = 'thu-duong-di'")
	d.exec("INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason) " +
		"VALUES ('thu-duong-di', 'event_window', now() - interval '5 minutes', now(), 'too_many_entities')")
	d.waitSent(20*time.Minute, "rule-disabled:", "rule-gap:", "rule-uncovered:")
}

// feedsBroken: hai danh sách đang bật mà hỏng theo hai kiểu. Bài không điều khiển được Internet, còn địa chỉ tải nằm trong
// binary, nên ghi thẳng trạng thái: một danh sách có bản mới bị từ chối, một danh sách đã hỏng ba lần. checked_at là bây giờ
// để jobs không tải đè lên trạng thái đó trong lúc bài chạy.
func (d *drill) feedsBroken() {
	d.t.Helper()
	d.exec("INSERT INTO siem.feeds (name, enabled, checked_at, rejected) VALUES ('spamhaus_drop', true, now(), 'empty')")
	d.exec("INSERT INTO siem.feeds (name, enabled, checked_at, failures) VALUES ('spamhaus_dropv6', true, now(), 3)")
	d.run("jobs", nil)
	d.waitSent(5*time.Minute, "feed-rejected:", "feed-failed:")
}

// fieldSeenFull: bảng trường đã thấy của trang độ phủ tới trần (ADR-0059, T-86). Bài ghi thẳng đủ số dòng vào
// PostgreSQL, vì gửi hai trăm nghìn tên khoá khác nhau qua đường thật mất hàng giờ mà không chứng minh thêm gì; đây là giả
// trạng thái. Phần còn lại đi đường thật: log vào kho, việc field-seen của jobs đọc ra trường mới, không còn chỗ, mở sự
// cố rồi gửi tin. Lượt đầu của việc dừng trước giờ kho một phút nên tin có thể phải chờ tới lượt năm phút sau.
func (d *drill) fieldSeenFull() {
	d.t.Helper()
	d.exec(`INSERT INTO siem.field_seen (source_id, parser, class_uid, field, last_seen)
		SELECT 'dien-tap', '', 0, 'unmapped.k' || i, now() FROM generate_series(1, $1::int) AS i`, coverage.MaxRows)
	d.send(d.pipeline(), 10)
	d.stored(10)
	d.noneYet("field-seen-full")
	d.run("jobs", nil)
	d.waitSent(10*time.Minute, "field-seen-full")
}

// firstSeenFull: bảng "lần đầu thấy" đầy một loại. Trần là 100 triệu khoá, đẩy chừng đó qua đường thật mất hàng giờ, nên bài
// ghi số khoá đã đếm quá trần vào báo cáo của việc (job_state.detail), thứ mà lượt sau dùng lại trong một giờ; đây là giả
// trạng thái. Ghi lại cho tới khi một lượt đọc được nó, vì lượt đang chạy có thể ghi đè. Phần còn lại đi đường thật: việc
// first-seen mở sự cố rồi gửi tin.
func (d *drill) firstSeenFull() {
	d.t.Helper()
	d.send(d.pipeline(), 10)
	d.stored(10)
	d.run("jobs", nil)
	d.waitFor(5*time.Minute, "việc first-seen đếm xong lượt đầu", func() bool {
		return d.count("SELECT count(*) FROM siem.job_state WHERE job = $1 AND detail #>> '{report,counted_at}' IS NOT NULL",
			detect.FirstSeenJobName) > 0
	})
	d.noneYet("first-seen-full")
	d.waitFor(5*time.Minute, "việc first-seen thấy loại domain đã đầy", func() bool {
		if d.count("SELECT count(*) FROM siem.job_state WHERE job = $1 AND detail #> '{report,full}' IS NOT NULL",
			detect.FirstSeenJobName) > 0 {
			return true
		}
		d.exec(`UPDATE siem.job_state SET detail = jsonb_set(detail, '{report,keys}', '{"domain": 200000000}') WHERE job = $1`,
			detect.FirstSeenJobName)
		d.ask(detect.FirstSeenJobName)
		return false
	})
	d.waitSent(10*time.Minute, "first-seen-full")
}

// firstSeenStalled: bảng "lần đầu thấy" của bản cài bị xoá khỏi ClickHouse trong khi jobs đang chạy, nên mọi lượt gom sau
// đều lỗi và mốc gom đứng; việc rule-check thấy sau mười lăm phút. Hỏng thật, chỉ trên database của bài: không giả trạng
// thái, và không đụng dịch vụ dùng chung. Vì vậy bài chờ hơn mười lăm phút.
func (d *drill) firstSeenStalled() {
	d.t.Helper()
	d.send(d.pipeline(), 10)
	d.stored(10)
	d.run("jobs", nil)
	d.waitFor(5*time.Minute, "việc first-seen gom được lượt đầu", func() bool {
		return d.count("SELECT count(*) FROM siem.seen_state") > 0
	})
	d.noneYet("first-seen-stalled")
	testkit.ClickHouseExec(d.t, "DROP TABLE "+d.chDB+".first_seen SYNC")
	d.waitSent(30*time.Minute, "first-seen-stalled")
}

// liveRuleID là luật tức thời mà các kịch bản của matcher thêm vào bảng.
const liveRuleID = "dien-tap-tuc-thoi"

// addLiveRule đưa một luật tức thời đang ghi nhận vào bảng bằng `siemctl rule sync`, như người vận hành giữ luật trong
// Git (luật mới không vào thẳng cảnh báo). Mọi lần đăng nhập hỏng đều khớp; ghi nhận cũng đi hết đường của jobs.
func (d *drill) addLiveRule() {
	d.t.Helper()
	dir := d.t.TempDir()
	rule := "id: " + liveRuleID + "\nversion: 1\nname: Diễn tập luật tức thời\nseverity: low\nmode: record\nkind: realtime\n" +
		"entity: [user.name]\nquery: \"class_uid=3002 status_id=2\"\ntests:\n" +
		"  - match: {class_uid: 3002, status_id: 2, user.name: an}\n  - no_match: {class_uid: 3002, status_id: 1, user.name: an}\n"
	if err := os.WriteFile(filepath.Join(dir, liveRuleID+".yaml"), []byte(rule), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.siemctl(d.t, "rule", "sync", dir)
}

// ruleDisabledByMatcher: matcher báo đã ngắt một luật. Bản tin được ghi thẳng vào topic alert như matcher ghi; việc ngắt
// thật (panic, quá CPU) thử ở TestMatch_PanicRule_T16 và TestMatch_SlowRule_T16.
func (d *drill) ruleDisabledByMatcher() {
	d.t.Helper()
	d.addLiveRule()
	d.run("jobs", nil)
	d.noneYet("rule-matcher:")
	id := uuid.MustParse(installID)
	now := time.Now()
	body, err := proto.Marshal(&alertv1.RuleHealth{
		InstallId: id[:], RuleId: liveRuleID, RuleVersion: 1, State: alertv1.RuleState_RULE_STATE_DISABLED,
		Reason: contract.ReasonMatcherPanic, From: timestamppb.New(now.Add(-time.Minute)), To: timestamppb.New(now),
	})
	if err != nil {
		d.t.Fatal(err)
	}
	record := &kgo.Record{
		Topic: kafkax.NewNames(d.prefix).Alert, Key: []byte(liveRuleID), Value: body,
		Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindRuleHealth)}},
	}
	if err := testkit.Producer(d.t).ProduceSync(d.t.Context(), record).FirstErr(); err != nil {
		d.t.Fatalf("ghi bản tin vào alert: %v", err)
	}
	d.waitSent(20*time.Minute, "rule-matcher:")
}

// matcherStuck: matcher chạy, chốt được một đoạn rồi chết, còn log vẫn vào. Không việc nào khác thấy chuyện đó.
func (d *drill) matcherStuck() {
	d.t.Helper()
	addr := d.pipeline()
	d.run("jobs", nil)
	_, stop := d.run("matcher", nil)
	d.send(addr, 100)
	group, topic := kafkax.Group(d.prefix, match.Group), kafkax.NewNames(d.prefix).EventsNorm
	d.waitFor(2*time.Minute, "thấy matcher chốt offset", func() bool {
		return len(testkit.FetchOffsets(d.t, testkit.Admin(d.t), group)[topic]) > 0
	})
	stop()
	d.noneYet("matcher-stuck")
	d.send(addr, 100)
	d.waitSent(20*time.Minute, "matcher-stuck")
}

// alertsStuck: jobs kẹt ở một lô của alert vì dòng trạng thái của luật bị một giao dịch khác giữ, như khi một lần ghi
// treo. Tín hiệu vẫn nằm trong Kafka, chưa thành cảnh báo.
func (d *drill) alertsStuck() {
	d.t.Helper()
	d.addLiveRule()
	addr := d.pipeline()
	d.run("matcher", nil)
	d.run("jobs", nil)
	d.send(addr, 5)
	d.waitFor(2*time.Minute, "thấy tín hiệu đầu tiên của luật tức thời", func() bool {
		return d.count("SELECT count(*) FROM siem.rule_state WHERE rule_id = $1 AND matches > 0", liveRuleID) == 1
	})
	hold, err := pgx.Connect(d.t.Context(), d.pg.Reveal())
	if err != nil {
		d.t.Fatalf("PostgreSQL: %v", err)
	}
	// Đăng ký sau các run nên chạy trước lúc tắt tiến trình: tắt khi dòng còn bị giữ thì jobs chờ hết hạn của lần ghi.
	d.t.Cleanup(func() { _ = hold.Close(context.Background()) })
	if _, err := hold.Exec(d.t.Context(), "BEGIN"); err != nil {
		d.t.Fatal(err)
	}
	if _, err := hold.Exec(d.t.Context(), "SELECT 1 FROM siem.rule_state WHERE rule_id = $1 FOR UPDATE", liveRuleID); err != nil {
		d.t.Fatal(err)
	}
	d.noneYet("alerts-stuck")
	d.send(addr, 5)
	d.waitSent(20*time.Minute, "alerts-stuck")
}

// archiveEnv là mục archive.* trỏ vào bucket, kèm một người nhận age mới sinh.
func (d *drill) archiveEnv(bucket s3x.Config, extra ...string) []string {
	d.t.Helper()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		d.t.Fatal(err)
	}
	return append([]string{
		"SIEM_ARCHIVE_ENDPOINT=" + bucket.Endpoint, "SIEM_ARCHIVE_REGION=" + bucket.Region, "SIEM_ARCHIVE_BUCKET=" + bucket.Bucket,
		"SIEM_ARCHIVE_ACCESS_KEY=" + bucket.AccessKey.Reveal(), "SIEM_ARCHIVE_SECRET_KEY=" + bucket.SecretKey.Reveal(),
		"SIEM_ARCHIVE_RECIPIENT=" + identity.Recipient().String(), "SIEM_ARCHIVE_CA_FILE=" + bucket.CAFile,
		"SIEM_CLICKHOUSE_HTTP_URL=" + testkit.ClickHouseHTTP(), // kho viết Parquet qua cửa HTTP của ClickHouse
	}, extra...)
}

// archiveUnprotected: bucket giữ phiên bản nhưng không có khoá chống xoá.
func (d *drill) archiveUnprotected() {
	d.t.Helper()
	d.run("jobs", d.archiveEnv(s3test.Bucket(d.t, s3test.Shape{Versioned: true})))
	d.waitSent(15*time.Minute, "archive-unprotected")
}

// archived là các tệp dữ liệu đang có trong bucket.
func (d *drill) archived(bucket s3x.Config) []s3x.Version {
	d.t.Helper()
	client, err := s3x.New(bucket)
	if err != nil {
		d.t.Fatal(err)
	}
	var out []s3x.Version
	for v, err := range client.Versions(d.t.Context(), "") {
		if err != nil {
			d.t.Fatalf("liệt kê bucket: %v", err)
		}
		if strings.HasSuffix(v.Key, ".parquet.age") {
			out = append(out, v)
		}
	}
	return out
}

// exportUntil gửi thêm log, cho đối soát kiểm rồi gọi việc xuất, lặp tới khi bucket có ít nhất files tệp.
func (d *drill) exportUntil(addr string, bucket s3x.Config, files int) {
	d.t.Helper()
	d.waitFor(12*time.Minute, fmt.Sprintf("xuất được %d tệp", files), func() bool {
		if len(d.archived(bucket)) >= files {
			return true
		}
		d.send(addr, 20)
		// Lượt đối soát này có thể chạy trước khi lô vừa gửi vào kho; lô đó được kiểm ở lần hỏi sau.
		d.siemctl(d.t, "reconcile", "run")
		d.ask(archive.JobName)
		return false
	})
}

// archiveFull: trần của bản lưu nhỏ hơn cả tệp đầu tiên.
func (d *drill) archiveFull() {
	d.t.Helper()
	addr := d.pipeline()
	d.run("jobs", d.archiveEnv(s3test.Bucket(d.t, s3test.Protected), "SIEM_ARCHIVE_MAX_BYTES=1000"))
	d.send(addr, 200)
	d.waitFor(12*time.Minute, "gửi được tin archive-full", func() bool {
		d.siemctl(d.t, "reconcile", "run")
		d.ask(archive.JobName)
		return slices.Contains(d.sentKeys(), "archive-full")
	})
	d.waitSent(time.Minute, "archive-full")
}

// archiveNearlyFull: xuất một lượt không đặt trần để biết đã dùng bao nhiêu, rồi bật lại jobs với trần sát con số đó.
func (d *drill) archiveNearlyFull() {
	d.t.Helper()
	addr := d.pipeline()
	bucket := s3test.Bucket(d.t, s3test.Protected)
	env := d.archiveEnv(bucket)
	// Trần rất lớn chứ không để trống: kho chỉ đếm dung lượng đã dùng khi có trần.
	_, stop := d.run("jobs", append(env, "SIEM_ARCHIVE_MAX_BYTES=1099511627776"))
	d.exportUntil(addr, bucket, 1)
	var stored int64
	d.waitFor(2*time.Minute, "đọc được dung lượng đã dùng", func() bool {
		s, err := lease.ReadStatus(d.t.Context(), d.db, archive.JobName)
		if err != nil {
			d.t.Fatal(err)
		}
		rep, ok := archive.ReadReport(s)
		stored = rep.Stored
		return ok && stored > 0
	})
	stop()
	d.noneYet("archive-nearly-full", "archive-full")
	d.run("jobs", append(env, fmt.Sprintf("SIEM_ARCHIVE_MAX_BYTES=%d", stored*100/95)))
	d.ask(archive.JobName)
	d.waitSent(15*time.Minute, "archive-nearly-full")
}

// archiveDamaged: một tệp bị ghi đè bằng khoá của jobs, một tệp khác bị khoá chủ xoá hẳn mọi phiên bản.
func (d *drill) archiveDamaged() {
	d.t.Helper()
	addr := d.pipeline()
	bucket := s3test.Bucket(d.t, s3test.Protected)
	d.run("jobs", d.archiveEnv(bucket))
	d.exportUntil(addr, bucket, 1)
	d.exportUntil(addr, bucket, 2)
	files := d.archived(bucket)
	d.noneYet("archive-tampered", "archive-missing")
	if err := s3test.NewVandal(d.t, bucket).Overwrite(d.t.Context(), files[0].Key, "đã bị đè"); err != nil {
		d.t.Fatal(err)
	}
	if err := s3test.NewOwner(d.t, bucket).Destroy(d.t.Context(), files[1].Key, files[1].ID); err != nil {
		d.t.Fatal(err)
	}
	d.ask(archive.AuditJobName)
	d.waitSent(15*time.Minute, "archive-tampered", "archive-missing")
}

// archiveLate: phần đã đối soát biến mất khỏi kho trước khi được xuất, và bản lưu đã trễ ba ngày. Sự kiện mất là thật; mốc ba
// ngày và mười ngày đã chạy là giả.
func (d *drill) archiveLate() {
	d.t.Helper()
	addr := d.pipeline()
	_, stop := d.run("jobs", nil)
	d.send(addr, 50)
	d.stored(50)
	// Việc xuất chỉ đụng phần đã đối soát, nên mốc phải qua hết 50 bản ghi trước khi chúng biến mất.
	topic := kafkax.NewNames(d.prefix).EventsNorm
	d.waitFor(5*time.Minute, "đối soát kiểm tới cuối events.norm", func() bool {
		d.siemctl(d.t, "reconcile", "run")
		for partition, end := range d.ends(topic) {
			if d.count("SELECT count(*) FROM siem.reconcile_state WHERE partition = $1 AND verified_to >= $2", partition, end) == 0 {
				return false
			}
		}
		return true
	})
	stop()
	d.loseEvents()

	d.pastRun(240 * time.Hour)
	last := archive.Report{ExportedTo: time.Now().Add(-72 * time.Hour)}
	if err := lease.Record(d.t.Context(), d.db, archive.JobName, 30*time.Minute, lease.Outcome{Report: last}, nil); err != nil {
		d.t.Fatal(err)
	}
	d.exec("UPDATE siem.job_state SET next_run_at = now() WHERE job = $1", archive.JobName)
	d.run("jobs", d.archiveEnv(s3test.Bucket(d.t, s3test.Protected)))
	d.waitSent(15*time.Minute, "archive-late")
}

// backupsLate: ba báo động đọc trạng thái mà hai hẹn giờ ngoài jobs để lại. Bài ghi trạng thái cũ vào thẳng bảng: đây là giả mốc
// thời gian, vì chờ thật mất chín ngày.
func (d *drill) backupsLate() {
	d.t.Helper()
	d.pastRun(3 * time.Hour)
	for job, state := range map[string]struct {
		report any
		age    time.Duration
	}{
		recovery.BackupJobName: {recovery.Backup{Stored: 900, MaxStored: 1000}, 50 * time.Hour},
		recovery.VerifyJobName: {recovery.Verdict{}, 9 * 24 * time.Hour},
	} {
		if err := lease.Record(d.t.Context(), d.db, job, 24*time.Hour, lease.Outcome{Report: state.report}, nil); err != nil {
			d.t.Fatal(err)
		}
		d.exec("UPDATE siem.job_state SET last_ok_at = now() - $2::interval WHERE job = $1", job, state.age)
	}
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "backup-late", "backup-nearly-full", "restore-verify-late")
}

// channelDown: kênh thứ hai trỏ vào một cổng không ai nghe. Kênh "mail" phải là kênh báo việc đó. Không phá mật khẩu của hộp
// thư thật: thử sai nhiều lần dễ bị nhà cung cấp khoá tài khoản.
func (d *drill) channelDown() {
	d.t.Helper()
	d.addChannel("http://127.0.0.1:9/ khoa-ky-cua-kenh-hong-0123456789abcdef\n", "hong", "-kind", "webhook")
	d.run("jobs", nil)
	d.noneYet("channel-down:")
	// Kênh bị coi là hỏng sau ba lần hỏng liền; mỗi lần thử chỉ tính một lần, rồi tin thử bị bỏ.
	for range 3 {
		var errOut bytes.Buffer
		err := siemctl.Run(d.t.Context(), []string{"notify", "test", "hong"}, d.admin, siemctl.Stdin{}, io.Discard, &errOut)
		d.t.Logf("notify test hong (phải hỏng): %v", err)
	}
	d.waitSent(15*time.Minute, "channel-down:hong")
}

// emergencyUntried: tài khoản khẩn cấp đã tạo mà quá 90 ngày chưa ai đăng nhập thử. Bài ghi thẳng một tài khoản tạo 100
// ngày trước: đây là giả mốc thời gian, vì chờ thật mất ba tháng. Mật khẩu không cần thật, vì việc nhắc chỉ đọc tên, giờ
// tạo và giờ vào gần nhất.
func (d *drill) emergencyUntried() {
	d.t.Helper()
	d.exec(`INSERT INTO siem.users (user_id, login, role_id, totp_secret, emergency, created_at)
		VALUES (gen_random_uuid(), 'khan-cap', 'admin', '\x00', true, now() - interval '100 days')`)
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "emergency-untried:")
}

// emergencyMissing: bản cài đã bật đăng nhập qua nhà cung cấp mà không có tài khoản khẩn cấp nào đang bật. jobs chỉ đọc
// mục oidc để biết nó có bật hay không và không gọi nhà cung cấp, nên địa chỉ trong bài không cần sống.
func (d *drill) emergencyMissing() {
	d.t.Helper()
	file := filepath.Join(d.t.TempDir(), "oidc.yaml")
	const section = `oidc:
  issuer: https://sso.invalid
  client_id: siem-go
  client_secret_file: /khong-doc
  redirect_url: https://may-siem.invalid/login/oidc/callback
`
	if err := os.WriteFile(file, []byte(section), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.flags = []string{"-config=" + file}
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "emergency-missing")
}

// apiKeyIdle: một người đã nối có khoá API mà 25 ngày chưa đăng nhập, tức còn năm ngày là khoá ngừng. Bài ghi thẳng
// người đó với giờ vào lùi lại: đây là giả mốc thời gian, vì chờ thật mất gần một tháng. jobs không cần mục oidc: người
// đã nối là đủ để nhắc.
func (d *drill) apiKeyIdle() {
	d.t.Helper()
	d.exec(`INSERT INTO siem.users (user_id, login, role_id, oidc_issuer, oidc_subject, created_at, last_login_at)
		VALUES (gen_random_uuid(), 'lan', 'analyst', 'https://sso.invalid', 'sub-lan', now() - interval '90 days', now() - interval '25 days')`)
	if _, _, err := auth.NewStore(d.db).CreateKey(d.t.Context(), "lan", "bot", []auth.Permission{auth.AlertsRead}, 24*time.Hour); err != nil {
		d.t.Fatalf("tạo khoá: %v", err)
	}
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "apikey-idle:")
}

// parserBroken: một parser người dùng đã lưu không còn biên dịch được. Bài ghi thẳng tệp hỏng vào database, vì mọi lệnh đều
// biên dịch trước khi ghi; ngoài đời chuyện này tới sau khi đổi phiên bản siem-go.
func (d *drill) parserBroken() {
	d.t.Helper()
	d.exec("INSERT INTO siem.parsers (name, revision) VALUES ('hong', 1)")
	d.exec("INSERT INTO siem.parser_versions (name, revision, version, source) VALUES ('hong', 1, '1.0.0', 'id: hong')")
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "parser:hong")
}

// rawDeadLetter: một bản ghi của ingest.raw mà normalizer không đọc được, nên đi vào topic lỗi. Đường của parser panic kết
// thúc ở cùng topic đó; bài dùng bản ghi rác vì không cài được parser panic vào bản chạy thật.
func (d *drill) rawDeadLetter() {
	d.t.Helper()
	d.run("normalizer", nil)
	names := kafkax.NewNames(d.prefix)
	producer, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(producer.Close)
	if err := producer.ProduceSync(d.t.Context(), &kafkax.Record{Topic: names.IngestRaw, Value: []byte("khong phai protobuf")}); err != nil {
		d.t.Fatalf("ghi ingest.raw: %v", err)
	}
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "raw-dlq")
}

// auditBroken: ai đó sửa một dòng kiểm toán chưa kịp chép ra ngoài.
func (d *drill) auditBroken() {
	d.t.Helper()
	d.exec("UPDATE siem.audit_log SET actor = 'ke-sua' WHERE seq = 2")
	d.run("jobs", nil)
	d.waitSent(15*time.Minute, "audit-chain-broken")
}

// auditCopied chờ tới khi việc chép đã qua dòng cuối của nhật ký.
func (d *drill) auditCopied() {
	d.t.Helper()
	d.waitFor(2*time.Minute, "chép hết nhật ký kiểm toán", func() bool {
		return d.count("SELECT count(*) FROM siem.audit_export WHERE seq = (SELECT max(seq) FROM siem.audit_log)") == 1
	})
}

// auditRewritten: ai đó cắt đuôi nhật ký sau khi nó đã ra bản sao ngoài. Các dòng còn lại vẫn liền nhau.
func (d *drill) auditRewritten() {
	d.t.Helper()
	d.run("jobs", nil)
	d.auditCopied()
	d.noneYet("audit-rewritten", "audit-chain-broken")
	d.exec("DELETE FROM siem.audit_log WHERE seq = (SELECT max(seq) FROM siem.audit_log)")
	d.waitSent(15*time.Minute, "audit-rewritten")
}

// auditCopyLate: Kafka vẫn trả lời và vẫn đo được, mà không nhận bản ghi nào của events.norm: topic chỉ nhận lô tối đa
// 100 byte. Kafka chết hẳn thì tin là ingest-failing hay queue-unmeasured, không phải khoá này. Nâng min.insync.replicas
// quá số bản sao không làm được việc này: Kafka hạ nó về đúng số bản sao.
func (d *drill) auditCopyLate() {
	d.t.Helper()
	d.run("jobs", nil)
	d.auditCopied()
	topic, tiny := kafkax.NewNames(d.prefix).EventsNorm, "100"
	altered, err := testkit.Admin(d.t).AlterTopicConfigs(d.t.Context(), []kadm.AlterConfig{{Name: "max.message.bytes", Value: &tiny}}, topic)
	if err != nil || len(altered) != 1 || altered[0].Err != nil {
		d.t.Fatalf("hạ max.message.bytes của %s: %v %+v", topic, err, altered)
	}
	d.siemctl(d.t, "source", "create", "mot-dong-moi", "-parser", "sshd")
	d.waitSent(20*time.Minute, "audit-copy-late")
}

// udpLost: thiết bị gửi syslog UDP nhanh hơn mức hàng đợi của nguồn giữ được. Hàng đợi bị hạ xuống 4 KiB để gói mất thật
// ở tải vừa phải; phần còn lại của đường (đếm, ghi theo phút, việc nền, sự cố, tin) là thật.
func (d *drill) udpLost() {
	d.t.Helper()
	logs, _ := d.run("ingest", []string{
		"SIEM_INGEST_SYSLOG_UDP_ADDR=127.0.0.1:0", "SIEM_INGEST_QUEUE_BYTES=4096", "SIEM_INGEST_TOTAL_QUEUE_BYTES=8192",
	})
	d.siemctl(d.t, "source", "address", "add", "web-01", "-channel", "udp", "-cidr", "127.0.0.1")
	d.run("jobs", nil)
	d.noneYet("udp-loss:")
	var dialer net.Dialer
	conn, err := dialer.DialContext(d.t.Context(), "udp", listenAddr(d.t, logs.String(), "syslog udp listening: not encrypted, the sender is "+
		"identified only by its declared address, which can be spoofed, and datagrams can be lost"))
	if err != nil {
		d.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.t.Cleanup(func() {
		cancel()
		<-done
		_ = conn.Close()
	})
	go func() {
		defer close(done)
		// 20 gói mỗi 10 ms là 2.000 gói mỗi giây, gấp đôi ngưỡng tải của việc canh mất gói.
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		line := []byte("<86>1 2026-01-01T00:00:00Z bastion sshd 811 - - Failed password for root from 203.0.113.9 port 4022 ssh2")
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				for range 20 {
					_, _ = conn.Write(line) // cổng đã đóng lúc tắt thì ghi hỏng; bài không cần biết
				}
			}
		}
	}()
	d.waitSent(20*time.Minute, "udp-loss:")
}

// overQuota: nguồn web-01 chỉ được 100 KB mỗi giây, mức nhỏ nhất khai được, mà gửi liền các lô 2 MB. Thùng của nó chứa sẵn
// 4 MiB, nên cửa nhận vài lô rồi trả 429; lần bị trả đó đi vào PostgreSQL và thành tin.
func (d *drill) overQuota() {
	d.t.Helper()
	d.siemctl(d.t, "source", "limit", "web-01", "100000")
	logs, _ := d.run("ingest", nil)
	d.run("jobs", nil)
	d.noneYet("quota:")
	addr := d.door(logs)
	// Dòng dài 1.000 byte: một lô chỉ được 10.000 dòng, nên lô 2 MB không thể gồm dòng ngắn.
	body := bytes.Repeat([]byte("<86>1 2026-01-01T00:00:00Z bastion app 811 - - "+strings.Repeat("x", 952)+"\n"), 2000)
	for sent := 1; ; sent++ {
		status, _, _ := d.postIngest(d.t, addr, fmt.Sprintf("han-muc-%d", sent), body)
		if status == http.StatusTooManyRequests {
			break
		}
		if status != http.StatusOK || sent == 10 {
			d.t.Fatalf("lô thứ %d: HTTP %d; muốn nhận vài lô rồi 429", sent, status)
		}
	}
	d.waitSent(10*time.Minute, "quota:web-01")
}

// diskLow: ClickHouse của nhóm này có ổ nhỏ hơn 15 GB, nên lượt đo đầu tiên đã thấy.
func (d *drill) diskLow() {
	d.t.Helper()
	d.run("jobs", nil)
	d.waitSent(10*time.Minute, "disk-low")
	// Khoá disk-low gộp hai ổ, và ổ của Kafka trên lab là ổ thật của máy: máy gần đầy thì bài đạt mà ổ 13 GB chẳng thử gì.
	if d.count("SELECT count(*) FROM siem.health_issues WHERE issue_key = 'disk-low' AND starts_with(summary, 'ổ của ClickHouse còn')") != 1 {
		d.t.Fatal("disk-low không phải do ổ của ClickHouse: kết quả giả")
	}
}

// walLateAndKit: PostgreSQL của nhóm này bật lưu WAL mà lệnh lưu luôn hỏng, và bản cài mới chưa ai kiểm phiếu khôi phục. Bài ép
// đóng một đoạn WAL rồi chờ thật mười phút.
func (d *drill) walLateAndKit() {
	d.t.Helper()
	d.exec("SELECT pg_switch_wal()")
	d.run("jobs", nil)
	d.waitSent(30*time.Minute, "wal-late", "kit-unchecked")
}

// geoIP: tệp thành phố dựng từ 100 ngày trước rồi bị chép rác đè lên, tệp nhà mạng không có. Dữ liệu cũ báo ngay; tệp
// hỏng báo khi normalizer xét lại (30 giây) và ghi tình trạng (một phút), trong lúc nó vẫn dùng bản trong RAM; thiếu tệp
// chỉ báo sau 10 phút thiếu thật.
func (d *drill) geoIP() {
	d.t.Helper()
	dir := d.t.TempDir()
	city := filepath.Join(dir, "city.mmdb")
	mmdbtest.WriteBytes(d.t, city, mmdbtest.Build(mmdbtest.File{
		Type: "DBIP-City-Lite", Built: time.Now().Add(-100 * 24 * time.Hour),
		Networks: []mmdbtest.Network{{Prefix: "203.0.113.0/24", Record: map[string]any{}}},
	}))
	d.run("normalizer", []string{"SIEM_ENRICH_GEOIP_CITY_FILE=" + city, "SIEM_ENRICH_GEOIP_ASN_FILE=" + filepath.Join(dir, "asn.mmdb")})
	d.noneYet("geoip-broken:", "geoip-missing:", "geoip-old:")
	d.run("jobs", nil)
	d.waitSent(10*time.Minute, "geoip-old:")
	if err := os.WriteFile(city, []byte("khong phai mmdb"), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.waitSent(10*time.Minute, "geoip-broken:")
	d.waitSent(20*time.Minute, "geoip-missing:")
}

// certificates: cửa nhận chạy bằng chứng chỉ chỉ còn hai ngày, rồi một tệp mới chép dở đè lên nó. Sự cố về hạn tới
// ngay; sự cố về tệp tới sau năm phút, khi cổng vẫn đang đưa bản cũ.
func (d *drill) certificates() {
	d.t.Helper()
	pair := d.pki.ServerValid(d.t, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour)) // cùng đường tệp mà cửa nhận đọc
	d.run("ingest", nil)
	d.noneYet("cert-expiry:", "cert-file:")
	d.run("jobs", nil)
	d.waitSent(10*time.Minute, "cert-expiry:")
	if err := os.WriteFile(pair.CertFile, []byte("-----BEGIN CERTIFICATE-----\n"), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.waitSent(15*time.Minute, "cert-file:")
}
