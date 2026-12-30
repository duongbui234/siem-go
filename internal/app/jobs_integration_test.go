//go:build integration

package app_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Vòng việc nền trong tiến trình -target=jobs thật (LLD 05 mục 3.2, 3.13).

// jobsProcess là một tiến trình -target=jobs đang chạy, cùng hai kho và topic của riêng nó.
type jobsProcess struct {
	adm   *admin
	logs  *logBuffer
	conn  *pgx.Conn      // tài khoản quản trị
	admin logging.Secret // DSN của conn
	store string         // database ClickHouse
	names kafkax.Names
}

// installKey là khoá bản cài của mọi bài ở tệp này: giá trị công khai của lab.
var installKey = strings.Repeat("1ab0", 16)

// seedRules gieo bộ luật đi kèm repo vào bảng luật, như siemctl migrate up.
func seedRules(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	rules, err := detect.LoadDir("../../content/rules")
	if err != nil {
		t.Fatalf("luật đi kèm: %v", err)
	}
	if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, rules)
		return err
	}); err != nil {
		t.Fatalf("gieo luật: %v", err)
	}
}

// startJobs dựng hai kho và bốn topic riêng (ingest.raw, events.norm, topic lỗi của nó, alert), rồi chạy -target=jobs trên chúng. before (nếu có) sửa PostgreSQL trước khi
// tiến trình khởi động. Tắt êm ở Cleanup, và đòi Run không lỗi.
func startJobs(t *testing.T, before string, opts ...app.Option) jobsProcess {
	t.Helper()
	p := jobsProcess{admin: testkit.MigratedPostgres(t), store: chtest.Database(t), logs: &logBuffer{}}
	identity := testkit.InstallPostgres(t, p.admin)
	prefix := testkit.Name(t, "jobs") + "-"
	names := kafkax.NewNames(prefix)
	p.names = names
	key, err := secretbox.ParseKey(logging.Secret(installKey))
	if err != nil {
		t.Fatal(err)
	}
	createTopics(t, identity.Profile, names, nil, names.EventsNorm, names.EventsNormDLQ, names.IngestRaw, names.Alert)
	if p.conn, err = pgx.Connect(t.Context(), p.admin.Reveal()); err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = p.conn.Close(context.Background()) })
	if err := install.BindKey(t.Context(), p.conn, identity.ID, key); err != nil {
		t.Fatal(err)
	}
	seedRules(t, p.conn)
	p.exec(t, before)
	env := []string{
		"SIEM_INSTALL_KEY=" + installKey,
		"SIEM_INSTALL_ID=" + identity.ID.String(),
		"SIEM_INSTALL_PROFILE=" + string(identity.Profile),
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, p.admin, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_CLICKHOUSE_ADDR=" + testkit.ClickHouseAddr()[0],
		"SIEM_CLICKHOUSE_DATABASE=" + p.store,
		"SIEM_JOBS_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
	}
	l := newPipeListener()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-target=jobs"}, env, p.logs,
			append(opts, app.WithListen(func(string) (net.Listener, error) { return l, nil }))...)
		_ = l.Close()
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v, muốn nil", err)
		}
	})
	p.adm = newAdmin(t, l)
	return p
}

// exec chạy các câu sql bằng tài khoản quản trị; rỗng thì thôi.
func (p jobsProcess) exec(t *testing.T, sql string) {
	t.Helper()
	if sql == "" {
		return
	}
	if _, err := p.conn.Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// check nhờ jobs chạy retention-check ngay rồi trả khoá các sự cố mà lượt đó thấy.
func (p jobsProcess) check(t *testing.T) []string {
	t.Helper()
	before, err := lease.ReadStatus(t.Context(), p.conn, retention.CheckJob)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Ask(t.Context(), p.conn, retention.CheckJob, struct{}{}); err != nil {
		t.Fatal(err)
	}
	var s lease.Status
	waitUntil(t, "retention-check chạy tốt một lượt", func() bool {
		if s, err = lease.ReadStatus(t.Context(), p.conn, retention.CheckJob); err != nil {
			t.Fatal(err)
		}
		return s.LastOK.After(before.LastOK)
	})
	var keys []string
	for _, problem := range s.Problems {
		if !problem.Urgent {
			t.Errorf("sự cố %q không gấp", problem.Text)
		}
		keys = append(keys, problem.Key)
	}
	return keys
}

// ctl chạy một lệnh siemctl như người vận hành và trả stdout.
func (p jobsProcess) ctl(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := siemctl.Run(t.Context(), args, []string{
		"SIEM_POSTGRES_ADMIN_DSN=" + p.admin.Reveal(),
		"SIEM_CLICKHOUSE_ADDR=" + testkit.ClickHouseAddr()[0],
		"SIEM_CLICKHOUSE_DATABASE=" + p.store,
		"SIEM_PASSWORD_SIEM_READER=" + chtest.Password.Reveal(),
		"SIEM_INSTALL_KEY=" + installKey,
	}, siemctl.Stdin{Reader: strings.NewReader("mat-khau-thu\n")}, &out, &errOut); err != nil {
		t.Fatalf("siemctl %v: %v\n%s", args, err, errOut.String())
	}
	return out.String()
}

// TestRetention_DailyDrift_Nano6: việc nền trong jobs so hạn khai với hạn thật của kho. Sửa tay hạn khai,
// hay sửa tay TTL của bảng, mỗi ca đúng một sự cố gấp, và `retention show` nói ra cùng chỗ đó. Đổi hạn
// đúng cách trong vòng một giờ thì chưa xét, vì log mới nhất còn mang hạn cũ một cách hợp lệ.
func TestRetention_DailyDrift_Nano6(t *testing.T) {
	t.Parallel()
	const settled = "UPDATE siem.storage_classes SET changed_at = now() - interval '2 hours'; "
	p := startJobs(t, settled)
	now := time.Now().UTC().Truncate(time.Millisecond)
	ins, err := chquery.OpenInserter(chtest.Config(p.store, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()
	if err := ins.Insert(t.Context(), "events", "drift", []chquery.Column{
		{Name: "event_id", Values: []string{strings.Repeat("e", 16)}},
		{Name: "time", Values: []time.Time{now}},
		{Name: "received_at", Values: []time.Time{now}},
		{Name: "expires_at", Values: []time.Time{retention.Policy{RetentionDays: 90}.ExpiresAt(now)}},
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	waitUntil(t, "jobs đăng ký việc", func() bool {
		_, err := lease.ReadStatus(t.Context(), p.conn, retention.CheckJob)
		return err == nil
	})

	if got := p.check(t); got != nil {
		t.Errorf("chưa ai sửa gì mà có sự cố %v", got)
	}
	if out := p.ctl(t, "retention", "show"); strings.Contains(out, "LỆCH") || !strings.Contains(out, "không thấy sự cố") {
		t.Errorf("retention show khi khớp:\n%s", out)
	}

	p.exec(t, "UPDATE siem.storage_classes SET retention_days = 30")
	if diff := cmp.Diff([]string{"retention-class-0"}, p.check(t)); diff != "" {
		t.Errorf("sửa tay hạn khai (-muốn +được):\n%s", diff)
	}
	out := p.ctl(t, "retention", "show")
	if !strings.Contains(out, "LỆCH: lớp 0 khai 30 ngày, log mới nhất giữ 90 ngày") || !strings.Contains(out, "thấy 1 sự cố") {
		t.Errorf("retention show khi lệch:\n%s", out)
	}

	p.exec(t, "UPDATE siem.storage_classes SET retention_days = 90")
	testkit.ClickHouseExec(t, "ALTER TABLE "+p.store+".events MODIFY TTL received_at + INTERVAL 3 DAY SETTINGS materialize_ttl_after_modify = 0")
	if diff := cmp.Diff([]string{"retention-ttl"}, p.check(t)); diff != "" {
		t.Errorf("sửa tay TTL (-muốn +được):\n%s", diff)
	}

	testkit.ClickHouseExec(t, "ALTER TABLE "+p.store+".events MODIFY TTL expires_at SETTINGS materialize_ttl_after_modify = 0")
	p.ctl(t, "retention", "set", "0", "30", "-confirm", "30")
	if got := p.check(t); got != nil {
		t.Errorf("vừa đổi hạn đúng cách mà có sự cố %v", got)
	}
	p.exec(t, settled)
	if diff := cmp.Diff([]string{"retention-class-0"}, p.check(t)); diff != "" {
		t.Errorf("đổi hạn đã hai giờ mà log mới vẫn mang hạn cũ (-muốn +được):\n%s", diff)
	}
}

// diskLow báo máy đang chạy bài có dưới 16 GB trống. Khi đó disk-check mở một sự cố gấp thật, và bài nào đếm sự cố phải trừ nó ra.
func (p jobsProcess) diskLow(t *testing.T) bool {
	t.Helper()
	s, err := lease.ReadStatus(t.Context(), p.conn, monitor.DiskJobName)
	if err != nil {
		t.Fatal(err)
	}
	return len(s.Problems) > 0
}

// TestIssues_FromRealJob: retention-check không biết gì về bảng sự cố; nó chỉ trả danh sách những gì đang sai, và sự cố tự có mặt ở siemctl issues cùng số đo (LLD 06 mục 3.1).
func TestIssues_FromRealJob(t *testing.T) {
	t.Parallel()
	p := startJobs(t, "")
	testkit.ClickHouseExec(t, "ALTER TABLE "+p.store+".events MODIFY TTL received_at + INTERVAL 3 DAY SETTINGS materialize_ttl_after_modify = 0")
	waitUntil(t, "jobs đăng ký hai việc", func() bool {
		all, err := lease.ReadAll(t.Context(), p.conn)
		_, check := all[retention.CheckJob]
		_, issues := all[monitor.JobName]
		return err == nil && check && issues
	})
	p.check(t)
	waitUntil(t, "disk-check xong một lượt", func() bool {
		s, err := lease.ReadStatus(t.Context(), p.conn, monitor.DiskJobName)
		return err == nil && !s.LastOK.IsZero()
	})
	want := 1
	if p.diskLow(t) {
		want = 2
	}
	if _, err := lease.Do(t.Context(), p.conn, monitor.JobName, struct{}{}); err != nil {
		t.Fatal(err)
	}
	if out := p.ctl(t, "issues"); !strings.Contains(out, fmt.Sprintf("Đang mở %d sự cố, %d gấp", want, want)) || !strings.Contains(out, "retention-ttl") {
		t.Errorf("siemctl issues khi TTL bị sửa tay:\n%s", out)
	}
	waitUntil(t, "số đo thấy một sự cố gấp", func() bool {
		_, metrics := p.adm.get("/metrics")
		return strings.Contains(metrics, fmt.Sprintf(`siem_issues_open{urgent="true"} %d`, want)) && strings.Contains(metrics, `siem_issues_open{urgent="false"} 0`)
	})
}

// TestAge_ClickHouseDown_Nano8: kho sự kiện chết từ đầu, và một bản ghi đã chờ mười phút trong events.norm. Sự cố vẫn mở, vì tuổi đo từ Kafka. Đo từ kho thì "log mới nhất" chỉ đứng yên, mà không ai biết nó đứng yên.
func TestAge_ClickHouseDown_Nano8(t *testing.T) {
	t.Parallel()
	store := testkit.NewDialer(t)
	store.Cut()
	p := startJobs(t, "INSERT INTO siem.run_spans (started_at, last_tick_at) VALUES (now() - interval '1 hour', now())", app.WithClickHouseDial(store.Dial))
	waiting := &kgo.Record{Topic: p.names.EventsNorm, Value: []byte("đang chờ"), Timestamp: time.Now().Add(-10 * time.Minute)}
	if err := testkit.Producer(t).ProduceSync(t.Context(), waiting).FirstErr(); err != nil {
		t.Fatal(err)
	}
	var s lease.Status
	waitUntil(t, "store-check thấy bản ghi đang chờ", func() bool {
		if err := lease.Ask(t.Context(), p.conn, monitor.StoreJobName, struct{}{}); err != nil {
			return false // việc chưa được đăng ký
		}
		var err error
		s, err = lease.ReadStatus(t.Context(), p.conn, monitor.StoreJobName)
		return err == nil && len(s.Problems) > 0
	})
	if got := s.Problems[0]; got.Key != "store-late" || !got.Urgent || !strings.Contains(got.Text, "events.norm") {
		t.Errorf("sự cố %+v, muốn store-late gấp ở events.norm", got)
	}
	// Việc hỏi thẳng kho thì hỏng, và nói là hỏng: không có con số nào thay cho "không biết".
	waitUntil(t, "disk-check hỏng", func() bool {
		s, err := lease.ReadStatus(t.Context(), p.conn, monitor.DiskJobName)
		return err == nil && s.LastError != "" && s.LastOK.IsZero()
	})
}

// TestJobs_EarlyWarningsRun: trên một bản cài khoẻ, bốn việc báo trước đều chạy tốt một lượt mà không thấy gì, và mỗi việc để lại số đo thật.
func TestJobs_EarlyWarningsRun(t *testing.T) {
	t.Parallel()
	p := startJobs(t, "")
	reports := map[string]string{}
	for _, job := range []string{monitor.QueueJobName, monitor.StoreJobName, monitor.DiskJobName, detect.CheckJobName} {
		waitUntil(t, job+" chạy tốt một lượt", func() bool {
			s, err := lease.ReadStatus(t.Context(), p.conn, job)
			if len(s.Problems) > 0 && s.Problems[0].Key != "disk-low" { // máy chạy bài có thể gần hết đĩa thật
				t.Fatalf("%s thấy %+v", job, s.Problems)
			}
			reports[job] = string(s.Report)
			return err == nil && !s.LastOK.IsZero()
		})
	}
	if disk := reports[monitor.DiskJobName]; !strings.Contains(disk, `"days": 90`) || strings.Contains(disk, `"free": 0`) {
		t.Errorf("disk-check: %s, muốn 90 ngày và chỗ trống thật", disk)
	}
	if out := p.ctl(t, "retention", "show"); !strings.Contains(out, "chưa đo, cần số liệu của một ngày") {
		t.Errorf("retention show không nói gì về đĩa:\n%s", out)
	}
	waitUntil(t, "phép đo hàng đợi đủ hai topic", func() bool {
		if err := lease.Ask(t.Context(), p.conn, monitor.QueueJobName, struct{}{}); err != nil {
			t.Fatal(err)
		}
		s, err := lease.ReadStatus(t.Context(), p.conn, monitor.QueueJobName)
		return err == nil && strings.Count(string(s.Report), `"measured": true`) == 2
	})
}

// TestJobs_SendsThroughEgress_T37: tin thử đi từ siemctl qua hộp thư chờ tới jobs, jobs mở được bí mật của kênh bằng khoá bản cài, rồi bị cửa ra Internet chặn vì đích là loopback. Kênh trỏ vào máy trong nhà mà không khai egress.allow thì phải ra đúng chữ "blocked", và không gói tin nào tới đó.
func TestJobs_SendsThroughEgress_T37(t *testing.T) {
	t.Parallel()
	inside, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // cổng của bài
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inside.Close() })
	reached := make(chan struct{}, 1)
	go func() {
		if conn, err := inside.Accept(); err == nil {
			_ = conn.Close()
			reached <- struct{}{}
		}
	}()
	p := startJobs(t, "")
	p.ctl(t, "notify", "add", "mail", "-kind", "email", "-target", "ban@vi-du.test", "-server", inside.Addr().String())
	if _, err := notify.Test(t.Context(), p.conn, "mail", 30*time.Second); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("tin thử tới một địa chỉ nội bộ: %v, muốn blocked", err)
	}
	select {
	case <-reached:
		t.Error("jobs đã nối tới địa chỉ nội bộ")
	default:
	}
	if out := p.ctl(t, "notify", "list"); !strings.Contains(out, "hỏng 1 lần liền: blocked") || strings.Contains(out, "mat-khau-thu") {
		t.Errorf("notify list:\n%s", out)
	}
}

// TestJobs_ClickHouseDependency_TD32: jobs báo ClickHouse sống hay chết theo kết quả thật của lần đọc kho
// gần nhất, từ việc nền lẫn từ luật. /readyz vẫn 200: kho chết không phải lỗi của tiến trình (ADR-0029).
func TestJobs_ClickHouseDependency_TD32(t *testing.T) {
	t.Parallel()
	up := func(p jobsProcess, want string) func() bool {
		return func() bool {
			_, metrics := p.adm.get("/metrics")
			code, ready := p.adm.get("/readyz")
			state := map[string]string{"0": "down", "1": "up"}[want]
			return strings.Contains(metrics, `siem_dependency_up{dependency="clickhouse",target="jobs"} `+want) &&
				code == http.StatusOK && strings.Contains(ready, `"clickhouse":"`+state+`"`)
		}
	}
	t.Run("việc nền", func(t *testing.T) {
		t.Parallel()
		store := testkit.NewDialer(t)
		// Một bản khác đang giữ luật cả ngày: chỉ còn việc nền đọc kho.
		p := startJobs(t, `INSERT INTO siem.rule_state (rule_id, rule_version, covered_until, lease_owner, lease_until)
			VALUES ('do-mat-khau', 1, now(), 'ban-khac', now() + interval '1 day')`, app.WithClickHouseDial(store.Dial))
		waitUntil(t, "kho sống", up(p, "1"))
		p.check(t) // không chỉ mình retention-check đọc kho, nên "kho sống" chưa nói rằng nó đã chạy tốt lần nào
		store.Cut()
		if err := lease.Ask(t.Context(), p.conn, retention.CheckJob, struct{}{}); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "thấy kho chết", up(p, "0"))
		waitUntil(t, "loại lỗi được ghi", func() bool {
			s, err := lease.ReadStatus(t.Context(), p.conn, retention.CheckJob)
			return err == nil && s.LastError == "network" && !s.LastOK.IsZero()
		})
		store.Restore()
		p.check(t)
		waitUntil(t, "kho sống lại", up(p, "1"))
	})
	t.Run("luật", func(t *testing.T) {
		t.Parallel()
		store := testkit.NewDialer(t)
		store.Cut()
		// Ngược lại: bản khác đang giữ mọi việc nền đọc kho.
		p := startJobs(t, `INSERT INTO siem.job_state (job, period, lease_owner, lease_until)
			SELECT job, interval '1 day', 'ban-khac', now() + interval '1 day' FROM unnest(ARRAY['`+retention.CheckJob+`', '`+reconcile.JobName+`', '`+monitor.DiskJobName+`', '`+monitor.SourceJobName+`']) AS job`,
			app.WithClickHouseDial(store.Dial))
		waitUntil(t, "thấy kho chết", up(p, "0"))
	})
}

// TestJobs_KafkaDown: đối soát là thứ đầu tiên trong jobs cần Kafka. Kafka chết từ lúc khởi động thì luật
// và việc nền khác vẫn chạy, /readyz vẫn 200 và nói Kafka chết; Kafka sống lại thì đối soát tự chạy được.
func TestJobs_KafkaDown(t *testing.T) {
	t.Parallel()
	kafka := testkit.NewDialer(t)
	kafka.Cut()
	p := startJobs(t, "", app.WithKafkaDial(kafka.Dial))
	waitUntil(t, "luật chạy được khi Kafka chết", func() bool {
		_, metrics := p.adm.get("/metrics")
		return strings.Contains(metrics, `siem_detect_runs_total{result="ok",rule="do-mat-khau"}`)
	})
	p.check(t) // retention-check xong một lượt
	waitUntil(t, "/readyz nói Kafka chết", func() bool {
		code, ready := p.adm.get("/readyz")
		return code == http.StatusOK && strings.Contains(ready, `"kafka":"down"`)
	})
	if s, err := lease.ReadStatus(t.Context(), p.conn, reconcile.JobName); err != nil || !s.LastOK.IsZero() {
		t.Errorf("đối soát = %+v, %v; muốn chưa lượt nào tốt", s, err)
	}

	kafka.Restore()
	waitUntil(t, "đối soát chạy được", func() bool {
		if err := lease.Ask(t.Context(), p.conn, reconcile.JobName, struct{}{}); err != nil {
			t.Fatal(err)
		}
		s, err := lease.ReadStatus(t.Context(), p.conn, reconcile.JobName)
		return err == nil && !s.LastOK.IsZero()
	})
	waitUntil(t, "/readyz nói Kafka sống", func() bool {
		_, ready := p.adm.get("/readyz")
		return strings.Contains(ready, `"kafka":"up"`)
	})
}

// TestJobs_WeakTopicExits: events.norm sai cấu hình thì jobs thoát và nêu tên topic, như mọi target dùng
// Kafka: đối soát một topic có thể mất dữ liệu mà không ai biết là vô nghĩa.
func TestJobs_WeakTopicExits(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	prefix := testkit.Name(t, "jobs-weak") + "-"
	topic := kafkax.NewNames(prefix).EventsNorm
	testkit.CreateTopic(t, topic, 1)
	t.Cleanup(func() { testkit.DeleteTopic(t, topic) })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	l := newPipeListener()
	defer func() { _ = l.Close() }()
	err := app.Run(ctx, []string{"-target=jobs"}, []string{
		"SIEM_INSTALL_ID=" + identity.ID.String(),
		"SIEM_INSTALL_PROFILE=" + string(identity.Profile),
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, pg, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_CLICKHOUSE_ADDR=" + testkit.ClickHouseAddr()[0],
		// Kho của đúng bản cài này: trỏ vào database chung của lab thì jobs thoát vì mã bản cài trước khi xét topic.
		"SIEM_CLICKHOUSE_DATABASE=" + chtest.Database(t),
		"SIEM_JOBS_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
	}, &logBuffer{}, app.WithListen(func(string) (net.Listener, error) { return l, nil }))
	if err == nil || !strings.Contains(err.Error(), "topic "+topic+": has 1 partitions, need 12") {
		t.Errorf("app.Run = %v, muốn lỗi nêu topic %s và số partition", err, topic)
	}
}

// TestEmergencyAccount_ReminderFromRealJobs: target jobs thật có chạy việc nhắc thử tài khoản khẩn cấp, đọc được bằng
// siem_app, và tài khoản tạo 100 ngày trước mà chưa ai vào hiện ở siemctl issues. Bài với đồng hồ giả thử ngưỡng; bài
// này thử việc nối.
func TestEmergencyAccount_ReminderFromRealJobs(t *testing.T) {
	t.Parallel()
	p := startJobs(t, `INSERT INTO siem.users (user_id, login, role_id, totp_secret, emergency, created_at)
		VALUES (gen_random_uuid(), 'khan-cap', 'admin', '\x00', true, now() - interval '100 days')`)
	waitUntil(t, "emergency-check xong một lượt", func() bool {
		s, err := lease.ReadStatus(t.Context(), p.conn, "emergency-check")
		return err == nil && !s.LastOK.IsZero()
	})
	if _, err := lease.Do(t.Context(), p.conn, monitor.JobName, struct{}{}); err != nil {
		t.Fatal(err)
	}
	if out := p.ctl(t, "issues"); !strings.Contains(out, "emergency-untried:khan-cap") {
		t.Errorf("siemctl issues thiếu lời nhắc:\n%s", out)
	}
}

// TestJobs_FeedProblems_T36: tiến trình jobs thật chạy việc feed-download và nêu sự cố của các danh sách đang hỏng, là
// đoạn nối mà bài thử của Downloader không đi qua. Trạng thái được ghi thẳng với checked_at là bây giờ: chưa tới hạn hỏi
// lại, nên không lượt nào gọi ra Internet.
func TestJobs_FeedProblems_T36(t *testing.T) {
	t.Parallel()
	p := startJobs(t, "INSERT INTO siem.feeds (name, enabled, checked_at, rejected) VALUES ('spamhaus_drop', true, now(), 'empty'); "+
		"INSERT INTO siem.feeds (name, enabled, checked_at, failures) VALUES ('spamhaus_dropv6', true, now(), 3)")
	want := []string{"feed-rejected:spamhaus_drop", "feed-failed:spamhaus_dropv6"}
	waitUntil(t, "feed-download nêu hai sự cố", func() bool {
		s, err := lease.ReadStatus(t.Context(), p.conn, "feed-download")
		if err != nil {
			return false // việc chưa đăng ký
		}
		var keys []string
		for _, problem := range s.Problems {
			keys = append(keys, problem.Key)
		}
		return slices.Equal(keys, want)
	})
}
