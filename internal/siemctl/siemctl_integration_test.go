//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: siemctl.Run(migrate up) trên Kafka, ClickHouse và PostgreSQL thật của lab (LLD 02 mục 3.3,
// 3.5), mỗi bài một database riêng ở hai kho và một tiền tố topic riêng.

const (
	idA = "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"
	idB = "0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516"
)

// topicPrefix trả một tiền tố topic chỉ bài này dùng, và xoá năm topic mang nó khi bài xong.
func topicPrefix(t *testing.T) string {
	t.Helper()
	prefix := testkit.Name(t, "ctl") + "-"
	t.Cleanup(func() {
		n := kafkax.NewNames(prefix)
		// Topic chưa được tạo thì trả lỗi theo từng topic, không phải lỗi của cả lời gọi.
		if _, err := testkit.Admin(t).DeleteTopics(context.Background(), n.IngestRaw, n.EventsNorm, n.Alert, n.IngestRawDLQ, n.EventsNormDLQ); err != nil {
			t.Logf("xoá topic của %s: %v", prefix, err)
		}
	})
	return prefix
}

// migrateEnv trả biến môi trường đủ để `migrate up` chạy với tiền tố topic và hai database cho
// trước; extra đứng sau nên đè được giá trị trước. Ba biến install.* đứng đầu. Mật khẩu là giá trị
// công khai của lab.
func migrateEnv(prefix, chDB string, pg logging.Secret, extra ...string) []string {
	user, password := testkit.ClickHouseAdmin()
	env := []string{
		"SIEM_INSTALL_PROFILE=lab", "SIEM_INSTALL_DESIGN_EPS=5", "SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + chDB,
		"SIEM_JOBS_RULES_DIR=../../content/rules", // mặc định tính từ thư mục của gói đang test nên không có
		"SIEM_CLICKHOUSE_ADMIN_USER=" + user,
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD=" + password.Reveal(),
		"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal(),
		"SIEM_PASSWORD_SIEM_APP=" + testkit.PostgresServicePassword.Reveal(),
		"SIEM_PASSWORD_SIEM_API=" + testkit.PostgresServicePassword.Reveal(),
	}
	for _, account := range []string{"WRITER", "READER", "SEARCH", "LOOKUP_SOURCE", "LOOKUP_WRITER"} {
		env = append(env, "SIEM_PASSWORD_SIEM_"+account+"="+chtest.Password.Reveal())
	}
	return append(env, extra...)
}

// migrate chạy `siemctl migrate up` và trả đầu ra (stdout lẫn log ở stderr) cùng lỗi. Giữ khoá role
// vì bootstrap ALTER ROLE đụng nhau giữa các gói test chạy song song.
func migrate(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	defer testkit.LockPostgresRoles(t)()
	var out bytes.Buffer
	err := siemctl.Run(t.Context(), append([]string{"migrate", "up"}, args...), env, siemctl.Stdin{}, &out, &out)
	return out.String(), err
}

// storeID đọc mã bản cài trong ClickHouse; "" khi database hay bảng chưa có.
func storeID(t *testing.T, db string) string {
	t.Helper()
	n := testkit.ClickHouseExec(t, "SELECT count() FROM system.tables WHERE database = '"+db+"' AND name = 'install'")
	if strings.TrimSpace(n) == "0" {
		return ""
	}
	return strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT install_id FROM "+db+".install"))
}

// postgresIdentity đọc dòng duy nhất của siem.install bằng tài khoản quản trị.
func postgresIdentity(t *testing.T, pg logging.Secret) (id, profile string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if err := conn.QueryRow(t.Context(), "SELECT install_id::text, profile FROM siem.install").Scan(&id, &profile); err != nil {
		t.Fatalf("đọc siem.install: %v", err)
	}
	return id, profile
}

// TestMigrate_InstallID_Lifecycle đi một vòng đời: cài mới với mã cho sẵn, chạy lại, đổi kho sang
// database trống (bị chặn, rồi -new-store), sai kiểu cài và sai mã. Mỗi lần bị chặn thì không gì
// được tạo hay sửa.
func TestMigrate_InstallID_Lifecycle(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch := testkit.ClickHouseDatabase(t)
	prefix := topicPrefix(t)

	out, err := migrate(t, migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA))
	if err != nil {
		t.Fatalf("cài mới: %v\n%s", err, out)
	}
	if strings.Contains(out, "SIEM_INSTALL_ID=") {
		t.Errorf("cấu hình đã có mã mà vẫn in dòng phải chép:\n%s", out)
	}
	if got := storeID(t, ch); got != idA {
		t.Errorf("mã trong kho = %q, muốn %s", got, idA)
	}
	if id, profile := postgresIdentity(t, pg); id != idA || profile != "lab" {
		t.Errorf("siem.install = %s %s, muốn %s lab", id, profile, idA)
	}
	if out, err = migrate(t, migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA)); err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if got := storeID(t, ch); got != idA {
		t.Errorf("mã trong kho sau khi chạy lại = %q, muốn một dòng %s", got, idA)
	}

	empty := testkit.ClickHouseDatabase(t)
	refused := []struct {
		name string
		env  []string
		want []string
	}{
		{name: "kho trống", env: migrateEnv(prefix, empty, pg, "SIEM_INSTALL_ID="+idA), want: []string{"-new-store", idA}},
		{name: "kiểu cài khác", env: migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA, "SIEM_INSTALL_PROFILE=cluster"), want: []string{`"cluster"`, `"lab"`}},
		{name: "mã khác", env: migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idB), want: []string{idA, idB}},
	}
	for _, tt := range refused {
		out, err := migrate(t, tt.env)
		if err == nil || siemctl.ExitCode(err) != 1 {
			t.Fatalf("%s: lỗi = %v, muốn từ chối với mã 1\n%s", tt.name, err, out)
		}
		for _, w := range tt.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: lỗi %q không nêu %s", tt.name, err, w)
			}
		}
	}
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.databases WHERE name = '"+empty+"'"); strings.TrimSpace(got) != "0" {
		t.Errorf("database %s đã được tạo dù migrate bị từ chối", empty)
	}

	if out, err = migrate(t, migrateEnv(prefix, empty, pg, "SIEM_INSTALL_ID="+idA), "-new-store"); err != nil {
		t.Fatalf("-new-store: %v\n%s", err, out)
	}
	if got := storeID(t, empty); got != idA {
		t.Errorf("mã trong kho mới = %q, muốn %s", got, idA)
	}
}

// TestMigrate_GeneratesInstallID: không khai mã thì sinh một mã, ghi vào cả hai kho và in dòng phải
// chép; chép xong chạy lại thì khớp. Cấu hình đọc từ tệp YAML như siem-go đọc.
func TestMigrate_GeneratesInstallID(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch := testkit.ClickHouseDatabase(t)
	path := filepath.Join(t.TempDir(), "siem.yaml")
	yaml := "install:\n  profile: single\n  design_eps: 100\n  design_log_bytes: 500\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	// Bỏ ba biến install.* của migrateEnv để tệp quyết định.
	env := migrateEnv(topicPrefix(t), ch, pg)[3:]

	out, err := migrate(t, env, "-config", path)
	if err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`SIEM_INSTALL_ID=([0-9a-f-]{36})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("không in dòng phải chép:\n%s", out)
	}
	if got := storeID(t, ch); got != m[1] {
		t.Errorf("mã trong kho = %q, muốn %s", got, m[1])
	}
	if id, profile := postgresIdentity(t, pg); id != m[1] || profile != "single" {
		t.Errorf("siem.install = %s %s, muốn %s single", id, profile, m[1])
	}
	if out, err = migrate(t, append(env, "SIEM_INSTALL_ID="+m[1]), "-config", path); err != nil {
		t.Fatalf("chạy lại với mã đã chép: %v\n%s", err, out)
	}
}

// TestMigrate_CleansOutbox_TD40: mỗi lần nâng cấp dọn tin đã xong quá 90 ngày, nói đã xoá bao nhiêu và để lại một dòng
// kiểm toán; không có gì để xoá thì im.
func TestMigrate_CleansOutbox_TD40(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	env := migrateEnv(topicPrefix(t), testkit.ClickHouseDatabase(t), pg, "SIEM_INSTALL_ID="+idA)
	if out, err := migrate(t, env); err != nil || strings.Contains(out, "outbox:") {
		t.Fatalf("lần đầu: %v\n%s", err, out)
	}
	conn := connectPostgres(t, pg)
	for _, sql := range []string{
		"INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')",
		`INSERT INTO siem.outbox (channel_id, kind, ref_id, payload, created_at, sent_at)
			SELECT id, 'alert', 'cu', '{}', now() - interval '91 days', now() FROM siem.notify_channels`,
	} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := migrate(t, env); err != nil || !strings.Contains(out, "outbox: deleted 1 messages older than 90 days") {
		t.Fatalf("lần hai: %v\n%s", err, out)
	}
	var lines int
	if err := conn.QueryRow(t.Context(), `SELECT count(*) FROM siem.audit_log
		WHERE action = 'notify.cleanup' AND detail::jsonb ->> 'messages' = '1'`).Scan(&lines); err != nil || lines != 1 {
		t.Errorf("%d dòng kiểm toán notify.cleanup, %v", lines, err)
	}
}

// TestMigrate_SeedsRules: migrate up gieo luật của jobs.rules_dir mà bảng chưa có, chạy lại không đổi gì, báo tệp khác
// bản trong bảng mà không đè, và một tệp luật sai thì dừng trước khi đổi gì.
func TestMigrate_SeedsRules(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	prefix, ch := topicPrefix(t), testkit.ClickHouseDatabase(t)
	dir := t.TempDir()
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const rule = "id: a\nversion: 1\nname: A\nseverity: low\nmode: alert\nevery: 1m\nwindow: 5m\n" +
		"entity: [user.name]\nquery: \"* | stats count() as n by user.name | where n > 3\"\n"
	env := migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA, "SIEM_JOBS_RULES_DIR="+dir)

	write(rule + "threshold: 1\n")
	out, err := migrate(t, env)
	if err == nil || siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), "a.yaml:10: threshold: unknown key") {
		t.Fatalf("tệp sai: lỗi = %v (mã %d)\n%s", err, siemctl.ExitCode(err), out)
	}
	if got := storeID(t, ch); got != "" {
		t.Errorf("tệp sai mà kho đã bị ghi mã %s", got)
	}

	write(rule)
	if out, err = migrate(t, env); err != nil || !strings.Contains(out, "rules: seeded a version 1 from a.yaml") {
		t.Fatalf("gieo: %v\n%s", err, out)
	}
	if out, err = migrate(t, env); err != nil || strings.Contains(out, "rules:") {
		t.Errorf("chạy lại: %v\n%s\nmuốn không nói gì về luật", err, out)
	}
	write(strings.Replace(rule, "n > 3", "n > 4", 1))
	const drift = "rules: a.yaml differs from version 1 in the database; the database is the truth"
	if out, err = migrate(t, env); err != nil || !strings.Contains(out, drift) {
		t.Errorf("tệp đã đổi: %v\n%s\nmuốn %q", err, out, drift)
	}

	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	var source, detail string
	if err := conn.QueryRow(t.Context(), "SELECT source FROM siem.rule_versions").Scan(&source); err != nil || source != rule {
		t.Errorf("bản trong bảng = %q, %v; muốn nguyên văn tệp lần đầu", source, err)
	}
	const seeded = `SELECT count(*)::text FROM siem.audit_log WHERE action = 'migrate.up' AND detail::jsonb->'rules_seeded' = '["a"]'`
	if err := conn.QueryRow(t.Context(), seeded).Scan(&detail); err != nil || detail != "1" {
		t.Errorf("dòng kiểm toán nêu luật gieo = %s, %v; muốn đúng 1", detail, err)
	}
}

// topicConfig đọc giá trị đang có hiệu lực của một mục cấu hình topic.
func topicConfig(t *testing.T, topic, key string) string {
	t.Helper()
	resp, err := testkit.Admin(t).DescribeTopicConfigs(t.Context(), topic)
	if err != nil || len(resp) != 1 || resp[0].Err != nil {
		t.Fatalf("đọc cấu hình %s: %v %v", topic, err, resp)
	}
	for _, c := range resp[0].Configs {
		if c.Key == key {
			return c.MaybeValue()
		}
	}
	t.Fatalf("%s không có mục %s", topic, key)
	return ""
}

// waitTopicConfig chờ tới khi mục key của topic có giá trị want. Sửa cấu hình được xác nhận trước
// khi mọi broker áp nó, nên đọc ngay có thể còn thấy giá trị cũ.
func waitTopicConfig(t *testing.T, topic, key, want string) {
	t.Helper()
	got := topicConfig(t, topic, key)
	for deadline := time.Now().Add(10 * time.Second); got != want; got = topicConfig(t, topic, key) {
		if time.Now().After(deadline) {
			t.Fatalf("%s của %s = %s, muốn %s", key, topic, got, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// setTopicConfig đặt một mục cấu hình như người vận hành làm bằng công cụ của Kafka.
func setTopicConfig(t *testing.T, topic, key, value string) {
	t.Helper()
	_, err := testkit.Admin(t).AlterTopicConfigs(t.Context(), []kadm.AlterConfig{{Op: kadm.SetConfig, Name: key, Value: &value}}, topic)
	if err != nil {
		t.Fatalf("đặt %s=%s cho %s: %v", key, value, topic, err)
	}
	waitTopicConfig(t, topic, key, value)
}

// Lệnh cài tạo năm topic đúng bảng, chạy lại thì không đổi gì; giá trị giữ lâu hơn mức tính ra
// được để nguyên và in cả hai số, giá trị thiếu được nâng lên (INV-01).
func TestMigrate_NeverShrinksTopic_INV01(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	prefix := topicPrefix(t)
	env := migrateEnv(prefix, testkit.ClickHouseDatabase(t), pg, "SIEM_INSTALL_ID="+idA)
	names := kafkax.NewNames(prefix)

	out, err := migrate(t, env)
	if err != nil {
		t.Fatalf("cài mới: %v\n%s", err, out)
	}
	for _, want := range []string{
		"kafka topic " + names.IngestRaw + ": created with 12 partitions, replication 3, keeping 53431579 bytes per partition, with no time limit",
		"kafka topic " + names.Alert + ": created with 6 partitions, replication 3, keeping 8388608 bytes per partition, at most 168h0m0s",
		"kafka topic " + names.EventsNormDLQ + ": created with 3 partitions",
		"kafka keeps 72 hours of logs at 5 events/s with 310-byte log lines",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
	}
	for _, spec := range kafkax.Topics(names, install.Lab, kafkax.Load{EPS: 5, LogBytes: 310}) {
		testkit.WaitTopic(t, spec.Name, spec.Partitions, int(spec.Replicas))
	}
	computed := topicConfig(t, names.EventsNorm, "retention.bytes")
	if got := topicConfig(t, names.EventsNorm, "min.insync.replicas"); got != "2" {
		t.Errorf("min.insync.replicas = %s, muốn 2", got)
	}

	setTopicConfig(t, names.IngestRaw, "retention.bytes", "999999999")
	setTopicConfig(t, names.EventsNorm, "retention.bytes", "1000")
	setTopicConfig(t, names.Alert, "retention.ms", "-1")
	out, err = migrate(t, env)
	if err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	for _, want := range []string{
		"kafka topic " + names.IngestRaw + ": unchanged; kept retention.bytes=999999999, computed 53431579",
		"kafka topic " + names.EventsNorm + ": set retention.bytes=" + computed + " (was 1000)",
		"kafka topic " + names.Alert + ": unchanged; kept retention.ms=-1, computed 604800000",
		"kafka topic " + names.IngestRawDLQ + ": unchanged\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
	}
	// events.norm được nâng lại; chờ nó thấy được rồi mới đọc ingest.raw, để một lần hạ nhầm (nếu có)
	// cũng đã kịp lan tới broker.
	waitTopicConfig(t, names.EventsNorm, "retention.bytes", computed)
	if got := topicConfig(t, names.IngestRaw, "retention.bytes"); got != "999999999" {
		t.Errorf("retention.bytes của ingest.raw = %s, muốn giữ 999999999", got)
	}
}

// TestTopics_NoTimeRetention_INV01: bản cài cũ có hai topic chính giữ 7 ngày. Chưa chạy migrate up thì
// tiến trình từ chối làm việc và câu lỗi nói đúng lệnh cần chạy; chạy rồi thì cả hai thành -1 và Guard cho
// qua. Hai topic lỗi vẫn có hạn giờ: chúng nhỏ, và không ai chờ đọc chúng.
func TestTopics_NoTimeRetention_INV01(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	prefix := topicPrefix(t)
	env := migrateEnv(prefix, testkit.ClickHouseDatabase(t), pg, "SIEM_INSTALL_ID="+idA)
	names := kafkax.NewNames(prefix)
	if out, err := migrate(t, env); err != nil {
		t.Fatalf("cài mới: %v\n%s", err, out)
	}
	specs := kafkax.Topics(names, install.Lab, kafkax.Load{EPS: 5, LogBytes: 310})
	for _, spec := range specs {
		testkit.WaitTopic(t, spec.Name, spec.Partitions, int(spec.Replicas))
	}
	// guard chạy bước kiểm của một tiến trình thật tới khi nó cho qua (nil) hay từ chối.
	guard := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		g, err := kafkax.NewGuard(kafkax.Config{Brokers: testkit.KafkaBrokers()}, specs, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- g.Run(ctx) }()
		select {
		case <-g.Ready():
			cancel()
			return <-done
		case err := <-done:
			if err == nil {
				t.Fatal("Guard không kiểm xong trong 30 giây")
			}
			return err
		}
	}
	if err := guard(); err != nil {
		t.Fatalf("Guard từ chối topic vừa cài: %v", err)
	}

	const week = "604800000"
	main := []string{names.IngestRaw, names.EventsNorm}
	for _, topic := range main {
		setTopicConfig(t, topic, "retention.ms", week)
	}
	// Mỗi broker áp cấu hình mới vào một lúc khác nhau, và Guard chỉ kể được những topic mà broker trả lời nó đã thấy: hỏi lại tới khi nó kể đủ hai.
	var refused string
	for deadline := time.Now().Add(20 * time.Second); ; {
		if err := guard(); err != nil {
			refused = err.Error()
		}
		missing := slices.IndexFunc(main, func(topic string) bool {
			return !strings.Contains(refused, "topic "+topic+": retention.ms is "+week+", need -1 (no limit); siemctl migrate up fixes it")
		})
		if missing < 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lỗi của Guard %q không kể %s", refused, main[missing])
		}
	}

	out, err := migrate(t, env)
	if err != nil {
		t.Fatalf("migrate up trên bản cài cũ: %v\n%s", err, out)
	}
	for _, topic := range main {
		if want := "kafka topic " + topic + ": set retention.ms=-1 (was " + week + ")"; !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
		waitTopicConfig(t, topic, "retention.ms", "-1")
	}
	if err := guard(); err != nil {
		t.Errorf("Guard sau migrate up: %v", err)
	}
	for _, topic := range []string{names.IngestRawDLQ, names.EventsNormDLQ} {
		if got := topicConfig(t, topic, "retention.ms"); got != "1209600000" {
			t.Errorf("%s giữ %s ms, muốn 14 ngày", topic, got)
		}
	}
}

// Topic có sẵn sai số partition: migrate từ chối, nêu số đang có và số cần, không tự đổi, và không
// sửa gì khác.
func TestMigrate_RefusesPartitionChange_INV01(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch := testkit.ClickHouseDatabase(t)
	prefix := topicPrefix(t)
	names := kafkax.NewNames(prefix)
	testkit.CreateTopic(t, names.EventsNorm, 48)

	out, err := migrate(t, migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA))
	if err == nil || siemctl.ExitCode(err) != 1 {
		t.Fatalf("lỗi = %v, muốn từ chối với mã 1\n%s", err, out)
	}
	for _, want := range []string{"nothing was changed", names.EventsNorm, "48 partitions", "need 12"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("lỗi %q không nêu %s", err, want)
		}
	}
	topics, err := testkit.Admin(t).ListTopics(t.Context(), names.IngestRaw, names.EventsNorm)
	if err != nil {
		t.Fatal(err)
	}
	if topics.Has(names.IngestRaw) {
		t.Errorf("%s đã được tạo dù migrate bị từ chối", names.IngestRaw)
	}
	if n := len(topics[names.EventsNorm].Partitions); n != 48 {
		t.Errorf("%s có %d partition, muốn giữ 48", names.EventsNorm, n)
	}
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.databases WHERE name = '"+ch+"'"); strings.TrimSpace(got) != "0" {
		t.Errorf("database %s đã được tạo dù migrate bị từ chối", ch)
	}
}

// TestMigrate_InstallKey: lần đầu có khoá thì PostgreSQL ghi một dấu của nó. Từ đó khoá khác bị từ chối ngay ở migrate up, thay vì tới lúc gửi thông báo mới biết; và dấu cũ không bị thay. Không khai khoá
// thì migrate vẫn chạy: bản cài chưa cần kênh gửi nào.
func TestMigrate_InstallKey(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch, prefix := testkit.ClickHouseDatabase(t), topicPrefix(t)
	up := func(key logging.Secret) (string, error) {
		return migrate(t, migrateEnv(prefix, ch, pg, "SIEM_INSTALL_ID="+idA, "SIEM_INSTALL_KEY="+key.Reveal()))
	}
	check := func() []byte {
		t.Helper()
		db, err := pgx.Connect(t.Context(), pg.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close(context.WithoutCancel(t.Context())) }()
		got, err := install.KeyCheck(t.Context(), db)
		if err != nil && !errors.Is(err, install.ErrKeyUnknown) {
			t.Fatal(err)
		}
		return got
	}
	first, second := secretbox.NewKey(), secretbox.NewKey()
	if out, err := up(""); err != nil || check() != nil {
		t.Fatalf("không khai khoá: %v\n%s", err, out)
	}
	if out, err := up(first); err != nil {
		t.Fatalf("khai khoá lần đầu: %v\n%s", err, out)
	}
	mark := check()
	if out, err := up(first); err != nil || !bytes.Equal(check(), mark) || mark == nil {
		t.Fatalf("chạy lại với cùng khoá: %v\n%s", err, out)
	}
	out, err := up(second)
	if siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), "item 6 of the recovery kit") || strings.Contains(out+err.Error(), second.Reveal()) {
		t.Errorf("khoá khác: %v, muốn từ chối và không chép lại khoá\n%s", err, out)
	}
	if !bytes.Equal(check(), mark) {
		t.Error("dấu cũ đã bị thay")
	}
	if _, err := up(""); err != nil {
		t.Errorf("thôi khai khoá: %v", err)
	}
}
