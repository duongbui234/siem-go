//go:build integration

package siemctl_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// inside chạy `siemctl doctor -inside -json` với env và trả kết quả theo tên phép khám, mỗi phép một chuỗi
// "mức: câu" của các dòng ghép lại.
func inside(t *testing.T, env []string) map[string]string {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"doctor", "-inside", "-json"}, env, siemctl.Stdin{}, &out, &errOut); err != nil {
		t.Fatalf("doctor -inside: %v\n%s", err, errOut.String())
	}
	var findings []installer.Finding
	if err := json.Unmarshal(out.Bytes(), &findings); err != nil {
		t.Fatalf("JSON: %v\n%s", err, out.String())
	}
	got := map[string]string{}
	for _, f := range findings {
		got[f.Check] += f.Level.String() + ": " + f.Detail + "; "
	}
	return got
}

// TestDoctorInside: trên lab, bản vừa migrate thì Kafka và PostgreSQL xanh; thêm bản ghi mà không ai đọc thì nhóm
// đứng; lược đồ thiếu một bản thì đỏ; từng hệ không tới được thì đỏ, và cả lượt không treo.
func TestDoctorInside(t *testing.T) {
	t.Parallel()
	pg, db, prefix := testkit.MigratedPostgres(t), chtest.Database(t), topicPrefix(t)
	env := migrateEnv(prefix, db, pg)
	if out, err := migrate(t, env); err != nil {
		t.Fatalf("migrate up: %v\n%s", err, out)
	}
	// migrate trả về khi Kafka đã nhận lệnh tạo, chưa chắc mọi broker đã biết topic (TD-22). doctor hỏi một broker bất kỳ
	// nên phải chờ, không thì runner chậm ra "thiếu topic".
	for _, spec := range kafkax.Topics(kafkax.NewNames(prefix), install.Lab, kafkax.Load{EPS: 5, LogBytes: 310}) {
		testkit.WaitTopic(t, spec.Name, spec.Partitions, int(spec.Replicas))
	}
	healthy := inside(t, env)
	for check, want := range map[string]string{
		installer.CheckKafka:      "xanh: đủ topic",
		installer.CheckPostgres:   "xanh: tới được, lược đồ khớp",
		installer.CheckCerts:      "vàng: cấu hình không khai chứng chỉ",
		installer.CheckBackup:     "vàng: chưa khai nơi chép ra ngoài máy",
		installer.CheckClickHouse: "",
	} {
		if !strings.Contains(healthy[check], want) || strings.HasPrefix(healthy[check], "đỏ") || healthy[check] == "" {
			t.Errorf("%s = %q, muốn chứa %q và không đỏ", check, healthy[check], want)
		}
	}

	// Hai bản ghi vào ingest.raw mà không nhóm nào đọc: normalizer đứng.
	client := testkit.Producer(t)
	names := kafkax.NewNames(prefix)
	for range 2 {
		if err := client.ProduceSync(t.Context(), &kgo.Record{Topic: names.IngestRaw, Value: []byte("x")}).FirstErr(); err != nil {
			t.Fatal(err)
		}
	}
	conn := connectPostgres(t, pg)
	if _, err := conn.Exec(t.Context(), "DELETE FROM siem.goose_db_version WHERE version_id = (SELECT max(version_id) FROM siem.goose_db_version)"); err != nil {
		t.Fatal(err)
	}
	stalled := inside(t, env)
	if !strings.Contains(stalled[installer.CheckKafka], "vàng: nhóm normalizer đứng: 2 bản ghi") {
		t.Errorf("kafka = %q, muốn normalizer đứng", stalled[installer.CheckKafka])
	}
	if !strings.HasPrefix(stalled[installer.CheckPostgres], "đỏ: lược đồ thiếu") {
		t.Errorf("postgresql = %q, muốn đỏ vì thiếu một bản", stalled[installer.CheckPostgres])
	}

	start := time.Now()
	missing := inside(t, append(env, "SIEM_KAFKA_TOPIC_PREFIX="+prefix+"khong-co-",
		"SIEM_CLICKHOUSE_ADDR=127.0.0.1:1", "SIEM_POSTGRES_ADMIN_DSN=postgres://siem_admin:sai@127.0.0.1:1/siem?sslmode=disable"))
	for check, want := range map[string]string{
		installer.CheckKafka:      "đỏ: thiếu topic",
		installer.CheckClickHouse: "đỏ: không tới được",
		installer.CheckPostgres:   "đỏ: không tới được",
		installer.CheckBackup:     "vàng: chưa khám được",
	} {
		if !strings.HasPrefix(missing[check], want) || strings.Contains(missing[check], "sai") {
			t.Errorf("%s = %q, muốn bắt đầu bằng %q", check, missing[check], want)
		}
	}
	down := inside(t, append(env, "SIEM_KAFKA_BROKERS=127.0.0.1:1"))
	if !strings.HasPrefix(down[installer.CheckKafka], "đỏ: ") {
		t.Errorf("Kafka không tới được = %q, muốn đỏ", down[installer.CheckKafka])
	}
	if took := time.Since(start); took > 40*time.Second {
		t.Errorf("hai lượt với hệ hỏng mất %s: phép treo phải bị cắt ở 10 giây", took)
	}
}

// loseReplica làm một bảng nhân bản thành chỉ đọc như khi Keeper mất mục của nó: gỡ bảng, xoá nhánh Keeper, gắn lại.
// Lúc dọn, nó dựng lại mục đó trước khi database bị xoá (Cleanup chạy ngược thứ tự đăng ký), để việc xoá không vướng
// bảng chỉ đọc. Mọi lỗi là t.Fatalf.
func loseReplica(t *testing.T, db, table string) {
	t.Helper()
	testkit.ClickHouseExec(t, "DETACH TABLE "+db+"."+table)
	testkit.ClickHouseExec(t, "SYSTEM DROP REPLICA 'r1' FROM ZKPATH '/clickhouse/tables/01/"+db+"/"+table+"'")
	testkit.ClickHouseExec(t, "ATTACH TABLE "+db+"."+table)
	t.Cleanup(func() {
		testkit.ClickHouseExec(t, "SYSTEM RESTART REPLICA "+db+"."+table)
		testkit.ClickHouseExec(t, "SYSTEM RESTORE REPLICA "+db+"."+table)
	})
}

// TestDoctorInside_ReadOnlyOnlyOwnDatabase: bảng chỉ đọc ở database khác trên cùng máy chủ ClickHouse không làm doctor
// đỏ, còn ở database của bản cài thì đỏ và đếm đúng. Bài giữ cho doctor khỏi đếm cả máy chủ, điều từng làm nó đỏ oan khi
// một bài thử khác cố ý làm hỏng Keeper của database riêng.
func TestDoctorInside_ReadOnlyOnlyOwnDatabase(t *testing.T) {
	t.Parallel()
	pg, db, prefix := testkit.MigratedPostgres(t), chtest.Database(t), topicPrefix(t)
	env := migrateEnv(prefix, db, pg)

	loseReplica(t, chtest.Database(t), "install")
	if got := inside(t, env)[installer.CheckClickHouse]; got == "" || strings.HasPrefix(got, "đỏ") {
		t.Errorf("database khác có bảng chỉ đọc: clickhouse = %q, muốn không đỏ", got)
	}

	loseReplica(t, db, "install")
	want := "đỏ: 1 bảng nhân bản đang chỉ đọc"
	if got := inside(t, env)[installer.CheckClickHouse]; !strings.HasPrefix(got, want) {
		t.Errorf("database của bản cài có bảng chỉ đọc: clickhouse = %q, muốn bắt đầu bằng %q", got, want)
	}
}
