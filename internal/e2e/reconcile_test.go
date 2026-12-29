//go:build integration

package e2e_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
)

// Đối soát trên cả chương trình: log vào bằng cửa thật, qua Kafka và ClickHouse thật, người vận hành dùng
// siemctl (LLD 05 mục 3.3, 3.4).

// quietRules trả một thư mục luật có đúng một luật không khớp gì, cho bài không nói về phát hiện mà vẫn chạy jobs. Bản
// cài không có tệp luật nào thì migrate từ chối, còn luật đi kèm repo sẽ ghi tín hiệu vào events.norm lúc nào tuỳ nhịp
// chạy của jobs và làm lệch số bản ghi mà bài đang đếm.
func quietRules(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	rule := `id: im-lang
version: 1
name: Không khớp gì
severity: low
mode: alert
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: "user.name=khong-co-ai | stats count() as n by src_endpoint.ip | where n >= 1"
`
	if err := os.WriteFile(filepath.Join(dir, "im-lang.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// reconcileNow chạy `siemctl reconcile run`, chờ như người vận hành chờ, và trả thứ nó in ra.
func (in *install) reconcileNow(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := in.siemctl(t, append([]string{"reconcile", "run"}, args...)...)
	return out
}

// dropPart xoá khối lớn nhất của kho, và trả số sự kiện đã mất cùng nó; "0" khi kho rỗng. Dừng gộp khối
// trong lúc đó: khối vừa chọn mà bị gộp vào khối khác thì không còn tên ấy để xoá. Khối đã được hẹn gộp từ trước thì
// ClickHouse không cho xoá, mà dừng gộp là lượt gộp đó không bao giờ xong: khi ấy thả cho nó chạy rồi chọn lại. Lượt gộp
// vừa xong ngay trước lệnh xoá cũng vậy: tên khối không còn.
func (in *install) dropPart(t *testing.T, rows func(*testing.T, string) []string) string {
	t.Helper()
	table := in.chDB + ".events"
	defer testkit.ClickHouseExec(t, "SYSTEM START MERGES "+table)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		testkit.ClickHouseExec(t, "SYSTEM STOP MERGES "+table)
		biggest := rows(t, "SELECT concat(_part, ' ', toString(count())) FROM events GROUP BY _part ORDER BY count() DESC, _part LIMIT 1")
		if len(biggest) == 0 {
			return "0"
		}
		part, gone, _ := strings.Cut(biggest[0], " ")
		err := testkit.ClickHouseTry("ALTER TABLE " + table + " DROP PART '" + part + "'")
		if err == nil {
			return gone
		}
		merging := strings.Contains(err.Error(), "PART_IS_TEMPORARILY_LOCKED") || strings.Contains(err.Error(), "NO_SUCH_DATA_PART")
		if !merging || time.Now().After(deadline) {
			t.Fatalf("xoá khối %s: %v", part, err)
		}
		testkit.ClickHouseExec(t, "SYSTEM START MERGES "+table)
	}
}

// TestReconcile_DropPart_INV12 (F-13): mất khối trong kho thì một lượt đối soát lấy lại đúng những dòng đó,
// không thừa dòng nào: khối đã được kiểm từ trước, tức dưới mốc, lẫn khối chưa kiểm lần nào. Lần cuối thì
// dòng biến mất mà Keeper vẫn nhớ token của khối: DELETE là cách mất duy nhất làm được vậy trên máy thật,
// còn DROP PART và TRUNCATE xoá luôn token. Chỉ số lần đọc bù trong token cứu được ca này (ADR-0024).
func TestReconcile_DropPart_INV12(t *testing.T) {
	t.Parallel()
	const n = 200
	in := newInstall(t, quietRules(t))
	in.stopAuditCopy(t)
	run := in.start(t)
	run.send(t, 0, n)
	run.waitStored(t, n)
	if out := in.reconcileNow(t); !strings.Contains(out, "events.norm: 12 partition, đã kiểm tới ") ||
		!strings.Contains(out, "đang thiếu 0, có lý do 0") || !strings.Contains(out, fmt.Sprintf("Lượt cuối xét %d sự kiện", n)) {
		t.Fatalf("kho đủ mà siemctl in:\n%s", out)
	}
	ids := func() []string {
		return run.rows(t, "SELECT concat(toString(partition), '/', toString(offset), ' ', hex(event_id)) FROM events ORDER BY partition, offset")
	}
	before := ids()

	check := func(what, gone string) {
		t.Helper()
		out := in.reconcileNow(t)
		if !strings.Contains(out, "đang thiếu 0,") || !strings.Contains(out, "Thiếu "+gone+", đã bù "+gone+" từ Kafka.") ||
			!strings.Contains(out, "không thấy sự cố") {
			t.Errorf("%s: mất %s sự kiện mà siemctl in:\n%s", what, gone, out)
		}
	}
	check("khối dưới mốc", in.dropPart(t, run.rows))
	if after := ids(); !slices.Equal(before, after) {
		t.Errorf("sau khi bù, kho có %d dòng, muốn đúng %d dòng cũ, không trùng dòng nào", len(after), len(before))
	}

	run.send(t, n, n)
	run.waitStored(t, 2*n)
	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+in.chDB+".events") // cả hai phần cùng mất
	check("cả kho", strconv.Itoa(2*n))
	if after := ids(); len(after) != 2*n || !slices.Equal(before, slices.DeleteFunc(slices.Clone(after), func(id string) bool { return !slices.Contains(before, id) })) {
		t.Errorf("sau khi mất cả kho và bù: %d dòng, muốn %d, gồm đủ các dòng cũ với đúng event_id cũ", len(after), 2*n)
	}

	testkit.ClickHouseExec(t, "ALTER TABLE "+in.chDB+".events DELETE WHERE 1 SETTINGS mutations_sync = 1")
	check("dòng mất mà Keeper còn nhớ token", strconv.Itoa(2*n))
}

// normalized ghi n sự kiện đã chuẩn hoá của nguồn web-01 thẳng vào partition 0 của events.norm, như
// normalizer ghi: Kafka ghi giờ stamped, sự kiện hết hạn giữ lúc expires. Bài nào cần đúng một partition,
// hay cần thời gian trôi mà không chờ, thì vào hệ từ đây thay vì từ cửa nhận.
func (in *install) normalized(t *testing.T, n int, stamped, expires time.Time) {
	t.Helper()
	recs := make([]*kgo.Record, n)
	for i := range recs {
		id := uuid.New()
		value, err := proto.Marshal(&eventv1.NormalizedEvent{
			SchemaVersion: 1, EventId: id[:], SourceId: "web-01", InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
			Time: timestamppb.New(stamped), ReceivedAt: timestamppb.New(stamped), ExpiresAt: timestamppb.New(expires),
		})
		if err != nil {
			t.Fatal(err)
		}
		recs[i] = &kgo.Record{Topic: kafkax.NewNames(in.prefix).EventsNorm, Partition: 0, Value: value, Timestamp: stamped}
	}
	in.produce(t, recs...)
}

// produce ghi các bản ghi vào đúng partition ghi trong chúng.
func (in *install) produce(t *testing.T, recs ...*kgo.Record) {
	t.Helper()
	if err := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner())).ProduceSync(t.Context(), recs...).FirstErr(); err != nil {
		t.Fatalf("produce: %v", err)
	}
}

// waitRead chờ event-sink đã chốt mọi bản ghi của events.norm: vào kho, hay vào topic lỗi.
func (in *install) waitRead(t *testing.T) {
	t.Helper()
	adm := testkit.Admin(t)
	eventually(t, "event-sink đọc hết events.norm", time.Minute, func() bool {
		return drained(t, adm, kafkax.Group(in.prefix, sink.Group), kafkax.NewNames(in.prefix).EventsNorm)
	})
}

// wantLines hỏng bài khi out thiếu một trong các đoạn want.
func wantLines(t *testing.T, what, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s: siemctl không in %q:\n%s", what, w, out)
		}
	}
}

// TestReconcile_DLQIsReason: event-sink để ba bản ghi hỏng vào topic lỗi rồi chốt offset qua chúng. Đối
// soát biết chúng ở đâu, không báo thiếu, và nói vì sao.
func TestReconcile_DLQIsReason(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.stopAuditCopy(t)
	in.start(t)
	in.normalized(t, 5, time.Now(), time.Now().Add(time.Hour))
	for range 3 {
		in.produce(t, &kgo.Record{Topic: kafkax.NewNames(in.prefix).EventsNorm, Value: []byte{0xff, 0xff}})
	}
	in.waitRead(t)
	for range 2 { // lượt sau đọc lại lý do đã ghi
		wantLines(t, "ba bản ghi hỏng", in.reconcileNow(t), "đang thiếu 0, có lý do 3", "có lý do: kho từ chối (bản gốc ở topic lỗi) 3\n",
			"Lượt cuối xét 8 sự kiện", "không thấy sự cố")
	}
}

// TestReconcile_ExpiredIsNotMissing: kho đã xoá đúng hạn những dòng mà Kafka vẫn giữ. Lượt thường không hỏi
// tới chúng, vì chúng cũ hơn 6 ngày. Người vận hành nhờ kiểm đúng dải đó thì đối soát đọc lại, thấy hết hạn,
// và không ghi bù: ghi thì kho xoá ngay, và lượt nào cũng lại thấy thiếu.
func TestReconcile_ExpiredIsNotMissing(t *testing.T) {
	t.Parallel()
	const n = 30
	in := newInstall(t)
	in.stopAuditCopy(t)
	run := in.start(t)
	in.normalized(t, n, time.Now().Add(-156*time.Hour), time.Now().Add(10*time.Second)) // 6 ngày rưỡi trước
	in.waitRead(t)
	wantLines(t, "trước khi hết hạn", in.reconcileNow(t), "đang thiếu 0")

	run.waitExpired(t, 0)
	usual := in.reconcileNow(t)
	wantLines(t, "lượt thường", usual, "đang thiếu 0", "Lượt cuối xét 0 sự kiện", "không thấy sự cố")
	asked := in.reconcileNow(t, "-partition", "0", "-from", "0", "-to", strconv.Itoa(n))
	wantLines(t, "nhờ kiểm dải đã hết hạn", asked, "đang thiếu 0, có lý do 30", "đã quá hạn giữ 30", "xét thêm 30 sự kiện", "không thấy sự cố")
	if strings.Contains(usual+asked, "đã bù") {
		t.Errorf("đọc bù cả dòng đã hết hạn:\n%s\n%s", usual, asked)
	}
}

// TestReconcile_LateNormalizedAlreadyExpired: hệ dừng chín ngày rồi sống lại. Dòng thô nhận từ chín ngày
// trước giờ mới được chuẩn hoá, nên với Kafka nó là bản ghi của hôm nay, trong khi lớp giữ 7 ngày đã hết
// hạn. Kho nhận rồi xoá nó ở lần dọn kế, và đó không phải là mất.
func TestReconcile_LateNormalizedAlreadyExpired(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.stopAuditCopy(t)
	in.siemctl(t, "retention", "set", "1", "7")
	in.siemctl(t, "source", "update", "web-01", "-class", "1")
	run := in.start(t)
	topic := kafkax.NewNames(in.prefix).IngestRaw
	received := time.Now().Add(-9 * 24 * time.Hour)
	in.produce(t, rawRecord(t, topic, installID, 0, received), rawRecord(t, topic, installID, 1, received), rawRecord(t, topic, installID, 2, time.Now()))
	run.waitAllRead(t)
	run.waitExpired(t, 1)
	for range 2 {
		out := in.reconcileNow(t)
		wantLines(t, "hai dòng tới muộn", out, "đang thiếu 0, có lý do 2", "đã quá hạn giữ 2", "Lượt cuối xét 3 sự kiện", "không thấy sự cố")
		if strings.Contains(out, "đã bù") {
			t.Errorf("đọc bù dòng đã hết hạn:\n%s", out)
		}
	}
}

// waitExpired giục kho dọn dòng hết hạn tới khi nó còn đúng left dòng. Bình thường kho tự dọn lúc gộp khối,
// sớm muộn tuỳ nó, nên không chờ được.
func (r *running) waitExpired(t *testing.T, left uint64) {
	t.Helper()
	eventually(t, fmt.Sprintf("kho xoá dòng hết hạn, còn %d dòng", left), time.Minute, func() bool {
		testkit.ClickHouseExec(t, "OPTIMIZE TABLE "+r.in.chDB+".events FINAL")
		rows, _ := r.stored(t)
		return rows == left
	})
}

// waitAllRead chờ hai nhóm đọc đã đọc hết phần của mình, không đòi kho có bao nhiêu dòng.
func (r *running) waitAllRead(t *testing.T) {
	t.Helper()
	adm := testkit.Admin(t)
	eventually(t, "normalizer đọc hết ingest.raw", time.Minute, func() bool {
		return drained(t, adm, kafkax.Group(r.in.prefix, normalize.Group), kafkax.NewNames(r.in.prefix).IngestRaw)
	})
	r.in.waitRead(t)
}

// TestReconcile_KafkaAlreadyDeleted_INV06: kho mất 30 dòng chưa kiểm, và Kafka đã xoá 20 dòng trong đó. Mười
// dòng còn lại quay về; 20 dòng kia được nói thẳng là mất hẳn, ở dải nào, tới khi người quản trị gõ ack. Mốc
// vẫn đi tiếp, nên log mới vẫn được kiểm.
func TestReconcile_KafkaAlreadyDeleted_INV06(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.stopAuditCopy(t)
	run := in.start(t)
	later := time.Now().Add(24 * time.Hour)
	in.normalized(t, 20, time.Now(), later)
	in.waitRead(t)
	wantLines(t, "chưa mất gì", in.reconcileNow(t), "đang thiếu 0, có lý do 0", "không thấy sự cố")

	in.normalized(t, 30, time.Now(), later) // offset 20 tới 49
	in.waitRead(t)
	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+in.chDB+".events")
	var gone kadm.Offsets
	gone.Add(kadm.Offset{Topic: kafkax.NewNames(in.prefix).EventsNorm, At: 40})
	if _, err := testkit.Admin(t).DeleteRecords(t.Context(), gone); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	const lost = "mất hẳn, chưa ai xác nhận: 20 sự kiện ở 1 dải"
	wantLines(t, "sau khi mất", in.reconcileNow(t), "đã kiểm tới", "đang thiếu 0, có lý do 20", lost, "partition 0 mất hẳn [20, 40), 20 sự kiện", "đã bù 10 từ Kafka", "thấy 1 sự cố")
	if got := run.rows(t, "SELECT toString(offset) FROM events ORDER BY offset"); len(got) != 10 || got[0] != "40" {
		t.Errorf("kho có các offset %v, muốn 40 tới 49", got)
	}

	in.normalized(t, 5, time.Now(), later)
	in.waitRead(t)
	wantLines(t, "lượt sau vẫn nhắc", in.reconcileNow(t), "đang thiếu 0", lost, "thấy 1 sự cố")
	out, _ := in.siemctl(t, "reconcile", "ack")
	wantLines(t, "ack", out, "Đã xác nhận 20 sự kiện mất hẳn ở 1 dải", "partition 0 mất hẳn [20, 40), 20 sự kiện")
	if out := in.reconcileNow(t); strings.Contains(out, "mất hẳn, chưa") || !strings.Contains(out, "không thấy sự cố") {
		t.Errorf("sau khi ack:\n%s", out)
	}
}

// TestReconcile_RefillTriggersRule_INV07: một đợt tấn công nằm trong khối đã mất trước khi luật kịp chạy.
// Đọc bù đưa nó về, và luật thấy nó như sự kiện vừa tới: đúng một cảnh báo, đếm đủ. Mất lần nữa sau khi đã
// có cảnh báo rồi bù lại thì không có cảnh báo thứ hai.
func TestReconcile_RefillTriggersRule_INV07(t *testing.T) {
	t.Parallel()
	c := startKillable(t)
	c.waitRuleRan(t)
	c.jobs.kill(t)
	first := newWave(1)
	c.mustPost(t, first)
	c.waitDrained(t)
	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+c.in.chDB+".events")

	c.restart(t, "jobs")
	c.refilled(t, len(first.lines))
	c.verify(t, first)

	c.in.dropPart(t, c.reader.rows)
	c.refilled(t, len(first.lines))
	c.verify(t, first)
}

// refilled giục đối soát tới khi kho có đủ n sự kiện log khác nhau, không tính tín hiệu của luật. Giục lại được vì jobs
// có thể vừa bị giết.
func (c *cluster) refilled(t *testing.T, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("kho đủ %d sự kiện sau khi đọc bù", n), 2*time.Minute, func() bool {
		c.reconcileDue(t)
		return c.reader.rows(t, "SELECT toString(uniqExact(event_id)) FROM events"+sentOnly)[0] == strconv.Itoa(n)
	})
}

// TestReconcile_KillEveryStep_INV12: jobs chết ở bất kỳ bước nào của lượt đọc bù thì lượt sau vẫn đưa kho về
// đủ, và mỗi đợt tấn công vẫn đúng một cảnh báo. Tệ nhất là dòng trùng mang cùng event_id.
func TestReconcile_KillEveryStep_INV12(t *testing.T) {
	t.Parallel()
	for _, point := range []string{jobsBeforeRefillNumber, jobsBeforeRefill, jobsAfterRefill, jobsAfterMark} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			c := startKillable(t)
			first := newWave(1)
			c.mustPost(t, first)
			c.verify(t, first) // đã có cảnh báo
			c.jobs.arm(t, point)
			testkit.ClickHouseExec(t, "TRUNCATE TABLE "+c.in.chDB+".events")
			c.reconcileDue(t)
			c.jobs.diedAt(t, point)
			c.restart(t, point)
			c.refilled(t, len(first.lines))
			second := newWave(2)
			c.mustPost(t, second)
			c.verify(t, first, second)
		})
	}
}
