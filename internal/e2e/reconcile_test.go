//go:build integration

package e2e_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Đối soát trên cả chương trình: log vào bằng cửa thật, qua Kafka và ClickHouse thật, người vận hành dùng
// siemctl (LLD 05 mục 3.3, 3.4).

// reconcileNow chạy `siemctl reconcile run`, chờ như người vận hành chờ, và trả thứ nó in ra.
func (in *install) reconcileNow(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := in.siemctl(t, append([]string{"reconcile", "run"}, args...)...)
	return out
}

// dropPart xoá khối lớn nhất của kho, và trả số sự kiện đã mất cùng nó; "0" khi kho rỗng. Dừng gộp khối
// trong lúc đó: khối vừa chọn mà bị gộp vào khối khác thì không còn tên ấy để xoá.
func (in *install) dropPart(t *testing.T, rows func(*testing.T, string) []string) string {
	t.Helper()
	table := in.chDB + ".events"
	testkit.ClickHouseExec(t, "SYSTEM STOP MERGES "+table)
	defer testkit.ClickHouseExec(t, "SYSTEM START MERGES "+table)
	biggest := rows(t, "SELECT concat(_part, ' ', toString(count())) FROM events GROUP BY _part ORDER BY count() DESC, _part LIMIT 1")
	if len(biggest) == 0 {
		return "0"
	}
	part, gone, _ := strings.Cut(biggest[0], " ")
	testkit.ClickHouseExec(t, "ALTER TABLE "+table+" DROP PART '"+part+"'")
	return gone
}

// TestReconcile_DropPart_INV12 (F-13): mất khối trong kho thì một lượt đối soát lấy lại đúng những dòng đó,
// không thừa dòng nào: khối đã được kiểm từ trước, tức dưới mốc, lẫn khối chưa kiểm lần nào. Lần cuối thì
// dòng biến mất mà Keeper vẫn nhớ token của khối: DELETE là cách mất duy nhất làm được vậy trên máy thật,
// còn DROP PART và TRUNCATE xoá luôn token. Chỉ số lần đọc bù trong token cứu được ca này (ADR-0024).
func TestReconcile_DropPart_INV12(t *testing.T) {
	t.Parallel()
	const n = 200
	in := newInstall(t)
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

// refilled giục đối soát tới khi kho có đủ n sự kiện khác nhau. Giục lại được vì jobs có thể vừa bị giết.
func (c *cluster) refilled(t *testing.T, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("kho đủ %d sự kiện sau khi đọc bù", n), 2*time.Minute, func() bool {
		c.reconcileDue(t)
		return c.reader.rows(t, "SELECT toString(uniqExact(event_id)) FROM events")[0] == strconv.Itoa(n)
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
