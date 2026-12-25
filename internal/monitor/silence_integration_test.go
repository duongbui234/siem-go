//go:build integration

package monitor_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// quietBench là bench cùng một kho giả: bài nói nguồn nào vừa gửi lúc nào, và kho đang trễ bao lâu.
type quietBench struct {
	*bench
	job    lease.Job
	last   map[string]time.Time // giờ nhận mới nhất của từng nguồn trong kho
	behind time.Duration        // bản ghi cũ nhất chưa vào kho đã chờ bao lâu; 0 là không có
	kafka  error
	store  error
	asked  []time.Time // since của từng lần hỏi kho
}

// newQuietBench dựng nguồn names, mỗi nguồn có một token, ngưỡng tám phút, và siem-go đã chạy một ngày.
func newQuietBench(t *testing.T, names ...string) *quietBench {
	t.Helper()
	q := &quietBench{bench: newBench(t), last: map[string]time.Time{}}
	q.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '1 day', now())")
	for i, name := range names {
		q.exec(t, "INSERT INTO siem.sources (source_id, parser) VALUES ($1, 'sshd')", name)
		q.exec(t, "INSERT INTO siem.source_identities (sha256, kind, source_id) VALUES (decode(lpad($1, 64, '0'), 'hex'), 'token', $2)", fmt.Sprint(i), name)
	}
	q.restart(t)
	return q
}

// restart thay việc bằng một cái mới, như sau khi tiến trình khởi động lại: chỉ còn những gì đã nằm trong PostgreSQL.
func (q *quietBench) restart(t *testing.T) {
	t.Helper()
	p, err := monitor.NewPipeline([]monitor.Stage{{Name: "events.norm", Oldest: func(context.Context) (time.Time, bool, error) {
		return time.Now().Add(-q.behind), q.behind > 0, q.kafka
	}}}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	q.job = p.SourceJob(q.app, func(_ context.Context, since time.Time) (map[string]time.Time, time.Time, error) {
		q.asked = append(q.asked, since)
		return q.last, time.Now(), q.store
	})
}

// sent nói các nguồn names vừa gửi, ago trước.
func (q *quietBench) sent(ago time.Duration, names ...string) {
	for _, name := range names {
		q.last[name] = time.Now().Add(-ago)
	}
}

// pass cho mọi thứ đã ghi già đi by, chạy một lượt, rồi so các sự cố của nó.
func (q *quietBench) pass(t *testing.T, what string, by time.Duration, list ...string) {
	t.Helper()
	q.exec(t, "UPDATE siem.source_seen SET last_at = last_at - $1::interval", by)
	q.exec(t, "UPDATE siem.run_spans SET started_at = started_at - $1::interval", by)
	for name, at := range q.last {
		q.last[name] = at.Add(-by)
	}
	keys, err := q.run(t, q.job)
	if (err != nil) != (q.kafka != nil || q.store != nil) {
		t.Fatalf("%s: %v", what, err)
	}
	want(t, what, keys, list...)
}

// TestSilence_OneNotice_NFR27: nguồn im quá tám phút thì có một sự cố nhẹ, gửi lại thì hết. Ba thứ không bao giờ thành sự cố: nguồn chưa gửi lần nào, nguồn đã thu hồi hết token, và nguồn mà người vận hành bảo đừng canh.
func TestSilence_OneNotice_NFR27(t *testing.T) {
	t.Parallel()
	q := newQuietBench(t, "bastion", "chua-gui", "da-thu-hoi", "dung-canh")
	q.exec(t, "UPDATE siem.source_identities SET revoked_at = now() WHERE source_id = 'da-thu-hoi'")
	q.exec(t, "UPDATE siem.sources SET silent_after = NULL WHERE source_id = 'dung-canh'")
	q.sent(0, "bastion", "da-thu-hoi", "dung-canh", "khong-co-trong-bang")

	q.pass(t, "vừa gửi", 0)
	q.pass(t, "im bảy phút", 7*time.Minute)
	q.pass(t, "im chín phút", 2*time.Minute, "source-silent:bastion")
	q.pass(t, "vẫn im", time.Minute, "source-silent:bastion")
	q.restart(t)
	q.pass(t, "khởi động lại jobs", time.Minute, "source-silent:bastion")
	q.sent(0, "bastion")
	q.pass(t, "gửi lại", 0)

	// Kho chỉ được hỏi phần mới: lượt đầu nhìn lại một ngày, các lượt sau chỉ hai phút trước lượt trước.
	if first := time.Since(q.asked[0]); first < 23*time.Hour || first > 25*time.Hour {
		t.Errorf("lượt đầu hỏi từ %s trước, muốn một ngày", first)
	}
	for i, since := range q.asked[1:] {
		if ago := time.Since(since); ago > 5*time.Minute {
			t.Errorf("lượt %d hỏi từ %s trước, muốn khoảng hai phút", i+2, ago)
		}
	}
	// Log cũ vào kho sau log mới thì giờ cuối không lùi.
	q.sent(30*time.Minute, "bastion")
	q.pass(t, "log cũ tới sau", 0)
}

// TestSilence_StoreDownIsNotSilence: kho hay đường vào kho kẹt thì không nguồn nào bị đổ oan, dù siem-go không thấy log nào của nó suốt nhiều phút; và nguồn đang im thật thì sự cố đứng yên.
func TestSilence_StoreDownIsNotSilence(t *testing.T) {
	t.Parallel()
	q := newQuietBench(t, "bastion", "im-that")
	q.sent(0, "bastion")
	q.sent(10*time.Minute, "im-that")
	q.pass(t, "một nguồn im thật", 0, "source-silent:im-that")

	q.behind = 19 * time.Minute // normalizer hay event-sink kẹt: log của bastion đang nằm trong Kafka
	q.pass(t, "log 19 phút qua chưa vào kho", 20*time.Minute, "source-silent:im-that")
	q.store = errors.New("clickhouse chết")
	q.pass(t, "kho không trả lời", 10*time.Minute, "source-silent:im-that")
	q.store, q.kafka = nil, errors.New("kafka chết")
	q.pass(t, "Kafka không trả lời", 10*time.Minute, "source-silent:im-that")
	q.kafka, q.behind = nil, 0
	q.sent(time.Minute, "bastion")
	q.pass(t, "mọi thứ chạy lại", 0, "source-silent:im-that")
}

// TestSilence_MachineOff: tắt máy tám giờ không làm nguồn nào im tám giờ.
func TestSilence_MachineOff(t *testing.T) {
	t.Parallel()
	q := newQuietBench(t, "bastion")
	q.sent(0, "bastion")
	q.pass(t, "vừa gửi", 0)
	q.exec(t, "UPDATE siem.source_seen SET last_at = last_at - interval '8 hours'")
	q.exec(t, "UPDATE siem.run_spans SET started_at = started_at - interval '8 hours', last_tick_at = last_tick_at - interval '8 hours'")
	q.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '3 minutes', now())")
	q.last = map[string]time.Time{}
	q.pass(t, "bật lại được ba phút", 0)
	q.exec(t, "UPDATE siem.run_spans SET started_at = now() - interval '9 minutes' WHERE last_tick_at > now() - interval '1 hour'")
	q.pass(t, "bật lại chín phút mà vẫn chưa gửi", 0, "source-silent:bastion")
}

// TestSilence_ManyIsOne: từ bốn nguồn cùng im thì một sự cố chung, và giữ là một cho tới khi hết hẳn: còn ba nguồn thì không tách ra thành ba sự cố mới.
func TestSilence_ManyIsOne(t *testing.T) {
	t.Parallel()
	q := newQuietBench(t, "a-1", "a-2", "a-3", "a-4", "a-5")
	q.sent(0, "a-1", "a-2", "a-3", "a-4", "a-5")
	q.pass(t, "vừa gửi", 0)
	q.sent(10*time.Minute, "a-1", "a-2", "a-3")
	q.exec(t, "UPDATE siem.source_seen SET last_at = now() - interval '10 minutes' WHERE source_id IN ('a-1', 'a-2', 'a-3')")
	q.pass(t, "ba nguồn im", 0, "source-silent:a-1", "source-silent:a-2", "source-silent:a-3")
	q.pass(t, "cả năm nguồn im", 10*time.Minute, "source-silent:many")
	s, err := lease.ReadStatus(t.Context(), q.admin, monitor.SourceJobName)
	if err != nil {
		t.Fatal(err)
	}
	if text := s.Problems[0].Text; !strings.Contains(text, "5 nguồn cùng im lặng: a-1, a-2, a-3, a-4, …") {
		t.Errorf("câu gom: %q", text)
	}
	q.sent(0, "a-1", "a-2", "a-3", "a-4")
	q.pass(t, "còn một nguồn", 0, "source-silent:many")
	q.sent(0, "a-5")
	q.pass(t, "hết", 0)
	q.sent(10*time.Minute, "a-5")
	q.exec(t, "UPDATE siem.source_seen SET last_at = now() - interval '10 minutes' WHERE source_id = 'a-5'")
	q.pass(t, "lần sau chỉ một nguồn im", 0, "source-silent:a-5")
}

// TestSilence_LongestGap: quãng im dài nhất của bảy ngày, và gợi ý ngưỡng gấp đôi nó. Ngày thứ tám bị bỏ.
func TestSilence_LongestGap(t *testing.T) {
	t.Parallel()
	q := newQuietBench(t, "may-in", "bastion")
	q.exec(t, "INSERT INTO siem.source_gaps VALUES ('bastion', (now() AT TIME ZONE 'UTC')::date - 7, '30 hours'), ('bastion', (now() AT TIME ZONE 'UTC')::date - 6, '3 minutes')")
	q.sent(0, "may-in", "bastion")
	q.pass(t, "vừa gửi", 0)
	q.sent(0, "bastion")
	delete(q.last, "may-in")
	q.pass(t, "cả hai im 19 phút", 19*time.Minute, "source-silent:bastion", "source-silent:may-in")
	q.sent(0, "may-in", "bastion")
	q.pass(t, "cả hai gửi lại", 0)

	got, err := monitor.ReadSources(t.Context(), q.admin)
	if err != nil || len(got) != 2 {
		t.Fatalf("ReadSources = %+v, %v", got, err)
	}
	bastion, printer := got[0], got[1]
	if longest := printer.Longest.Round(time.Minute); longest != 19*time.Minute || printer.Suggest() < 38*time.Minute || printer.Suggest() > 39*time.Minute {
		t.Errorf("may-in im dài nhất %s, gợi ý %s; muốn 19 phút và khoảng 38 phút", longest, printer.Suggest())
	}
	if longest := bastion.Longest.Round(time.Minute); longest != 19*time.Minute || !bastion.Active || bastion.Last == nil {
		t.Errorf("bastion = %+v: 30 giờ của ngày thứ tám phải bị bỏ", bastion)
	}
	if s := (monitor.SourceHealth{After: new(8 * time.Minute), Longest: 19 * time.Hour}).Suggest(); s != 38*time.Hour {
		t.Errorf("im 19 giờ thì gợi ý %s, muốn 38 giờ", s)
	}
	if s := (monitor.SourceHealth{Longest: 19 * time.Hour}).Suggest(); s != 0 {
		t.Errorf("nguồn không canh mà gợi ý %s", s)
	}
}
