package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/retention"
)

// fakeQueue là phép đo hàng đợi đặt sẵn.
type fakeQueue struct {
	measured chan struct{}
	why      string // khác rỗng: đang đóng
}

// Measured trả kênh đã đặt.
func (q fakeQueue) Measured() <-chan struct{} { return q.measured }

// Open trả đúng điều test đặt.
func (q fakeQueue) Open() (bool, string) { return q.why == "", q.why }

// fakeProducer giữ bản ghi đã gửi; hang thì không bao giờ trả lời, như Kafka treo.
type fakeProducer struct {
	sent []*kafkax.Record
	err  error
	hang chan struct{}
}

// ProduceSync ghi nhớ recs rồi trả err.
func (p *fakeProducer) ProduceSync(_ context.Context, recs ...*kafkax.Record) error {
	if p.hang != nil {
		<-p.hang
	}
	p.sent = append(p.sent, recs...)
	return p.err
}

// measured trả kênh đã đóng.
func measured() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

// newSink dựng findingSink trên hàng đợi q và producer p.
func newSink(q normQueue, p normProducer) *findingSink {
	return &findingSink{install: testkit.InstallID, norm: newNorm(q, p)}
}

// newNorm dựng normWriter trên hàng đợi q và producer p, lớp thời hạn 0 giữ 90 ngày.
func newNorm(q normQueue, p normProducer) *normWriter {
	return &normWriter{
		topic: "p-events.norm", queue: q, producer: p,
		retention: func(context.Context) (map[int]retention.Declared, error) {
			return map[int]retention.Declared{0: {Days: 90}}, nil
		},
	}
}

// signal là một tín hiệu mẫu có đủ mọi trường thực thể mà sự kiện có cột.
func signal() detect.Signal {
	start := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	var entity []ids.EntityField
	for f, v := range map[query.Field]string{
		query.FieldUserName: "root", query.FieldSrcIP: "203.0.113.9", query.FieldDstIP: "198.51.100.1", query.FieldSrcPort: "22",
		query.FieldDstPort: "443", query.FieldDeviceHostname: "web01", query.FieldProcessName: "sshd", query.FieldProcessCmdLine: "sshd -D",
	} {
		entity = append(entity, ids.EntityField{Name: f.String(), Value: v})
	}
	return detect.Signal{
		ID: ids.SignalID{1}, RuleID: "r", RuleVersion: 1, RuleName: "R", Severity: 4, Entity: entity,
		WindowStart: start, WindowEnd: start.Add(time.Minute), Count: 3, Revision: 1, Origin: []string{"web"},
	}
}

// Tín hiệu vào đúng topic, mang mã tín hiệu, nguồn "findings" và thực thể ở đúng cột. Mỗi trường mà ngôn ngữ truy vấn
// gọi tên được và sự kiện có cột phải vào cột: bài này giữ chữ ở normalize khớp với bảng trường của query.
func TestFindingSink_Writes(t *testing.T) {
	t.Parallel()
	p := &fakeProducer{}
	if err := newSink(fakeQueue{measured: measured()}, p).WriteSignals(t.Context(), []detect.Signal{signal()}); err != nil {
		t.Fatalf("WriteSignals: %v", err)
	}
	if len(p.sent) != 1 || p.sent[0].Topic != "p-events.norm" {
		t.Fatalf("đã gửi %d bản ghi", len(p.sent))
	}
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(p.sent[0].Value, &ev); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	c := ev.GetColumns()
	if ev.GetSourceId() != query.FindingsSource || ev.GetSeverityId() != 4 || len(ev.GetOriginSourceIds()) != 1 ||
		c.GetUserName() != "root" || len(c.GetSrcIp()) != 16 || len(c.GetDstIp()) != 16 || c.GetSrcPort() != 22 || c.GetDstPort() != 443 ||
		c.GetDeviceHostname() != "web01" || c.GetProcessName() != "sshd" || c.GetProcessCmdLine() != "sshd -D" {
		t.Errorf("sự kiện = %v", &ev)
	}
}

// Mã ngoại lệ của tín hiệu đi tới sự kiện: thiếu bước này thì tín hiệu bị chặn trông như tín hiệu thường.
func TestFindingSink_Suppressed(t *testing.T) {
	t.Parallel()
	p := &fakeProducer{}
	blocked := signal()
	blocked.Exception = uuid.MustParse("01990000-0000-7000-8000-000000000001")
	if err := newSink(fakeQueue{measured: measured()}, p).WriteSignals(t.Context(), []detect.Signal{blocked}); err != nil {
		t.Fatalf("WriteSignals: %v", err)
	}
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(p.sent[0].Value, &ev); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if ev.GetStatusId() != 3 || !strings.Contains(ev.GetUnmappedJson(), `"exception_id":"01990000-0000-7000-8000-000000000001"`) {
		t.Errorf("status_id = %d, unmapped = %s", ev.GetStatusId(), ev.GetUnmappedJson())
	}
}

// Hàng đợi đầy, chưa đo được, Kafka từ chối hay treo: không lần nào được coi là đã ghi, và sức khoẻ của luật nói đúng
// loại. Đầy thì không gửi gì (TD-37: jobs cũng dừng ở ngưỡng).
func TestFindingSink_Fails(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		queue    fakeQueue
		producer fakeProducer
		kind     string
	}{
		"hàng đợi đầy":  {queue: fakeQueue{measured: measured(), why: "kafka queue is 93% full"}, kind: "kafka-full"},
		"chưa đo được":  {queue: fakeQueue{measured: make(chan struct{}), why: "not measured"}, kind: "kafka-unavailable"},
		"Kafka từ chối": {queue: fakeQueue{measured: measured()}, producer: fakeProducer{err: errors.New("broker gone")}, kind: "kafka-unavailable"},
		"Kafka treo":    {queue: fakeQueue{measured: measured()}, producer: fakeProducer{hang: make(chan struct{})}, kind: "kafka-unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := tc.producer
				if p.hang != nil {
					p.hang = make(chan struct{}) // kênh phải thuộc về bong bóng của synctest
					defer close(p.hang)
				}
				q := tc.queue
				select {
				case <-q.measured:
					q.measured = measured()
				default:
					q.measured = make(chan struct{})
				}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				err := newSink(q, &p).WriteSignals(ctx, []detect.Signal{signal()})
				var se *detect.SinkError
				if !errors.As(err, &se) || se.Kind() != tc.kind {
					t.Fatalf("WriteSignals = %v, muốn *SinkError loại %s", err, tc.kind)
				}
				if tc.kind == "kafka-full" && len(p.sent) != 0 {
					t.Errorf("đã gửi %d bản ghi khi hàng đợi đầy", len(p.sent))
				}
			})
		})
	}
}
