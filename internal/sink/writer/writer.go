// Package writer ghi một lô vào ClickHouse cho tới khi mọi bản ghi của nó nằm ở kho hoặc DLQ
// (LLD 06-5 mục 3.2): lỗi tạm thời thì thử lại cùng token, lỗi dữ liệu thì chia đôi theo offset
// tới đúng bản ghi hỏng, lỗi lập trình thì dừng.
package writer

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dlqv1 "github.com/duongbui234/mini-siem/gen/siem/dlq/v1"
	"github.com/duongbui234/mini-siem/internal/platform/errclass"
	"github.com/duongbui234/mini-siem/internal/sink/batch"
	"github.com/duongbui234/mini-siem/internal/sink/row"
	"github.com/duongbui234/mini-siem/internal/sink/watermark"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// ErrStopped báo lô bị bỏ dở vì đang tắt. Lô giữ nguyên khai báo ở Kafka và được ghi lại đúng dải
// ở lần chạy sau (06-5 mục 3.4); người gọi không được commit nó.
var ErrStopped = errors.New("batch left unfinished on shutdown")

const (
	// insertTimeout bằng max_execution_time của profile siem_sink.
	insertTimeout = 30 * time.Second
	// drainTimeout là hạn cho INSERT đang chạy kể từ lúc nhận tín hiệu tắt. Cộng commit và công bố
	// watermark cuối vẫn dưới shutdown_timeout mặc định 30 s.
	drainTimeout   = 18 * time.Second
	produceTimeout = 30 * time.Second
	minBackoff     = 100 * time.Millisecond
	maxBackoff     = 30 * time.Second // HLD mục 15
	// stage của mọi DeadLetter do Event Sink ghi (06-1 mục 4).
	stage = "sink"
	// shard: Phase 1 có một shard nên lô không bị chia (06-5 mục 3.1).
	shard = 0
)

// Store là phần của chquery.Inserter mà writer dùng.
type Store interface {
	Insert(ctx context.Context, table, dedupToken string, cols []chquery.Column) error
}

// Producer là phần của kafkax.Producer mà writer dùng để ghi DLQ.
type Producer interface {
	ProduceSync(ctx context.Context, recs ...*kgo.Record) error
}

// Dependency là một phụ thuộc mà writer báo tình trạng: "clickhouse" hoặc "kafka".
type Dependency string

// Hai phụ thuộc của writer.
const (
	ClickHouse Dependency = "clickhouse"
	Kafka      Dependency = "kafka"
)

// Hooks là nơi writer báo ra metric, log và readiness. Trường nil thì bỏ qua. Mọi hook được gọi
// đồng thời từ nhiều lô.
type Hooks struct {
	// Inserted sau mỗi lần INSERT, kể cả lần lỗi; rows là số dòng của lần đó.
	Inserted func(rows int, took time.Duration, err error)
	// DeadLettered sau khi n bản ghi đã nằm ở DLQ.
	DeadLettered func(n int)
	// Failed khi một phụ thuộc lỗi tạm thời và sẽ được thử lại sau retryIn.
	Failed func(ctx context.Context, d Dependency, err error, retryIn time.Duration)
	// Succeeded sau mỗi lần gọi thành công tới phụ thuộc.
	Succeeded func(ctx context.Context, d Dependency)
}

// Config là tên topic của writer.
type Config struct {
	Topic    string // topic nguồn, nằm trong token khử trùng
	DLQTopic string
}

// Writer ghi lô. An toàn khi dùng đồng thời cho các partition khác nhau.
type Writer struct {
	cfg     Config
	store   Store
	dlq     Producer
	tracker *watermark.Tracker
	gate    func(context.Context) error
	hooks   Hooks
}

// New tạo writer. gate chờ tới khi watermark đã công bố còn mới (watermark.Publisher.WaitFresh),
// được gọi trước mỗi INSERT.
func New(cfg Config, store Store, dlq Producer, tracker *watermark.Tracker, gate func(context.Context) error, h Hooks) *Writer {
	if h.Inserted == nil {
		h.Inserted = func(int, time.Duration, error) {}
	}
	if h.DeadLettered == nil {
		h.DeadLettered = func(int) {}
	}
	if h.Failed == nil {
		h.Failed = func(context.Context, Dependency, error, time.Duration) {}
	}
	if h.Succeeded == nil {
		h.Succeeded = func(context.Context, Dependency) {}
	}
	return &Writer{cfg: cfg, store: store, dlq: dlq, tracker: tracker, gate: gate, hooks: h}
}

// item là một bản ghi hợp lệ cùng dòng đã đổi của nó.
type item struct {
	rec *kgo.Record
	row row.Row
}

// Write trả nil khi mọi bản ghi của b đã ở kho hoặc DLQ: chỉ khi đó người gọi mới commit. Lỗi
// tạm thời được thử lại không giới hạn nên không bao giờ trả ra. ctx bị huỷ thì INSERT đang chạy
// được chạy nốt trong 18 s, không bắt đầu việc mới, và Write trả ErrStopped nếu lô chưa xong. Lỗi
// khác là lỗi lập trình hay cấu hình: dừng target.
func (w *Writer) Write(ctx context.Context, b batch.Batch) error {
	// Mốc đứng từ đây tới khi lô xong hẳn. Lô bỏ dở giữ mốc lại, xem Mark.Done.
	mark := w.tracker.Begin()
	var (
		good []item
		bad  []*kgo.Record
	)
	for _, r := range b.Records {
		v, err := row.Decode(r.Key, r.Value)
		if err != nil {
			dead, err := w.deadLetter(r, err.Error())
			if err != nil {
				return err
			}
			bad = append(bad, dead)
			continue
		}
		good = append(good, item{r, v})
	}
	// DLQ trước INSERT: ngược lại, sập ở giữa cộng nâng phiên bản nhận được bản ghi này sẽ bỏ sót
	// nó, vì token của lô đã có trong kho (06-5 mục 3.2).
	if err := w.sendDead(ctx, bad); err != nil {
		return err
	}
	if err := w.insert(ctx, b.Partition, b.Range, good); err != nil {
		return err
	}
	mark.Done()
	return nil
}

// insert ghi các bản ghi nằm trong dải r, chia đôi khi kho từ chối dữ liệu.
func (w *Writer) insert(ctx context.Context, partition int32, r batch.Range, items []item) error {
	if len(items) == 0 {
		return nil
	}
	err := w.insertOnce(ctx, r.Token(w.cfg.Topic, partition, shard), items)
	if err == nil || errors.Is(err, ErrStopped) || errclass.Of(err) != errclass.Data {
		return err
	}
	if len(items) == 1 {
		dead, err := w.deadLetter(items[0].rec, rejection(err))
		if err != nil {
			return err
		}
		return w.sendDead(ctx, []*kgo.Record{dead})
	}
	first, second := r.Halves()
	cut := 0
	for cut < len(items) && items[cut].rec.Offset <= first.Last {
		cut++
	}
	if err := w.insert(ctx, partition, first, items[:cut]); err != nil {
		return err
	}
	return w.insert(ctx, partition, second, items[cut:])
}

// insertOnce gửi một câu INSERT, thử lại lỗi tạm thời với cùng token tới khi kho nhận hoặc từ chối.
func (w *Writer) insertOnce(ctx context.Context, token string, items []item) error {
	rows := make([]row.Row, len(items))
	for i := range items {
		rows[i] = items[i].row
	}
	cols := row.Columns(rows)
	return w.retry(ctx, ClickHouse, func() error {
		if err := w.gate(ctx); err != nil {
			return ErrStopped // gate chỉ lỗi khi ctx kết thúc
		}
		ictx, cancel := detach(ctx, insertTimeout)
		defer cancel()
		start := time.Now()
		err := w.store.Insert(ictx, row.Table, token, cols)
		w.hooks.Inserted(len(items), time.Since(start), err)
		return err
	})
}

// sendDead ghi các DeadLetter và chờ Kafka xác nhận, thử lại lỗi tạm thời.
func (w *Writer) sendDead(ctx context.Context, recs []*kgo.Record) error {
	if len(recs) == 0 {
		return nil
	}
	err := w.retry(ctx, Kafka, func() error {
		pctx, cancel := detach(ctx, produceTimeout)
		defer cancel()
		return w.dlq.ProduceSync(pctx, recs...)
	})
	if err != nil {
		return err
	}
	w.hooks.DeadLettered(len(recs))
	return nil
}

// retry gọi op tới khi thành công hoặc gặp lỗi không phải Transient. ctx bị huỷ thì không gọi thêm
// lần nào và trả ErrStopped.
func (w *Writer) retry(ctx context.Context, d Dependency, op func() error) error {
	for backoff := minBackoff; ; backoff = min(backoff*2, maxBackoff) {
		if ctx.Err() != nil {
			return ErrStopped
		}
		err := op()
		if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return ErrStopped // detach cắt lời gọi vì quá hạn tắt
		}
		switch errclass.Of(err) {
		case errclass.Transient:
		case errclass.Data, errclass.Bug:
			return err
		default:
			w.hooks.Succeeded(ctx, d)
			return nil
		}
		wait := jitter(backoff)
		w.hooks.Failed(ctx, d, err, wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
}

// jitter trả thời gian chờ trong [d/2, d], để nhiều partition và nhiều sink không dồn lại cùng lúc
// vào một kho vừa sống lại.
func jitter(d time.Duration) time.Duration {
	var b [4]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read không bao giờ trả lỗi (Go 1.24)
	half := d / 2
	return half + time.Duration(uint64(half)*uint64(binary.LittleEndian.Uint32(b[:]))>>32) //nolint:gosec // G115: half không âm và dưới 15 s
}

// detach trả ctx cho một lời gọi không được cắt ngang khi tắt: nó sống tới limit, hoặc tới
// drainTimeout sau khi ctx gốc bị huỷ, tuỳ cái nào tới trước.
func detach(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	out, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	stop := context.AfterFunc(ctx, func() {
		time.AfterFunc(drainTimeout, cancel)
	})
	return out, func() {
		stop()
		cancel()
	}
}

// rejection là lý do ghi vào DLQ khi kho từ chối một dòng: tên và mã lỗi, không bao giờ là thông
// điệp của máy chủ (T-17).
func rejection(err error) string {
	const reason = "clickhouse rejected row"
	if e, ok := errors.AsType[*chquery.Error](err); ok && e.Name != "" {
		return reason + ": " + e.Name + " (" + strconv.Itoa(int(e.Code)) + ")"
	}
	return reason
}

// deadLetter gói bản ghi hỏng cùng toạ độ của nó. Khoá giữ nguyên như Normalizer làm.
func (w *Writer) deadLetter(r *kgo.Record, reason string) (*kgo.Record, error) {
	id, _ := tenant.FromRecordKey(r.Key) // khoá hỏng thì để trống tenant_id
	v, err := proto.Marshal(&dlqv1.DeadLetter{
		SourceTopic:     r.Topic,
		SourcePartition: r.Partition,
		SourceOffset:    r.Offset,
		Key:             r.Key,
		Value:           r.Value,
		Stage:           stage,
		Error:           reason,
		FailedAt:        timestamppb.Now(),
		TenantId:        id.String(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode dead letter: %w", err)
	}
	return &kgo.Record{Topic: w.cfg.DLQTopic, Key: r.Key, Value: v}, nil
}
