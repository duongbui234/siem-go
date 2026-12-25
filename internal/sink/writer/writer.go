// Package writer ghi một lô vào ClickHouse cho tới khi mọi bản ghi của nó nằm ở kho hoặc DLQ:
// lỗi tạm thời thì thử lại cùng token, lỗi dữ liệu thì chia đôi theo offset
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

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/sink/batch"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// ErrStopped báo lô bị bỏ dở vì đang tắt. Lô giữ nguyên khai báo ở Kafka và được ghi lại đúng dải
// ở lần chạy sau; người gọi không được commit nó.
var ErrStopped = errors.New("batch left unfinished on shutdown")

// ErrNoRefillNumber là lỗi gọi Refill với số 0, tức token của đường thường: lỗi lập trình.
var ErrNoRefillNumber = errors.New("refill needs a refill number above zero")

const (
	// insertTimeout bằng max_execution_time của profile siem_writer.
	insertTimeout = 30 * time.Second
	// drainTimeout là hạn cho INSERT đang chạy kể từ lúc nhận tín hiệu tắt. Cộng commit vẫn dưới
	// shutdown_timeout mặc định 30 s.
	drainTimeout   = 18 * time.Second
	produceTimeout = 30 * time.Second
	minBackoff     = 100 * time.Millisecond
	maxBackoff     = 30 * time.Second
	// stage của mọi DeadLetter do Event Sink ghi.
	stage = "sink"
	// shard: mới có một shard nên lô không bị chia.
	shard = 0
	// firstWrite là số lần đọc bù trong token của đường thường. Đọc bù dùng 1, 2, …
	firstWrite = 0
)

// Store là phần của chquery.Inserter mà writer dùng.
type Store interface {
	Insert(ctx context.Context, table, dedupToken string, cols []chquery.Column) error
}

// Producer là phần của kafkax.Producer mà writer dùng để ghi DLQ.
type Producer interface {
	ProduceEach(ctx context.Context, recs ...*kafkax.Record) []error
}

// contentOmitted nối vào lý do của thư lỗi bị bỏ khoá và giá trị vì quá to cho Kafka.
const contentOmitted = " (content omitted: too_large)"

// letter là một thư lỗi đang chờ bền: thông điệp, để bỏ bớt nội dung khi quá to, và bản ghi Kafka đã
// mã hoá từ nó.
type letter struct {
	msg *dlqv1.DeadLetter
	rec *kafkax.Record
}

// hasContent báo thư còn khoá hay giá trị để bỏ.
func (l letter) hasContent() bool { return len(l.msg.GetKey()) > 0 || len(l.msg.GetValue()) > 0 }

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
	DLQTopic string
	// Gate kiểm mã bản cài của từng bản ghi. Bắt buộc.
	Gate *install.Gate
}

// Writer ghi lô. An toàn khi dùng đồng thời cho các partition khác nhau.
type Writer struct {
	cfg   Config
	store Store
	dlq   Producer
	hooks Hooks
}

// New tạo writer ghi vào store và đẩy bản hỏng qua dlq. Hook nào nil thì bỏ qua.
func New(cfg Config, store Store, dlq Producer, h Hooks) *Writer {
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
	return &Writer{cfg: cfg, store: store, dlq: dlq, hooks: h}
}

// item là một bản ghi hợp lệ cùng dòng đã đổi của nó.
type item struct {
	rec *kafkax.Record
	row row.Row
}

// Write trả nil khi mọi bản ghi của b đã ở kho hoặc DLQ: chỉ khi đó người gọi mới commit. topicID
// là mã của topic nguồn mà b được đọc từ đó; nó đi vào mọi dòng và mọi thư lỗi của lô. Lỗi
// tạm thời được thử lại không giới hạn nên không bao giờ trả ra. ctx bị huỷ thì INSERT đang chạy
// được chạy nốt trong 18 s, không bắt đầu việc mới, và Write trả ErrStopped nếu lô chưa xong. Lỗi
// khác là lỗi lập trình hay cấu hình: dừng target. Bản ghi của bản cài khác là lỗi cấu hình, được
// phát hiện trong lúc giải mã cả lô, trước khi ghi bất cứ gì của lô.
func (w *Writer) Write(ctx context.Context, topicID [16]byte, b batch.Batch) error {
	return w.write(ctx, topicID, b, firstWrite)
}

// Refill ghi lại recs, những bản ghi đọc lại từ Kafka mà kho đang thiếu: cùng partition, xếp theo offset.
// Như Write về lỗi, về topic lỗi và về lúc tắt, trừ một điều: token mang thêm số lần đọc bù refill, từ 1.
// Keeper còn nhớ token của lần ghi đầu dù dòng đã mất, nên ghi lại bằng token cũ thì bị bỏ mà không báo gì
// (ADR-0024). Mỗi lượt đối soát phải đưa một số chưa dùng, và đưa mỗi bản ghi một lần.
func (w *Writer) Refill(ctx context.Context, topicID [16]byte, partition int32, refill uint32, recs []*kafkax.Record) error {
	if refill == firstWrite {
		return ErrNoRefillNumber
	}
	if len(recs) == 0 {
		return nil
	}
	return w.write(ctx, topicID, batch.Batch{
		Partition: partition, Range: batch.Range{First: recs[0].Offset, Last: recs[len(recs)-1].Offset}, Records: recs,
	}, refill)
}

// write là thân chung của Write và Refill; refill đi vào token của mọi khối ghi.
func (w *Writer) write(ctx context.Context, topicID [16]byte, b batch.Batch, refill uint32) error {
	var (
		good []item
		bad  []letter
	)
	for _, r := range b.Records {
		v, err := row.Decode(r.Value, row.Position{TopicID: topicID, Partition: r.Partition, Offset: r.Offset}, w.cfg.Gate)
		if err != nil {
			if _, ok := errors.AsType[*row.Reject](err); !ok {
				return fmt.Errorf("%w (topic %s, partition %d, offset %d)", err, r.Topic, r.Partition, r.Offset)
			}
			dead, err := w.deadLetter(r, topicID, err.Error())
			if err != nil {
				return err
			}
			bad = append(bad, dead)
			continue
		}
		good = append(good, item{r, v})
	}
	// DLQ trước INSERT: ngược lại, sập ở giữa cộng nâng phiên bản nhận được bản ghi này sẽ bỏ sót
	// nó, vì token của lô đã có trong kho.
	if err := w.sendDead(ctx, bad); err != nil {
		return err
	}
	// Mã topic chứ không phải tên: topic bị tạo lại đếm offset lại từ 0, token theo tên sẽ làm kho
	// bỏ dữ liệu mới (ADR-0024).
	return w.insert(ctx, topicID, func(r batch.Range) string {
		return ids.BlockToken(topicID, b.Partition, r.First, r.Last, shard, refill)
	}, b.Range, good)
}

// insert ghi các bản ghi nằm trong dải r, chia đôi khi kho từ chối dữ liệu. token trả token khử trùng của
// một dải; các nửa có token riêng.
func (w *Writer) insert(ctx context.Context, topicID [16]byte, token func(batch.Range) string, r batch.Range, items []item) error {
	if len(items) == 0 {
		return nil
	}
	err := w.insertOnce(ctx, token(r), items)
	if err == nil || errors.Is(err, ErrStopped) || errclass.Of(err) != errclass.Data {
		return err
	}
	if len(items) == 1 {
		dead, err := w.deadLetter(items[0].rec, topicID, rejection(err))
		if err != nil {
			return err
		}
		return w.sendDead(ctx, []letter{dead})
	}
	first, second := r.Halves()
	cut := 0
	for cut < len(items) && items[cut].rec.Offset <= first.Last {
		cut++
	}
	if err := w.insert(ctx, topicID, token, first, items[:cut]); err != nil {
		return err
	}
	return w.insert(ctx, topicID, token, second, items[cut:])
}

// insertOnce gửi một câu INSERT, thử lại lỗi tạm thời với cùng token tới khi kho nhận hoặc từ chối.
func (w *Writer) insertOnce(ctx context.Context, token string, items []item) error {
	rows := make([]row.Row, len(items))
	for i := range items {
		rows[i] = items[i].row
	}
	cols := row.Columns(rows)
	return w.retry(ctx, ClickHouse, func() error {
		ictx, cancel := detach(ctx, insertTimeout)
		defer cancel()
		start := time.Now()
		err := w.store.Insert(ictx, row.Table, token, cols)
		w.hooks.Inserted(len(items), time.Since(start), err)
		return err
	})
}

// sendDead ghi các thư lỗi và chờ Kafka xác nhận, thử lại lỗi tạm thời cho riêng những thư chưa bền.
// Thư quá to được gửi lại ngay mà không kèm khoá, giá trị: chờ không làm nó nhỏ đi, và coi đó là lỗi
// của target thì lần chạy sau đọc lại đúng bản ghi ấy rồi dừng tiếp. Lý do và vị trí còn nguyên,
// đủ để đọc lại bản gốc ở topic nguồn khi nó còn trong thời gian giữ. Sửa thông điệp trong letters.
func (w *Writer) sendDead(ctx context.Context, letters []letter) error {
	if len(letters) == 0 {
		return nil
	}
	pending := letters
	err := w.retry(ctx, Kafka, func() error {
		for {
			recs := make([]*kafkax.Record, len(pending))
			for i, l := range pending {
				recs[i] = l.rec
			}
			pctx, cancel := detach(ctx, produceTimeout)
			errs := w.dlq.ProduceEach(pctx, recs...)
			cancel()

			var left []letter
			var failed error
			stripped := false
			for i, err := range errs {
				l := pending[i]
				switch {
				case err == nil:
					continue
				case errors.Is(err, kafkax.ErrTooLarge) && l.hasContent():
					l.msg.Key, l.msg.Value = nil, nil
					l.msg.Error += contentOmitted
					small, encErr := w.encode(l.msg)
					if encErr != nil {
						return encErr
					}
					l, stripped = small, true
				case failed == nil || errors.Is(err, kafkax.ErrTopicRecreated):
					failed = err
				}
				left = append(left, l)
			}
			pending = left
			if failed != nil || !stripped {
				return failed
			}
		}
	})
	if err != nil {
		return err
	}
	w.hooks.DeadLettered(len(letters))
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
func (w *Writer) deadLetter(r *kafkax.Record, topicID [16]byte, reason string) (letter, error) {
	return w.encode(&dlqv1.DeadLetter{
		SourceTopic:     r.Topic,
		SourceTopicId:   topicID[:],
		SourcePartition: r.Partition,
		SourceOffset:    r.Offset,
		Key:             r.Key,
		Value:           r.Value,
		Stage:           stage,
		Error:           reason,
		FailedAt:        timestamppb.Now(),
		InstallId:       w.cfg.Gate.ID(),
	})
}

// encode mã hoá thư lỗi msg thành bản ghi của topic lỗi, khoá là khoá gốc msg còn giữ.
func (w *Writer) encode(msg *dlqv1.DeadLetter) (letter, error) {
	v, err := proto.Marshal(msg)
	if err != nil {
		return letter{}, fmt.Errorf("encode dead letter: %w", err)
	}
	return letter{msg: msg, rec: &kafkax.Record{Topic: w.cfg.DLQTopic, Key: msg.GetKey(), Value: v}}, nil
}
