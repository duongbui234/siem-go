package publish

import (
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

var (
	// ErrSourceBusy nghĩa là nguồn này đang giữ quá phần của nó. Cửa HTTP trả 429.
	ErrSourceBusy = errors.New("source holds too much unsent data")
	// ErrProcessFull nghĩa là cả tiến trình hết chỗ, không phải lỗi của nguồn. Cửa HTTP trả 503.
	ErrProcessFull = errors.New("ingest process is out of buffer space")

	// errBatchUsed là lỗi dùng sai Batch: gọi Grow sau Close, hay Send lần hai hoặc sau Close.
	errBatchUsed = errors.New("batch already sent or closed")
)

// Batch là chỗ đã giữ cho một yêu cầu gửi nhiều bản ghi một lần (LLD 03 mục 3.7): xin bằng Admit
// trước khi đọc thân, xin thêm bằng Grow khi đã biết số dòng hay sắp giải nén, trả phần thừa bằng Shrink,
// giao bằng Send, và trả bằng Close.
//
// Chỗ được đếm hai lần, trả ở hai lúc. Phần của nguồn trả khi Close, tức khi handler thoát: Kafka
// đứng không phải lỗi của nguồn, nên nó không được thành 429. Phần của tiến trình trả khi Kafka đã
// trả lời bản ghi cuối VÀ đã Close: handler thoát thì producer vẫn cầm bộ nhớ (INV-10).
//
// Một Batch thuộc một goroutine (handler); việc trả lời của Kafka đến ở goroutine khác và được
// Publisher khoá.
type Batch struct {
	p      *Publisher
	source string

	// result nhận đúng một giá trị. Đệm một chỗ để goroutine của producer không bao giờ đứng ở
	// đây, kể cả khi handler đã bỏ đi.
	result chan error

	// Các trường dưới được p.mu bảo vệ.
	held    int64 // byte đang giữ, giống nhau ở hai phần
	pending int   // bản ghi đã giao mà Kafka chưa trả lời
	sent    bool
	closed  bool
	err     error // lỗi đầu tiên của lô
}

// Admit giữ bytes byte của source cho một yêu cầu, TRƯỚC khi đọc thân của nó. Không chặn: hết chỗ
// thì trả ErrSourceBusy hay ErrProcessFull ngay, để handler trả lời khi chưa cấp bộ nhớ nào. Được
// nhận thì người gọi phải Close, thường bằng defer.
//
// Phần đang rỗng luôn nhận một lô dù lớn hơn trần: lô 4 MiB với 10.000 dòng cần khoảng 8,9 MiB,
// hơn trần của nguồn, và không có luật này thì nó bị từ chối mãi mãi.
func (p *Publisher) Admit(source string, bytes int64) (*Batch, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := &Batch{p: p, source: source, result: make(chan error, 1)}
	if err := b.grow(bytes); err != nil {
		return nil, err
	}
	return b, nil
}

// Grow xin thêm bytes byte, thường là số dòng nhân LineOverhead. Bị từ chối (cùng hai lỗi của
// Admit) thì lô vẫn giữ phần đã xin, và Close trả đúng phần đó. Gọi sau Close là lỗi.
func (b *Batch) Grow(bytes int64) error {
	b.p.mu.Lock()
	defer b.p.mu.Unlock()
	if b.closed {
		return errBatchUsed
	}
	return b.grow(bytes)
}

// grow cộng n byte vào lô nếu hai trần cho phép. "Phần đang rỗng" nghĩa là không ai khác ngoài
// chính lô này giữ byte nào ở đó, nên lô duy nhất được lớn quá trần cả khi Grow. Gọi khi đang giữ
// p.mu.
func (b *Batch) grow(n int64) error {
	p := b.p
	q := p.queue(b.source)
	var err error
	switch {
	case q.used > b.held && q.used+n > p.limits.PerSource:
		err = ErrSourceBusy
	case p.used > b.held && p.used+n > p.limits.Total:
		err = ErrProcessFull
	default:
		p.take(b.source, q, n)
		b.held += n
		return nil
	}
	p.m.throttled.WithLabelValues(b.source).Inc()
	return err
}

// Shrink trả lại n byte của lô trước khi giao: cửa HTTP giữ chỗ cho trường hợp xấu nhất (thân giải nén lớn nhất),
// rồi trả phần thừa ngay khi biết cỡ thật, để lô khác dùng được trong lúc lô này còn chờ Kafka (ADR-0029). Không
// trả quá số đang giữ. Sau Send hay Close thì không làm gì: từ đó chỗ được trả theo câu trả lời của Kafka.
func (b *Batch) Shrink(n int64) {
	p := b.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if b.sent || b.closed || n <= 0 {
		return
	}
	n = min(n, b.held)
	b.held -= n
	p.giveSource(b.source, n)
	p.giveTotal(n)
}

// Send mã hoá recs rồi giao cả cho Kafka, không chờ. Kênh trả về nhận ĐÚNG MỘT giá trị, sau khi
// Kafka đã trả lời bản ghi cuối cùng: nil nghĩa là mọi bản đã bền (INV-01); khác nil là lỗi đầu
// tiên, và khi đó một phần lô có thể vẫn đã được ghi, nên nguồn gửi lại cả lô với cùng mã lô và
// các bản ghi giữ nguyên event_id. Người gọi thôi chờ lúc nào cũng được, lô vẫn đi tiếp.
//
// Chỉ gọi một lần, trước Close. Gọi sai trả một kênh có sẵn lỗi, không gửi gì: giao thêm sau khi
// chỗ đã trả thì bộ nhớ đó không còn được đếm.
func (b *Batch) Send(recs []*ingestv1.RawRecord) <-chan error {
	p := b.p
	p.mu.Lock()
	if b.sent || b.closed {
		p.mu.Unlock()
		used := make(chan error, 1)
		used <- errBatchUsed
		return used
	}
	b.sent = true
	p.mu.Unlock()

	// Mã hoá hết trước khi giao bản đầu tiên: một bản không mã hoá được thì cả lô không vào Kafka.
	values := make([][]byte, len(recs))
	for i, rec := range recs {
		value, err := proto.Marshal(rec)
		if err != nil {
			b.result <- fmt.Errorf("marshal raw record: %w", err)
			return b.result
		}
		values[i] = value
	}
	if len(recs) == 0 {
		b.result <- nil
		return b.result
	}
	p.mu.Lock()
	b.pending = len(recs)
	p.sending(len(recs))
	p.mu.Unlock()

	start := time.Now()
	for i, rec := range recs {
		about := describe(rec)
		// Không giữ mu ở đây: producer từ chối thì gọi callback, callback lấy mu.
		p.send.TryProduce(&kafkax.Record{Topic: p.topic, Value: values[i]}, func(_ *kafkax.Record, err error) {
			p.observe(about, start, err)
			b.answer(err)
		})
	}
	return b.result
}

// answer ghi nhận Kafka đã trả lời một bản ghi của lô; bản cuối cùng gửi kết quả vào kênh và, nếu
// handler đã Close, trả phần của tiến trình. Chạy trên goroutine của producer, không chặn.
func (b *Batch) answer(err error) {
	p := b.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answered()
	if err != nil && b.err == nil {
		b.err = err
	}
	b.pending--
	if b.pending > 0 {
		return
	}
	b.result <- b.err // kênh đệm một chỗ và chỉ có một lần gửi này
	if b.closed {
		p.giveTotal(b.held)
	}
}

// Close trả chỗ: phần của nguồn ngay, phần của tiến trình nếu không còn bản ghi nào đang chờ Kafka
// (còn thì answer trả sau). Gọi nhiều lần được; handler gọi bằng defer nên mọi đường thoát, kể cả
// panic, đều trả chỗ.
func (b *Batch) Close() {
	p := b.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	p.giveSource(b.source, b.held)
	if b.pending == 0 {
		p.giveTotal(b.held)
	}
}
