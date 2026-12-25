package reconcile

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Tệp này là phần đọc bù: lấy những offset kho đang thiếu từ Kafka và ghi lại (LLD 05 mục 3.4).

const (
	// refillers là số partition được đọc bù cùng lúc.
	refillers = 4
	// Một lô ghi bù. Số dòng như event-sink; số byte nhỏ hơn bốn lần, vì jobs còn phải nhường bộ nhớ cho
	// luật: bốn partition cùng lúc giữ tối đa 64 MiB.
	batchRows  = 50_000
	batchBytes = 16 << 20
	// bridge là khoảng cách mà hai chỗ thiếu còn được đọc trong một lần: đọc thừa vài nghìn bản ghi rồi bỏ
	// rẻ hơn mở thêm một client Kafka.
	bridge = 10_000
	// refillTimeout là hạn ghi một lô. writer thử lại lỗi tạm thời mãi mãi, đúng cho event-sink; ở đây kho
	// chết thì phải trả lỗi để lượt này kết thúc và được thấy.
	refillTimeout = time.Minute
)

// Refiller ghi lại vào kho những bản ghi đọc lại từ Kafka. sink/writer.Writer hiện thực nó.
type Refiller interface {
	// Refill trả nil khi mọi bản ghi đã ở kho hay ở topic lỗi. refill là số lần đọc bù, đi vào token khử
	// trùng; recs cùng partition, xếp theo offset. Dùng được từ nhiều goroutine cho các partition khác nhau.
	Refill(ctx context.Context, topicID [16]byte, partition int32, refill uint32, recs []*kafkax.Record) error
}

// refill đọc lại từ Kafka những offset thiếu của các partition và ghi chúng vào kho. gaps là chỗ thiếu
// theo partition. Trả phần chưa thử vì hết hạn mức của lượt; phần Kafka không còn giữ thì không thử và
// không nằm trong đó.
//
// Số lần đọc bù của mỗi partition tăng trong một giao dịch xong TRƯỚC khi ghi dòng nào: chết giữa chừng
// thì lượt sau dùng số kế tiếp, và Keeper không bỏ nhầm khối ghi dở (ADR-0024). Giao dịch đó cũng là chỗ
// chặn chủ cũ: mất quyền thì không lấy được số, nên không ghi bù được gì (INV-14).
func (r *Reconciler) refill(ctx context.Context, h *lease.Held, topicID [16]byte, parts []partition, gaps map[int32]offsets.Set) (pending map[int32]offsets.Set, err error) {
	var (
		readable = make([]offsets.Set, len(parts))
		want     = make([]int64, len(parts))
		todo     = map[int32]offsets.Set{}
		first    = map[int32]int64{} // offset đầu của partition, cho dòng trạng thái chưa có
	)
	for i, p := range parts {
		readable[i] = gaps[p.id].Within(p.kept)
		want[i] = readable[i].Len()
	}
	share, _ := share(r.limits.refill, want)
	pending = map[int32]offsets.Set{}
	for i, p := range parts {
		now, later := readable[i].Split(share[i])
		if now.Len() > 0 {
			todo[p.id], first[p.id] = now, p.first
		}
		if later.Len() > 0 {
			pending[p.id] = later
		}
	}
	if len(todo) == 0 {
		return pending, nil
	}

	var numbers map[int32]uint32
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		numbers, err = nextRefills(ctx, tx, topicID, first)
		return err
	}); err != nil {
		return nil, err
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(refillers)
	for _, id := range slices.Sorted(maps.Keys(todo)) {
		g.Go(func() error { return r.refillPartition(gctx, topicID, id, numbers[id], todo[id]) })
	}
	return pending, g.Wait()
}

// refillPartition đọc và ghi bù phần missing của một partition, từng lô một. Chỉ giữ một lô trong bộ nhớ.
func (r *Reconciler) refillPartition(ctx context.Context, topicID [16]byte, id int32, number uint32, missing offsets.Set) error {
	for _, span := range missing.Bridge(bridge) {
		var (
			lot  []*kafkax.Record
			size int
		)
		flush := func() error {
			if len(lot) == 0 {
				return nil
			}
			if err := r.write(ctx, topicID, id, number, lot); err != nil {
				return err
			}
			r.cfg.Log.InfoContext(ctx, "refilled events from kafka", logging.KeyTopic, r.cfg.Topic, logging.KeyPartition, id,
				logging.KeyFirstOffset, lot[0].Offset, logging.KeyLastOffset, lot[len(lot)-1].Offset, logging.KeyCount, len(lot))
			lot, size = nil, 0
			return nil
		}
		slice := kafkax.Slice{Topic: r.cfg.Topic, TopicID: topicID, Partition: id, Range: span}
		for rec, err := range r.cfg.Kafka.ReadRange(ctx, slice) {
			if err != nil {
				return err
			}
			if !missing.Has(rec.Offset) {
				continue // nằm giữa hai chỗ thiếu: kho đã có, ghi nữa là nhân đôi
			}
			if len(lot) == batchRows || len(lot) > 0 && size+len(rec.Value) > batchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
			lot, size = append(lot, rec), size+len(rec.Value)
		}
		if err := flush(); err != nil {
			return err
		}
	}
	return nil
}

// write ghi một lô trong refillTimeout.
func (r *Reconciler) write(ctx context.Context, topicID [16]byte, id int32, number uint32, lot []*kafkax.Record) error {
	wctx, cancel := context.WithTimeout(ctx, refillTimeout)
	defer cancel()
	err := r.cfg.Refiller.Refill(wctx, topicID, id, number, lot)
	if err != nil && wctx.Err() != nil && ctx.Err() == nil {
		// writer nói "bỏ dở vì đang tắt"; ở đây không ai tắt, mà kho không nhận trong hạn.
		return fmt.Errorf("refill partition %d: event store took no batch for %s: %w", id, refillTimeout, wctx.Err())
	}
	if err != nil {
		return fmt.Errorf("refill partition %d: %w", id, err)
	}
	return nil
}
