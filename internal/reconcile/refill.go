package reconcile

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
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

// findings là những chỗ thiếu của một partition mà đi đọc lại không lấy về được, và vì sao. Các tập rời nhau,
// đều là phần của chỗ thiếu đã đưa vào.
type findings struct {
	gone     offsets.Set // Kafka không còn giữ
	expired  offsets.Set // còn bản ghi, nhưng nó đã quá hạn giữ
	noRecord offsets.Set // Kafka giữ quãng đó mà không có bản ghi nào ở offset này
	untried  offsets.Set // chưa đọc tới, vì expired đã đủ số dải của một lượt
}

// refill đọc lại từ Kafka những offset thiếu của các partition và ghi chúng vào kho. gaps là chỗ thiếu
// theo partition. Trả những chỗ biết được vì sao thiếu, theo partition, và phần chưa thử vì chạm trần của
// lượt. Có lỗi thì không trả gì: phần đã bù ở lại trong kho, phần còn lại lượt sau tìm lại.
//
// Số lần đọc bù của mỗi partition tăng trong một giao dịch xong TRƯỚC khi ghi dòng nào: chết giữa chừng
// thì lượt sau dùng số kế tiếp, và Keeper không bỏ nhầm khối ghi dở (ADR-0024). Giao dịch đó cũng là chỗ
// chặn chủ cũ: mất quyền thì không lấy được số, nên không ghi bù được gì (INV-14).
func (r *Reconciler) refill(ctx context.Context, h *lease.Held, topicID [16]byte, parts []partition, gaps map[int32]offsets.Set) (found map[int32]findings, pending map[int32]offsets.Set, err error) {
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
	found, pending = map[int32]findings{}, map[int32]offsets.Set{}
	for i, p := range parts {
		if gone := gaps[p.id].Within(offsets.Range{To: p.kept.From}); gone.Len() > 0 {
			found[p.id] = findings{gone: gone}
		}
		now, later := readable[i].Split(share[i])
		if now.Len() > 0 {
			todo[p.id], first[p.id] = now, p.first
		}
		if later.Len() > 0 {
			pending[p.id] = later
		}
	}
	if len(todo) == 0 {
		return found, pending, nil
	}

	var numbers map[int32]uint32
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		numbers, err = nextRefills(ctx, tx, topicID, first)
		return err
	}); err != nil {
		return nil, nil, err
	}
	var (
		ids     = slices.Sorted(maps.Keys(todo))
		results = make([]findings, len(ids)) // mỗi goroutine một ô, nên không cần khoá
	)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(refillers)
	for i, id := range ids {
		g.Go(func() (err error) {
			results[i], err = r.refillPartition(gctx, topicID, id, numbers[id], todo[id])
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}
	for i, id := range ids {
		f := results[i]
		f.gone = offsets.NewSet(slices.Concat(found[id].gone.Ranges(), f.gone.Ranges())...)
		found[id] = f
		if f.untried.Len() > 0 {
			pending[id] = offsets.NewSet(slices.Concat(f.untried.Ranges(), pending[id].Ranges())...)
		}
	}
	return found, pending, nil
}

// refillPartition đọc và ghi bù phần missing của một partition, từng lô một, và trả những offset không ghi
// được cùng lý do. Chỉ giữ một lô trong bộ nhớ. Lỗi của Kafka hay của kho thì dừng ngay và không trả gì.
//
// Bản ghi đã quá hạn giữ thì không ghi: kho xoá nó ở lần dọn kế, và lượt sau nữa lại thấy thiếu, mãi mãi.
// Gặp quá limits.excused dải như vậy thì dừng, phần còn lại để lượt kế. Dòng hết hạn nằm xen kẽ dòng còn hạn
// có thể ra hàng triệu dải, mà kho từ chối câu đếm có 2,5 triệu dải (đo 25/12/2026): không dừng thì lượt nào
// cũng lỗi ở đúng chỗ đó.
func (r *Reconciler) refillPartition(ctx context.Context, topicID [16]byte, id int32, number uint32, missing offsets.Set) (findings, error) {
	var (
		seen    []offsets.Range // những offset thiếu mà Kafka đưa ra bản ghi
		late    []offsets.Range // trong đó: bản ghi đã quá hạn giữ
		trimmed []offsets.Range // quãng Kafka xoá trước khi đọc tới
		untried offsets.Set
	)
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
			if gone, ok := errors.AsType[*kafkax.Trimmed](err); ok {
				trimmed = append(trimmed, offsets.Range{From: gone.From, To: gone.Start})
				continue // phần còn lại của dải vẫn đang tới
			}
			if err != nil {
				return findings{}, err
			}
			if !missing.Has(rec.Offset) {
				continue // nằm giữa hai chỗ thiếu: kho đã có, ghi nữa là nhân đôi
			}
			seen = offsets.Append(seen, rec.Offset)
			if expired(rec.Value, time.Now()) {
				if len(late) == r.limits.excused {
					untried = missing.Within(offsets.Range{From: rec.Offset, To: math.MaxInt64})
					break
				}
				late = offsets.Append(late, rec.Offset)
				continue
			}
			if len(lot) == batchRows || len(lot) > 0 && size+len(rec.Value) > batchBytes {
				if err := flush(); err != nil {
					return findings{}, err
				}
			}
			lot, size = append(lot, rec), size+len(rec.Value)
		}
		if err := flush(); err != nil {
			return findings{}, err
		}
		if untried.Len() > 0 {
			break
		}
	}
	// Mọi thứ trước untried đã được đi qua mà không lỗi. Offset nào không thấy bản ghi thì hoặc Kafka xoá nó
	// trước khi đọc tới, hoặc chưa từng có bản ghi ở đó: chỉ trường hợp đầu là mất.
	absent := missing.Minus(untried).Minus(offsets.NewSet(seen...))
	empty := absent.Minus(offsets.NewSet(trimmed...))
	return findings{gone: absent.Minus(empty), expired: offsets.NewSet(late...), noRecord: empty, untried: untried}, nil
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
