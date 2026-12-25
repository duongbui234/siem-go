package reconcile

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Tệp này là phần đếm của một lượt: dựng những tập offset phải có, hỏi kho, và biết chỗ nào thiếu.

// span là một phần của một partition đang được kiểm, và kết quả của nó.
type span struct {
	r       offsets.Range
	want    offsets.Set      // những offset phải có trong kho
	excused map[Reason]int64 // số offset trong r thiếu có lý do, theo lý do; đã trừ khỏi want
	missing int64            // số offset của want không có trong kho
	gaps    offsets.Set      // chúng ở đâu; có thể chưa đủ missing khi có quá nhiều chỗ
	gone    int64            // chỉ ở dải nhờ kiểm: số offset không kiểm được vì Kafka không còn giữ
}

// excuse thôi đòi những offset của set, vì chúng vắng mặt có lý do why. Phần của set nằm ngoài want không
// tính, nên gọi với hai tập chồng nhau vẫn không đếm một offset hai lần. missing và gaps giữ kết quả cũ cho
// tới lần compare kế tiếp. Trả số offset vừa thôi đòi.
func (s *span) excuse(set offsets.Set, why Reason) int64 {
	left := s.want.Minus(set)
	n := s.want.Len() - left.Len()
	if n > 0 {
		s.want = left
		s.excused[why] += n
	}
	return n
}

// checked là số offset đã được xét ở span này: có trong kho, đang thiếu, hay thiếu có lý do.
func (s *span) checked() int64 {
	n := s.want.Len()
	for _, e := range s.excused {
		n += e
	}
	return n
}

// checks là mọi span của một lượt, theo partition. Ba nhóm không bao giờ chung một offset, nên cộng số của
// chúng lại là đúng: tails luôn có đủ mọi partition, sweeps cũng vậy (có thể rỗng), asked chỉ có partition
// mà người vận hành nhờ kiểm.
type checks struct {
	tails, sweeps, asked map[int32]*span
	markLost             bool // Request.MarkLost: forget không bỏ gì
}

// groups trả ba nhóm, theo thứ tự ưu tiên.
func (c checks) groups() []map[int32]*span { return []map[int32]*span{c.tails, c.sweeps, c.asked} }

// missing là tổng số offset đang thiếu.
func (c checks) missing() int64 {
	var n int64
	for _, spans := range c.groups() {
		for _, s := range spans {
			n += s.missing
		}
	}
	return n
}

// gaps gộp chỗ thiếu của mọi span theo partition; partition đủ thì vắng.
func (c checks) gaps() map[int32]offsets.Set {
	out := map[int32]offsets.Set{}
	for _, spans := range c.groups() {
		for id, s := range spans {
			if s.gaps.Len() > 0 {
				out[id] = offsets.NewSet(append(slices.Clone(out[id].Ranges()), s.gaps.Ranges()...)...)
			}
		}
	}
	return out
}

// short trả những span đang thiếu, dùng chung con trỏ với c: đếm lại nó là cập nhật c.
func (c checks) short() checks {
	pick := func(spans map[int32]*span) map[int32]*span {
		out := map[int32]*span{}
		for id, s := range spans {
			if s.missing > 0 {
				out[id] = s
			}
		}
		return out
	}
	return checks{tails: pick(c.tails), sweeps: pick(c.sweeps), asked: pick(c.asked), markLost: c.markLost}
}

// excuse thôi đòi set của partition id ở mọi span, và trả số offset vừa thôi đòi.
func (c checks) excuse(id int32, set offsets.Set, why Reason) int64 {
	var n int64
	for _, spans := range c.groups() {
		if s := spans[id]; s != nil {
			n += s.excuse(set, why)
		}
	}
	return n
}

// forget bỏ phần gone, mà Kafka không còn giữ, ra khỏi dải người vận hành nhờ kiểm ở partition id. Dải đó
// có thể cũ hơn hạn giữ log, và khi bản ghi gốc không còn thì không ai biết kho đã xoá nó đúng hạn hay làm
// mất: gọi nó là mất hẳn thì mỗi lần kiểm một dải cũ là một sự cố giả. Người vận hành đã nói cứ coi là mất
// thì không bỏ gì. Trả phần còn lại của gone, và số offset vừa bỏ.
func (c checks) forget(id int32, gone offsets.Set) (rest offsets.Set, dropped int64) {
	s := c.asked[id]
	if s == nil || c.markLost {
		return gone, 0
	}
	left := s.want.Minus(gone)
	dropped = s.want.Len() - left.Len()
	rest = gone.Minus(s.want)
	s.want = left
	s.gone += dropped
	return rest, dropped
}

// fill điền các con số đếm được vào báo cáo; q là yêu cầu của người vận hành, zero khi không có.
func (c checks) fill(rep *Report, q Request) {
	by := map[Reason]int64{}
	for _, spans := range c.groups() {
		for _, s := range spans {
			rep.Checked += s.checked()
			rep.Missing += s.missing
			for why, n := range s.excused {
				rep.Excused += n
				by[why] += n
			}
		}
	}
	if rep.Excused > 0 {
		rep.ExcusedBy = by
	}
	gaps := c.gaps()
	for _, id := range slices.Sorted(maps.Keys(gaps)) {
		for _, g := range gaps[id].Ranges() {
			if len(rep.Gaps) < shownGaps {
				rep.Gaps = append(rep.Gaps, Gap{Partition: id, Range: g})
			}
		}
	}
	if q.Len() > 0 {
		rep.Asked = &Asked{Gap: q.Gap}
		if s := c.asked[q.Partition]; s != nil {
			rep.Asked.Checked, rep.Asked.Gone = s.checked(), s.gone
		}
	}
}

// prepare dựng mọi span của lượt theo todo, cùng dải mà người vận hành nhờ. Partition có quá nhiều dải có
// lý do thì sinh một sự cố và chỉ phần mới của nó được kiểm.
func (r *Reconciler) prepare(ctx context.Context, topicID [16]byte, parts []partition, todo map[int32]work, q Request) (checks, []lease.Problem, error) {
	c := checks{tails: map[int32]*span{}, sweeps: map[int32]*span{}, asked: map[int32]*span{}, markLost: q.MarkLost}
	var problems []lease.Problem
	for _, p := range parts {
		tail, crowded, err := r.tail(ctx, topicID, p, todo[p.id].tail)
		if err != nil {
			return checks{}, nil, err
		}
		if crowded {
			problems = append(problems, lease.Problem{
				Key: fmt.Sprintf("reconcile-excused-%d", p.id), Urgent: true,
				Text: fmt.Sprintf("partition %d của %s có quá %d dải thiếu có lý do: chỉ phần mới được kiểm", p.id, r.cfg.Topic, r.limits.excused),
			})
		}
		sweep, err := r.span(ctx, topicID, p.id, todo[p.id].slice)
		if err != nil {
			return checks{}, nil, err
		}
		c.tails[p.id], c.sweeps[p.id] = tail, sweep
		if q.Partition != p.id || q.Len() == 0 {
			continue
		}
		// Dưới first thì đối soát chưa từng biết gì, trên to thì event-sink chưa ghi: hai phần đó không gọi là
		// thiếu được. Dưới chỗ Kafka còn giữ thì không kiểm được, trừ khi người vận hành đã nói cứ coi là mất,
		// xem checks.forget. Phần mà hai span kia đã đếm thì bỏ ra.
		from, to := max(q.From, p.first), min(q.To, p.to)
		held := max(from, p.kept.From)
		if q.MarkLost {
			held = from
		}
		asked, err := r.span(ctx, topicID, p.id, offsets.Range{From: held, To: min(to, held+r.limits.perRun)}, tail.r, sweep.r)
		if err != nil {
			return checks{}, nil, err
		}
		asked.gone = offsets.NewSet(offsets.Range{From: from, To: min(to, held)}).Minus(offsets.NewSet(tail.r, sweep.r)).Len()
		c.asked[p.id] = asked
	}
	return c, problems, nil
}

// span dựng dải rng của một partition, bỏ những phần đã có trong counted và phần thiếu có lý do. Có quá
// nhiều dải có lý do thì span bị cắt ngắn lại ở chỗ đọc được tới.
func (r *Reconciler) span(ctx context.Context, topicID [16]byte, id int32, rng offsets.Range, counted ...offsets.Range) (*span, error) {
	s := &span{r: rng, excused: map[Reason]int64{}}
	if rng.Len() == 0 {
		return s, nil
	}
	excused, covered, err := ReadExcused(ctx, r.cfg.DB, topicID, id, rng, r.limits.excused)
	if err != nil {
		return nil, err
	}
	s.r, s.want = covered, offsets.NewSet(covered).Minus(offsets.NewSet(counted...))
	for _, why := range Reasons {
		s.excuse(excused[why], why)
	}
	return s, nil
}

// tail dựng dải chính của partition p. Quá nhiều dải có lý do (crowded) thì bỏ phần kiểm lại và chỉ giữ
// phần chưa kiểm: mốc đi tiếp được quan trọng hơn đếm lại phần cũ.
func (r *Reconciler) tail(ctx context.Context, topicID [16]byte, p partition, rng offsets.Range) (s *span, crowded bool, err error) {
	if s, err = r.span(ctx, topicID, p.id, rng); err != nil || s.r.To == rng.To {
		return s, false, err
	}
	s, err = r.span(ctx, topicID, p.id, offsets.Range{From: p.verified, To: rng.To})
	return s, true, err
}

// compare đếm mọi span của c, mỗi nhóm một câu, rồi đi tìm chỗ thiếu ở những span không đủ. Gọi lại được:
// kết quả cũ của span bị thay, kể cả khi span không còn offset nào phải có. Hai câu trả lời của kho mâu
// thuẫn nhau thì ErrCountMismatch.
func (r *Reconciler) compare(ctx context.Context, topicID [16]byte, c checks) error {
	for _, spans := range c.groups() {
		sets := make(map[int32]offsets.Set, len(spans))
		for id, s := range spans {
			s.missing, s.gaps = 0, offsets.Set{}
			if s.want.Len() > 0 {
				sets[id] = s.want
			}
		}
		if len(sets) == 0 {
			continue
		}
		have, err := r.cfg.Replica.CountOffsets(ctx, topicID, sets)
		if err != nil {
			return err
		}
		for _, id := range slices.Sorted(maps.Keys(sets)) {
			if err := r.locate(ctx, topicID, id, spans[id], have[id]); err != nil {
				return err
			}
		}
	}
	return nil
}

// locate điền missing và gaps của s, vừa được compare xoá trắng, biết kho có have offset của nó.
func (r *Reconciler) locate(ctx context.Context, topicID [16]byte, id int32, s *span, have int64) (err error) {
	s.missing = s.want.Len() - have
	if s.missing < 0 {
		return fmt.Errorf("%w: partition %d has %d offsets where only %d exist", ErrCountMismatch, id, have, s.want.Len())
	}
	if s.missing == 0 {
		return nil
	}
	if s.gaps, err = r.cfg.Replica.MissingOffsets(ctx, topicID, id, s.want); err != nil {
		return err
	}
	if n := s.gaps.Len(); n == 0 || n > s.missing {
		return fmt.Errorf("%w: partition %d misses %d offsets, but %d were found missing", ErrCountMismatch, id, s.missing, n)
	}
	return nil
}

// verified trả mốc mới của partition sau khi kiểm span này, biết mốc cũ: cuối dải khi đủ, hay chỗ thiếu
// đầu tiên phía trên mốc cũ. Chỗ thiếu phía dưới mốc cũ không kéo mốc lùi.
func (s *span) verified(old int64) int64 {
	for _, g := range s.gaps.Ranges() {
		if g.To > old {
			return max(old, g.From)
		}
	}
	if s.gaps.Len() < s.missing {
		return old // còn chỗ thiếu chưa tìm ra, và nó có thể nằm phía trên
	}
	return max(old, s.r.To)
}
