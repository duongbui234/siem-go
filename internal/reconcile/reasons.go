package reconcile

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Tệp này là phần "thiếu có lý do" (LLD 05 mục 3.4): những offset không có trong kho mà đối soát biết vì
// sao, nên không đòi nữa. Lý do được ghi lại, vì không nhớ thì mỗi lượt lại hỏi Kafka về đúng những dòng
// đó suốt 6 ngày.

// Reason là vì sao một offset vắng mặt trong kho.
type Reason string

// Bốn lý do. Chỉ Lost là sự cố: ba lý do kia thì không dữ liệu nào bị mất.
const (
	// DeadLetter: kho từ chối bản ghi; bản gốc nằm ở topic lỗi.
	DeadLetter Reason = "dead_letter"
	// Expired: bản ghi đã qua expires_at của chính nó, nên kho xoá nó là đúng.
	Expired Reason = "expired"
	// NoRecord: Kafka không có bản ghi ở offset đó, ví dụ dấu kết giao dịch.
	NoRecord Reason = "no_record"
	// Lost: kho không có và Kafka đã xoá. Không lấy lại được từ đâu trong hệ này.
	Lost Reason = "lost"
)

// Reasons là mọi lý do, nặng nhất trước. Hai dòng chồng nhau thì offset chung tính cho lý do đứng trước.
var Reasons = []Reason{Lost, DeadLetter, Expired, NoRecord}

// absence là một nhóm offset vắng mặt cùng một lý do.
type absence struct {
	topicID   uuid.UUID
	partition int32
	why       Reason
}

// notes là những dải có lý do chờ được ghi, gom theo topic, partition và lý do.
type notes map[absence][]offsets.Range

// add ghi thêm các offset của set.
func (n notes) add(at absence, set offsets.Set) {
	if set.Len() > 0 {
		n[at] = append(n[at], set.Ranges()...)
	}
}

// mended là kết quả của phần xử lý chỗ thiếu trong một lượt.
type mended struct {
	refilled int64                 // số offset đã lấy lại được từ Kafka
	excused  int64                 // số offset vừa biết lý do, hay vừa biết là không kiểm được
	notes    notes                 // lý do chưa ghi vào PostgreSQL: ghi cùng giao dịch với mốc
	pending  map[int32]offsets.Set // chỗ thiếu chưa thử bù ở lượt này
	unread   bool                  // topic lỗi còn thư chưa đọc
}

// mend tìm lý do cho những chỗ thiếu của c, và đọc bù phần còn lại từ Kafka. c được cập nhật: xong hàm này,
// missing và gaps của nó là phần vẫn thiếu không lý do.
//
// Topic lỗi được đọc trước khi đọc bù, và đọc lại sau đó vì kho có thể vừa từ chối thứ được bù. Chưa đọc
// hết nó thì chưa kết luận gì và chưa đọc bù: chỗ thiếu có thể nằm trong thư chưa đọc. Nếu cứ đọc bù thì
// mỗi dòng kho từ chối lại sinh một thư mới, và một triệu dòng như vậy làm topic lỗi dài ra nhanh hơn tốc
// độ đọc nó.
func (r *Reconciler) mend(ctx context.Context, h *lease.Held, topicID uuid.UUID, parts []partition, c checks) (m mended, err error) {
	m.notes = notes{}
	budget := r.limits.letters
	// letters đọc tiếp topic lỗi trong phần budget còn lại; true khi đã đọc hết nó.
	letters := func() (bool, error) {
		n, drained, err := r.readLetters(ctx, h, topicID, c, &budget)
		if err != nil {
			return false, err
		}
		m.excused += n
		if n > 0 {
			if err := r.compare(ctx, topicID, c.short()); err != nil {
				return false, err
			}
		}
		if !drained {
			m.pending, m.unread = c.gaps(), true
		}
		return drained, nil
	}

	if drained, err := letters(); err != nil || !drained || c.missing() == 0 {
		return m, err
	}
	before := c.missing()
	found, pending, err := r.refill(ctx, h, topicID, parts, c.gaps())
	if err != nil {
		return mended{}, err
	}
	m.pending = pending
	var explained int64
	for id, f := range found {
		gone, unknown := c.forget(id, f.gone)
		explained += unknown
		for why, set := range map[Reason]offsets.Set{Lost: gone, Expired: f.expired, NoRecord: f.noRecord} {
			explained += c.excuse(id, set, why)
			m.notes.add(absence{topicID, id, why}, set)
		}
	}
	m.excused += explained
	if err := r.compare(ctx, topicID, c.short()); err != nil {
		return mended{}, err
	}
	m.refilled = max(0, before-explained-c.missing())
	if c.missing() > 0 {
		if _, err := letters(); err != nil {
			return mended{}, err
		}
	}
	return m, nil
}

// readLetters đọc tiếp topic lỗi từ chỗ lượt trước dừng, ghi mọi thư đọc được thành "thiếu có lý do" trong
// cùng giao dịch với chỗ dừng mới, rồi thôi đòi những offset đó ở c. Ghi cả thư chưa ai hỏi tới: chỗ dừng
// đi qua nó rồi thì không lượt nào đọc lại nữa.
//
// Trả số offset của c vừa có lý do. drained là đã đọc hết những thư có lúc bắt đầu; event-sink ghi thư
// trước khi chốt offset, nên thư của mọi offset đang xét đều nằm trong số đó. budget là số thư còn được đọc
// trong lượt, và bị trừ đi.
func (r *Reconciler) readLetters(ctx context.Context, h *lease.Held, topicID uuid.UUID, c checks, budget *int64) (excused int64, drained bool, err error) {
	kctx, cancel := context.WithTimeout(ctx, kafkaTimeout)
	defer cancel()
	b, err := r.cfg.Kafka.Bounds(kctx, r.cfg.DLQTopic, time.Time{})
	if err != nil {
		return 0, false, err
	}
	// Theo mã của chính topic lỗi: nó bị tạo lại thì đọc từ đầu, và chỗ dừng cũ không dùng cho topic mới.
	marks, err := readLetterMarks(ctx, r.cfg.DB, b.TopicID)
	if err != nil {
		return 0, false, err
	}
	ids := slices.Sorted(maps.Keys(b.End))
	from, unread := make([]int64, len(ids)), make([]int64, len(ids))
	for i, id := range ids {
		from[i] = max(b.Start[id], marks[id])
		unread[i] = max(0, b.End[id]-from[i])
	}
	got, left := share(*budget, unread)
	drained = sum(got) == sum(unread)
	if sum(got) == 0 {
		return 0, drained, nil
	}
	*budget = left

	var (
		dead    = notes{}
		readTo  = map[int32]int64{}
		skipped int
	)
	for i, id := range ids {
		if got[i] == 0 {
			continue
		}
		span := offsets.Range{From: from[i], To: from[i] + got[i]}
		readTo[id] = span.To
		for rec, err := range r.cfg.Kafka.ReadRange(ctx, kafkax.Slice{Topic: r.cfg.DLQTopic, TopicID: b.TopicID, Partition: id, Range: span}) {
			if _, trimmed := errors.AsType[*kafkax.Trimmed](err); trimmed {
				continue // thư Kafka vừa xoá: dòng của nó được đọc bù, và bị từ chối thì sinh thư mới
			}
			if err != nil {
				return 0, false, err
			}
			at, offset, ok := r.letter(rec.Value)
			if !ok {
				skipped++
				continue
			}
			dead[at] = offsets.Append(dead[at], offset)
		}
	}
	var counts map[Reason]int64
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		if counts, err = insertNotes(ctx, tx, dead); err != nil {
			return err
		}
		return saveLetterMarks(ctx, tx, b.TopicID, readTo)
	}); err != nil {
		return 0, false, err
	}
	r.count(counts)
	r.cfg.Log.InfoContext(ctx, "read dead letters", logging.KeyTopic, r.cfg.DLQTopic, logging.KeyCount, sum(got))
	if skipped > 0 {
		r.cfg.Log.WarnContext(ctx, "skipped dead letters that name no record of this installation", logging.KeyTopic, r.cfg.DLQTopic, logging.KeyCount, skipped)
	}
	for at, rs := range dead {
		if at.topicID == topicID {
			excused += c.excuse(at.partition, offsets.NewSet(rs...), DeadLetter)
		}
	}
	return excused, drained, nil
}

// letter đọc chỗ của bản ghi gốc trong một thư lỗi. ok = false khi thư không giải mã được, là của bản cài
// khác, hay không chỉ tới bản ghi nào: bỏ qua nó chứ không dừng, vì một thư hỏng không được chặn đối soát
// của mọi dòng khác. Dòng mà nó nói tới thì vẫn bị coi là thiếu, tức sai về phía báo thừa.
func (r *Reconciler) letter(value []byte) (at absence, offset int64, ok bool) {
	var l dlqv1.DeadLetter
	if proto.Unmarshal(value, &l) != nil || r.cfg.Gate.Check(l.GetInstallId()) != nil {
		return absence{}, 0, false
	}
	id, err := uuid.FromBytes(l.GetSourceTopicId())
	offset = l.GetSourceOffset()
	if err != nil || l.GetSourcePartition() < 0 || offset < 0 || offset == math.MaxInt64 {
		return absence{}, 0, false
	}
	return absence{id, l.GetSourcePartition(), DeadLetter}, offset, true
}

// expired báo một bản ghi events.norm đã quá hạn giữ của chính nó. Không đọc được, hay không có hạn, thì
// false: người ghi kho sẽ từ chối nó và đưa vào topic lỗi, như mọi bản ghi hỏng.
func expired(value []byte, now time.Time) bool {
	var ev eventv1.NormalizedEvent
	if proto.Unmarshal(value, &ev) != nil {
		return false
	}
	at := ev.GetExpiresAt()
	return at.IsValid() && !at.AsTime().After(now)
}

// count cộng những offset vừa ghi lý do vào số đo.
func (r *Reconciler) count(added map[Reason]int64) {
	for why, n := range added {
		r.excused.WithLabelValues(string(why)).Add(float64(n))
	}
}

// Loss là một dải mất hẳn mà người quản trị chưa xác nhận đã xem.
type Loss struct {
	TopicID uuid.UUID // topic bị tạo lại thì khác mã của topic đang dùng, và offset này là của topic cũ
	Gap
}

// Losses là phần mất hẳn chưa ai xác nhận, của mọi topic từng được đối soát.
type Losses struct {
	Events int64  // tổng số sự kiện
	Ranges int64  // tổng số dải
	First  []Loss // tối đa shownGaps dải, ghi nhận trước đứng trước
}

// lost dựng sự cố cho phần mất hẳn chưa ai xác nhận; ok = false khi không có. Nó đứng yên qua mọi lượt tới
// khi có người gõ `siemctl reconcile ack`: đây là chỗ duy nhất dữ liệu đã trả 200 không còn ở đâu nữa, nên
// không được tự biến mất khỏi mắt người vận hành.
func (r *Reconciler) lost(ctx context.Context) (p lease.Problem, ok bool, err error) {
	l, err := Unacked(ctx, r.cfg.DB)
	if err != nil || l.Events == 0 {
		return lease.Problem{}, false, err
	}
	return lease.Problem{
		Key: "reconcile-lost", Urgent: true,
		Text: fmt.Sprintf("mất hẳn %d sự kiện của %s: kho không có và Kafka đã xoá, chỗ đầu tiên là partition %d offset %s; xem rồi thì gõ siemctl reconcile ack",
			l.Events, r.cfg.Topic, l.First[0].Partition, l.First[0].Range),
	}, true, nil
}
