package match

import (
	"fmt"
	"hash/maphash"
	"log/slog"
	"math"
	"runtime/debug"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này ngắt riêng một luật hỏng và áp trần tín hiệu (LLD 12 mục 3.6, T-16, ADR-0034). Mọi luật tức thời chạy chung
// một goroutine, nên một luật panic hay chậm mà không tách ra là mọi luật cùng tắt hay cùng chậm. Trạng thái nằm trong
// bộ nhớ của từng matcher: khởi động lại thì thử lại, và ngắt lại nếu vẫn hỏng.

const (
	// sampleEvery: đo CPU của một luật trên 1 trong 64 lần thử. Đo mọi lần thì phép đo tốn hơn chính luật.
	sampleEvery = 64
	// slowSample là lần đo phải đo lại: một lần GC hay mất CPU không rơi vào cả hai lần, còn luật chậm thật thì có. Phép
	// khớp không có tác dụng phụ nên chạy hai lần được.
	slowSample = time.Millisecond
	// cpuBudget là thời gian ước lượng một luật được dùng cho log của một phút (5% một nhân). Tính theo phút của
	// received_at chứ không theo đồng hồ treo tường: đọc bù thì một phút thật xử lý nhiều phút log.
	cpuBudget = 3 * time.Second
	// quietReset: chạy yên ngần này thì bước lùi đếm lại từ đầu.
	quietReset = time.Hour
	// beatEvery là nhịp báo lại của một luật đang bị ngắt, để jobs không phải biết matcher nào còn sống.
	beatEvery = time.Minute
	// Trần tín hiệu mỗi luật mỗi phút received_at: softSignals cái đầu đi hết, sau đó chỉ nhận thực thể chưa thấy trong
	// phút đó, tới hardSignals. Phần bỏ được đếm và báo.
	softSignals = 1000
	hardSignals = 2000
	// keptMinutes là số phút log mỗi luật còn giữ bộ đếm: đọc nhiều partition lệch nhau vài phút vẫn đếm đúng.
	keptMinutes = 8
)

// retryAfter là lùi dần của một luật bị ngắt (ADR-0034); bước cuối lặp lại.
var retryAfter = [...]time.Duration{5 * time.Minute, 30 * time.Minute, 6 * time.Hour}

// entitySeed băm khoá thực thể của trần tín hiệu. Đổi theo mỗi tiến trình, nên người gửi log không chọn được hai thực thể
// trùng băm để một thực thể mới bị coi là đã thấy.
var entitySeed = maphash.MakeSeed()

// EvaluateFunc thử một luật trên một sự kiện đã viết thành row.
type EvaluateFunc func(r *Rule, row *query.Row) bool

// matchPlan là phép khớp thật: bộ lọc, where và eval của luật.
func matchPlan(r *Rule, row *query.Row) bool { return r.Plan.MatchRow(row) }

// breaker giữ trạng thái ngắt và bộ đếm trần của mọi luật trong tập đang dùng. Chỉ goroutine khớp dùng nó.
type breaker struct {
	install uuid.UUID
	now     func() time.Time
	eval    EvaluateFunc
	log     *slog.Logger
	m       *metrics

	set    *Set
	states []*ruleState          // theo Rule.index của set
	byID   map[string]*ruleState // cùng các trạng thái đó theo mã, để giữ qua lần đổi tập
	// received là giờ nhận của sự kiện đang xét; người gọi đặt trước khi khớp. Zero không bao giờ xảy ra: event-sink đòi
	// trường này.
	received time.Time
	queued   []*alertv1.RuleHealth // bản tin phát sinh ngoài nhịp, chờ reports lấy
}

// ruleState là trạng thái của một phiên bản luật.
type ruleState struct {
	rule    string
	version uint32
	evals   uint64 // số lần đã thử, để chọn lần đem đo
	reason  string // khác rỗng là đang bị ngắt, giá trị là contract.Reason*
	// from là đầu quãng không được xét của lần ngắt này; retryAt lúc thử lại; beatAt nhịp báo gần nhất; calmSince lúc
	// bật lại gần nhất; trips số lần đã ngắt trong chuỗi hiện tại.
	from, retryAt, beatAt, calmSince time.Time
	trips                            int
	minutes                          map[int64]*minute // theo phút Unix của received_at
}

// minute là bộ đếm của một luật cho log của một phút.
type minute struct {
	cpu     time.Duration // thời gian ước lượng đã dùng
	signals int
	seen    map[uint64]struct{} // thực thể đã có tín hiệu, nhiều nhất hardSignals
	dropped uint64
	// first là giờ nhận của tín hiệu bị bỏ đầu tiên, đứng yên vì nó là khoá của khoảng hở; last là giờ nhận muộn nhất.
	first, last time.Time
	// eventFrom, eventTo là giờ SỰ KIỆN sớm nhất và muộn nhất của những sự kiện đã bỏ (ADR-0055). Cảnh báo gộp theo giờ sự
	// kiện nên jobs cần quãng này, không phải giờ nhận, để đánh dấu "đếm thiếu". Chỉ hai mốc giờ mỗi phút mỗi luật: matcher
	// đang quá tải thì không được giữ thêm gì theo số thực thể.
	eventFrom, eventTo time.Time
	dirty              bool // có phần bỏ chưa báo
}

// newBreaker dựng bộ ngắt chưa có luật nào; use đặt tập.
func newBreaker(install uuid.UUID, now func() time.Time, eval EvaluateFunc, log *slog.Logger, m *metrics) *breaker {
	return &breaker{install: install, now: now, eval: eval, log: log, m: m, byID: map[string]*ruleState{}}
}

// use chuyển sang tập luật set ở ranh giới lô. Luật giữ nguyên phiên bản thì giữ trạng thái; phiên bản mới bắt đầu sạch,
// vì sửa luật là cách chữa. Luật đang bị ngắt mà bị thay hay gỡ thì báo "bật lại", để jobs đóng quãng của nó.
func (b *breaker) use(set *Set) {
	if set == b.set {
		return
	}
	now := b.now()
	byID := make(map[string]*ruleState, len(set.rules))
	states := make([]*ruleState, len(set.rules))
	for i, r := range set.rules {
		st := b.byID[r.ID]
		if st == nil || st.version != r.Version {
			st = &ruleState{rule: r.ID, version: r.Version}
		}
		byID[r.ID], states[i] = st, st
	}
	for id, old := range b.byID {
		if byID[id] == old {
			continue
		}
		if old.reason != "" {
			b.queued = append(b.queued, b.health(old, alertv1.RuleState_RULE_STATE_RESUMED, old.reason, old.from, now))
		}
		b.m.disabled.DeleteLabelValues(id)
	}
	b.set, b.states, b.byID = set, states, byID
}

// match thử luật r trên row, là EvaluateFunc mà Set gọi thay cho phép khớp trần. Luật đang bị ngắt không được thử. Panic
// hay vượt hạn mức CPU thì ngắt riêng luật này; các luật khác đi tiếp.
func (b *breaker) match(r *Rule, row *query.Row) bool {
	st := b.states[r.index]
	if st.reason != "" {
		return false
	}
	st.evals++
	if st.evals%sampleEvery != 1 {
		matched, crash := b.try(r, row)
		if crash != nil {
			b.trip(st, contract.ReasonMatcherPanic, crash)
		}
		return matched
	}
	start := b.now()
	matched, crash := b.try(r, row)
	took := b.now().Sub(start)
	if crash == nil && took > slowSample {
		start = b.now()
		_, crash = b.try(r, row)
		took = min(took, b.now().Sub(start))
	}
	if crash != nil {
		b.trip(st, contract.ReasonMatcherPanic, crash)
		return false
	}
	m := st.minute(b.received)
	m.cpu += took * sampleEvery
	if m.cpu > cpuBudget {
		b.trip(st, contract.ReasonMatcherCPU, nil)
	}
	return matched // lần này đã khớp xong, tín hiệu của nó vẫn đi
}

// crash là một panic đã chặn: kiểu của giá trị và stack. Không giữ giá trị, vì nó có thể là một mảnh nội dung log (T-17).
type crash struct {
	kind  string
	stack []byte
}

// try khớp một luật và chặn panic của riêng nó: chỗ recover thứ ba của dự án (quy-tac-code mục 3). defer không tốn đáng
// kể ở đường không panic.
func (b *breaker) try(r *Rule, row *query.Row) (matched bool, caught *crash) {
	defer func() {
		if p := recover(); p != nil {
			caught = &crash{kind: fmt.Sprintf("%T", p), stack: debug.Stack()}
		}
	}()
	return b.eval(r, row), nil
}

// trip ngắt luật của st vì reason và hẹn lúc thử lại. caught khác nil là ngắt vì panic.
func (b *breaker) trip(st *ruleState, reason string, caught *crash) {
	now := b.now()
	wait := retryAfter[min(st.trips, len(retryAfter)-1)]
	st.reason, st.retryAt, st.beatAt = reason, now.Add(wait), time.Time{} // beatAt zero: báo ngay
	st.from = now
	if b.received.Before(now) {
		st.from = b.received
	}
	st.trips++
	b.m.disabled.WithLabelValues(st.rule).Set(1)
	log := b.log.With(logging.KeyRule, st.rule, logging.KeyVersion, st.version, logging.KeyRetryIn, wait)
	if caught == nil {
		log.Error("realtime rule disabled: it used more than its CPU budget for one minute of logs")
		return
	}
	b.m.panics.WithLabelValues(stageMatch).Inc()
	log.Error("realtime rule panicked and is disabled", logging.KeyPanicType, caught.kind, logging.KeyStack, string(caught.stack))
}

// admit áp trần tín hiệu cho một lần khớp của r: true là tín hiệu được đi. Lần bị bỏ được đếm vào phút của nó, và giờ
// sự kiện của nó (row.Time) được gộp vào quãng mà bản tin "bị cắt" mang đi. row phải đến từ EventRow.
func (b *breaker) admit(r *Rule, row *query.Row) bool {
	m := b.states[r.index].minute(b.received)
	key := entityKey(r.Entity, row)
	_, seen := m.seen[key]
	if m.signals < softSignals || (!seen && m.signals < hardSignals) {
		if m.seen == nil {
			m.seen = map[uint64]struct{}{}
		}
		m.signals++
		m.seen[key] = struct{}{}
		return true
	}
	if m.dropped == 0 {
		m.first = b.received
		m.eventFrom, m.eventTo = row.Time, row.Time
	}
	m.dropped++
	if b.received.After(m.last) {
		m.last = b.received
	}
	if row.Time.Before(m.eventFrom) {
		m.eventFrom = row.Time
	}
	if row.Time.After(m.eventTo) {
		m.eventTo = row.Time
	}
	m.dirty = true
	b.m.dropped.WithLabelValues(r.ID).Inc()
	return false
}

// entityKey băm giá trị các trường thực thể của sự kiện. Không có giá trị nào thì mỗi sự kiện là một thực thể, như cách
// jobs gom cảnh báo (ADR-0036 mục 2).
func entityKey(fields []query.Field, row *query.Row) uint64 {
	var h maphash.Hash
	h.SetSeed(entitySeed)
	empty := true
	for _, f := range fields {
		empty = empty && row.Values[f] == ""
		_, _ = h.WriteString(row.Values[f]) // maphash không bao giờ trả lỗi
		_ = h.WriteByte(0)
	}
	if empty {
		h.Reset()
		_, _ = h.WriteString(row.Values[query.FieldEventID])
	}
	return h.Sum64()
}

// minute trả bộ đếm của phút chứa at, tạo nếu chưa có. Giữ nhiều nhất keptMinutes: phút cũ nhất bị quên.
func (st *ruleState) minute(at time.Time) *minute {
	key := at.Unix() / 60
	if m, ok := st.minutes[key]; ok {
		return m
	}
	if st.minutes == nil {
		st.minutes = map[int64]*minute{}
	}
	if len(st.minutes) >= keptMinutes {
		oldest := int64(math.MaxInt64)
		for k := range st.minutes {
			oldest = min(oldest, k)
		}
		delete(st.minutes, oldest)
	}
	m := &minute{}
	st.minutes[key] = m
	return m
}

// reports làm phần việc theo nhịp và trả các bản tin phải ghi: bật lại luật tới hạn thử, nhịp của luật còn bị ngắt, phần
// vừa bị bỏ vì trần. Gọi ở mỗi vòng, kể cả khi không có sự kiện. Bản tin trả ra là việc của người gọi phải ghi cho bền;
// bỏ nó lúc tắt không sao vì trạng thái cũng mất theo tiến trình.
func (b *breaker) reports() []*alertv1.RuleHealth {
	now := b.now()
	out := b.queued
	b.queued = nil
	for _, st := range b.states {
		switch {
		case st.reason != "" && !now.Before(st.retryAt):
			out = append(out, b.health(st, alertv1.RuleState_RULE_STATE_RESUMED, st.reason, st.from, now))
			b.log.Info("realtime rule enabled again", logging.KeyRule, st.rule, logging.KeyVersion, st.version)
			st.reason, st.calmSince = "", now
			// Không xoá CPU đã đếm thì một phút log đang đọc dở làm luật bị ngắt lại ngay.
			for _, m := range st.minutes {
				m.cpu = 0
			}
			b.m.disabled.WithLabelValues(st.rule).Set(0)
		case st.reason != "" && now.Sub(st.beatAt) >= beatEvery:
			h := b.health(st, alertv1.RuleState_RULE_STATE_DISABLED, st.reason, st.from, now)
			h.RetryAt = timestamppb.New(st.retryAt)
			out = append(out, h)
			st.beatAt = now
		case st.reason == "" && st.trips > 0 && now.Sub(st.calmSince) >= quietReset:
			st.trips = 0
		}
		for _, m := range st.minutes {
			if !m.dirty {
				continue
			}
			h := b.health(st, alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit, m.first, m.last)
			h.Dropped = m.dropped
			h.EventFrom, h.EventTo = timestamppb.New(m.eventFrom), timestamppb.New(m.eventTo)
			out = append(out, h)
			m.dirty = false
		}
	}
	return out
}

// lost trả bản tin "mất dữ liệu" cho mọi luật đang dùng: đoạn [from, to] của events.norm bị Kafka xoá trước khi đọc.
func (b *breaker) lost(from, to time.Time) []*alertv1.RuleHealth {
	out := make([]*alertv1.RuleHealth, 0, len(b.states))
	for _, st := range b.states {
		out = append(out, b.health(st, alertv1.RuleState_RULE_STATE_LOST, contract.ReasonEventsLost, from, to))
	}
	return out
}

// health dựng một bản tin. Khoảng hở trong bảng không nhận khoảng rỗng: from zero (không biết đầu) lùi một mili giây trước
// to, còn to không sau from thì dời to. Không dời from khi nó đã biết, vì nó là khoá của khoảng hở.
func (b *breaker) health(st *ruleState, state alertv1.RuleState, reason string, from, to time.Time) *alertv1.RuleHealth {
	if from.IsZero() {
		from = to.Add(-time.Millisecond)
	}
	if !to.After(from) {
		to = from.Add(time.Millisecond)
	}
	return &alertv1.RuleHealth{
		InstallId: b.install[:], RuleId: st.rule, RuleVersion: st.version, State: state, Reason: reason,
		From: timestamppb.New(from), To: timestamppb.New(to),
	}
}
