package alert

import (
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/ids"
)

// Thời gian nguội (ADR-0034, ADR-0036 mục 2, LLD 09 mục 3.6): trong một khoảng sau cảnh báo, lần khớp cùng luật cùng
// thực thể nhập vào cảnh báo đó thay vì đẻ cái mới. Tệp này là phần quyết định, viết thuần để jobs chạy nó hai lần
// (trước giao dịch để biết phải đếm lại đâu, trong giao dịch để ghi) và thử trên dữ liệu cũ chạy đúng nó.

// Candidate là một cảnh báo đã có (hay sắp có) mà một lần khớp có thể nhập vào.
type Candidate struct {
	ID string
	// Hash là ids.EntityHash của thực thể gốc; toàn 0 là dòng tạo trước khi có cột này, khi đó so Fields và Values.
	Hash           [32]byte
	Fields, Values []string // bản đã lưu, đã làm sạch và có thể đã cắt
	WindowStart    time.Time
	WindowEnd      time.Time
	QuietUntil     time.Time // chốt lúc tạo, không bao giờ dài thêm
	// FirstEventTime sớm hơn WindowStart khi một cửa sổ sớm hơn đã nhập vào: quãng đếm lại phải bắt đầu từ đó.
	FirstEventTime time.Time
	LastEventTime  time.Time
	Sources        []string
	// ClosedAt zero là chưa đóng; khi đã đóng, Verdict là kết luận và ClosedSources là các nguồn cảnh báo có lúc đóng.
	ClosedAt      time.Time
	Verdict       Verdict
	ClosedSources []string
}

// releases báo c, đã đóng, không còn được nhận f mà f phải thành cảnh báo mới (ADR-0047 quy tắc 1 và 3). Chỉ cửa sổ
// bắt đầu từ lúc đóng trở đi mới bị xét: cửa sổ bắt đầu trước đó phần lớn là chuyện người đóng đã xem, nên luôn nhập.
// Đóng "đúng là tấn công" thì hết nguội; đóng "báo nhầm" hay "vô hại" thì chỉ im với những nguồn đã có lúc đóng.
func (c Candidate) releases(f Firing) bool {
	if c.ClosedAt.IsZero() || f.WindowStart.Before(c.ClosedAt) {
		return false
	}
	return c.Verdict == TruePositive ||
		slices.ContainsFunc(f.SourceIDs, func(s string) bool { return !slices.Contains(c.ClosedSources, s) })
}

// Span là quãng phải đếm lại của một cảnh báo phủ hơn một cửa sổ: cộng số của các cửa sổ thì đếm trùng khi chúng gối
// nhau (INV-11).
type Span struct {
	AlertID  string
	Entity   []ids.EntityField
	From, To time.Time // [From, To)
	Firings  []int     // chỉ số của những lần khớp cùng vào cảnh báo này
	// Only khác nil là chỉ đếm sự kiện của các nguồn này. Đặt cho cảnh báo đã đóng: sự kiện của nguồn khác trong quãng
	// đó thuộc về cảnh báo mới đã thay nó (ADR-0047 quy tắc 3), đếm vào đây là giấu cảnh báo cũ khỏi người chỉ xem nguồn
	// cũ và đếm hai lần.
	Only []string
}

// SortByWindow sắp firings theo đầu cửa sổ tăng dần, cùng đầu thì theo giá trị thực thể. Record và Spans phải thấy cùng
// một thứ tự: cửa sổ sớm tạo cảnh báo, cửa sổ sau gộp vào nó.
func SortByWindow(firings []Firing) {
	slices.SortStableFunc(firings, func(a, b Firing) int {
		if c := a.WindowStart.Compare(b.WindowStart); c != 0 {
			return c
		}
		return slices.CompareFunc(a.Entity, b.Entity, func(x, y ids.EntityField) int { return strings.Compare(x.Value, y.Value) })
	})
}

// cooldown là thời gian nguội áp cho f: 0 khi mọi giá trị thực thể đều rỗng, vì mười máy cùng thiếu một trường không
// phải là một thực thể và máy đầu không được làm chín máy kia im (ADR-0036 mục 2).
func (f Firing) cooldown() time.Duration {
	if !slices.ContainsFunc(f.Entity, func(e ids.EntityField) bool { return e.Value != "" }) {
		return 0
	}
	return f.Cooldown
}

// NewCandidate là cảnh báo mã id mà f sẽ tạo ra.
func NewCandidate(id string, f Firing) Candidate {
	fields, values, _ := storedEntity(f.Entity)
	return Candidate{
		ID: id, Hash: ids.EntityHash(f.Entity), Fields: fields, Values: values,
		WindowStart: f.WindowStart, WindowEnd: f.WindowEnd, QuietUntil: f.WindowEnd.Add(f.cooldown()),
		FirstEventTime: f.FirstEventTime, LastEventTime: f.LastEventTime, Sources: f.SourceIDs,
	}
}

// Decide trả chỉ số của cảnh báo trong candidates mà f nhập vào, hay -1 khi f phải thành cảnh báo mới. own là mã mà
// riêng cửa sổ của f sẽ mang; candidates là cảnh báo của cùng luật, xếp theo (đầu cửa sổ, mã).
//
// Mã của chính cửa sổ thắng trước, để chạy lại một cửa sổ luôn về đúng cảnh báo cũ (INV-05). Sau đó là cảnh báo sớm nhất
// cùng thực thể mà [đầu cảnh báo, hết nguội) giao với [đầu f, cuối f + nguội) và chưa bị người đóng nó nhả ra
// (releases). Phải nhìn cả hai phía: log tới muộn mở ra một cửa sổ sớm hơn cảnh báo đã có, và một đợt tấn công không
// được thành hai.
func Decide(f Firing, own string, candidates []Candidate) int {
	if i := slices.IndexFunc(candidates, func(c Candidate) bool { return c.ID == own }); i >= 0 {
		return i
	}
	hash := ids.EntityHash(f.Entity)
	fields, values, _ := storedEntity(f.Entity)
	until := f.WindowEnd.Add(f.cooldown())
	return slices.IndexFunc(candidates, func(c Candidate) bool {
		same := c.Hash == hash
		if c.Hash == [32]byte{} {
			same = slices.Equal(c.Fields, fields) && slices.Equal(c.Values, values)
		}
		return same && c.WindowStart.Before(until) && c.QuietUntil.After(f.WindowStart) && !c.releases(f)
	})
}

// Spans trả những quãng phải đếm lại khi ghi firings (đã xếp bằng SortByWindow) lên trên các cảnh báo candidates của cùng
// luật. Nó diễn lại đúng việc Record sẽ làm, kể cả việc lần khớp trước tạo ra cảnh báo cho lần sau. Cảnh báo chỉ phủ đúng
// một cửa sổ không có mặt: số của cửa sổ đó đã đúng.
func Spans(install uuid.UUID, firings []Firing, candidates []Candidate) []Span {
	all := slices.Clone(candidates)
	var spans []Span
	at := map[string]int{} // mã cảnh báo → chỉ số trong spans
	for i, f := range firings {
		own := ids.NewAlertID(install, f.RuleID, f.Entity, f.WindowStart).String()
		j := Decide(f, own, all)
		if j < 0 {
			all = append(all, NewCandidate(own, f))
			j = len(all) - 1
		}
		c := all[j]
		k, ok := at[c.ID]
		if !ok {
			// To không tính đầu cuối, nên sự kiện cuối đã biết phải nằm trước nó một mili giây.
			to := c.WindowEnd
			if last := c.LastEventTime.Add(time.Millisecond); last.After(to) {
				to = last
			}
			// Sự kiện đầu đã biết có thể thuộc một cửa sổ sớm hơn đã nhập; đếm từ cửa sổ tạo cảnh báo là bỏ sót nó.
			from := c.WindowStart
			if !c.FirstEventTime.IsZero() && c.FirstEventTime.Before(from) {
				from = c.FirstEventTime
			}
			k = len(spans)
			at[c.ID], spans = k, append(spans, Span{AlertID: c.ID, Entity: f.Entity, From: from, To: to})
		}
		s := &spans[k]
		s.Firings = append(s.Firings, i)
		if f.WindowStart.Before(s.From) {
			s.From = f.WindowStart
		}
		if f.WindowEnd.After(s.To) {
			s.To = f.WindowEnd
		}
	}
	for _, c := range all {
		if i, ok := at[c.ID]; ok && !c.ClosedAt.IsZero() {
			only := slices.Clone(c.Sources)
			for _, j := range spans[i].Firings {
				only = append(only, firings[j].SourceIDs...)
			}
			slices.Sort(only)
			spans[i].Only = slices.Compact(only)
		}
	}
	return slices.DeleteFunc(spans, func(s Span) bool {
		return !slices.ContainsFunc(s.Firings, func(i int) bool {
			return !s.From.Equal(firings[i].WindowStart) || !s.To.Equal(firings[i].WindowEnd)
		})
	})
}
