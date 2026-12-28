package detect

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
)

// Trần một lần chạy (ADR-0034, LLD 09 mục 3.3): tối đa maxAlertsPerRun lần khớp. Quá thì giữ trước mỗi thực thể một lần,
// rồi mới lấp chỗ còn lại, để một máy ồn không che được máy im. Thứ tự ưu tiên tất định, nên chạy lại trên cùng dữ liệu
// giữ đúng tập cũ và không đẻ thêm cảnh báo (INV-05).

// keep giữ tối đa limit phần tử của items, đã xếp sẵn theo thứ tự ưu tiên: trước hết phần tử đứng đầu của mỗi thực thể
// (entity), rồi lấp chỗ còn lại theo cùng thứ tự. Trả phần giữ, vẫn theo thứ tự ưu tiên, và phần bỏ. Cắt nhiều đợt trong
// lúc thêm dần phần tử cho cùng kết quả với cắt một lần ở cuối: cái đã bị bỏ thì thêm đối thủ không làm nó được giữ.
func keep[T any](items []T, limit int, entity func(T) [32]byte) (kept, dropped []T) {
	if len(items) <= limit {
		return items, nil
	}
	chosen := make([]bool, len(items))
	seen := map[[32]byte]bool{}
	n := 0
	for i, item := range items {
		if e := entity(item); !seen[e] {
			seen[e] = true
			if n < limit {
				chosen[i], n = true, n+1
			}
		}
	}
	for i := range items {
		if n < limit && !chosen[i] {
			chosen[i], n = true, n+1
		}
	}
	for i, item := range items {
		if chosen[i] {
			kept = append(kept, item)
		} else {
			dropped = append(dropped, item)
		}
	}
	return kept, dropped
}

// trimmed nhớ những gì trần đã bỏ trong một lần chạy, để ghi khoảng hở.
type trimmed struct {
	windows map[time.Time]bool     // đầu các cửa sổ mất lần khớp
	lost    map[[32]byte]time.Time // thực thể mất lần khớp, kèm đầu một cửa sổ mất
	full    map[time.Time]bool     // đầu các cửa sổ mà riêng nó đã quá limit thực thể
}

// newTrimmed trả bộ nhớ rỗng cho một lần chạy.
func newTrimmed() *trimmed {
	return &trimmed{windows: map[time.Time]bool{}, lost: map[[32]byte]time.Time{}, full: map[time.Time]bool{}}
}

// drop ghi một lần khớp của thực thể entity trong cửa sổ start đã bị bỏ.
func (t *trimmed) drop(entity [32]byte, start time.Time) {
	t.windows[start], t.lost[entity] = true, start
}

// record đổi những gì đã bỏ thành khoảng hở trong res. Thực thể không còn lần khớp nào trong res (hay một cửa sổ có hơn
// limit thực thể, khi đó chắc chắn có cái bị sót) ghi lý do riêng, để việc canh mở sự cố "luật không phủ hết". Bỏ gì thì
// lần chạy là "một phần".
func (t *trimmed) record(r Rule, res *Result) {
	for _, f := range res.Firings {
		delete(t.lost, ids.EntityHash(f.Entity))
	}
	for _, m := range res.Matches {
		delete(t.lost, ids.EntityHash(m.Entity))
	}
	for _, start := range t.lost {
		t.full[start] = true
	}
	// gaps thêm một khoảng hở lý do reason cho mỗi cửa sổ, theo thứ tự thời gian.
	gaps := func(windows map[time.Time]bool, reason string) {
		starts := make([]time.Time, 0, len(windows))
		for start := range windows {
			starts = append(starts, start)
		}
		slices.SortFunc(starts, time.Time.Compare)
		for _, start := range starts {
			res.Limited = true
			res.Gaps = append(res.Gaps, Gap{RuleID: r.ID, Kind: gapEventWindow, Reason: reason, From: start, To: start.Add(r.Window)})
		}
	}
	gaps(t.windows, reasonTooManyResults)
	gaps(t.full, reasonTooManyEntities)
}

// largestFirst là thứ tự ưu tiên của luật có stats: nhóm đông trước, rồi cửa sổ mới trước, rồi giá trị thực thể.
func largestFirst(a, b alert.Firing) int {
	return cmp.Or(cmp.Compare(b.EventCount, a.EventCount), b.WindowStart.Compare(a.WindowStart), compareEntity(a.Entity, b.Entity))
}

// newestFirst là thứ tự ưu tiên cảnh báo của luật khớp từng sự kiện: sự kiện cuối mới trước.
func newestFirst(a, b alert.Firing) int {
	return cmp.Or(b.LastEventTime.Compare(a.LastEventTime), b.WindowStart.Compare(a.WindowStart), compareEntity(a.Entity, b.Entity))
}

// newestMatch là thứ tự ưu tiên tín hiệu của luật khớp từng sự kiện: đúng thứ tự kho đưa ra (mới trước, cùng giờ thì
// event_id lớn trước).
func newestMatch(a, b Signal) int {
	return cmp.Or(b.At.Compare(a.At), slices.Compare(b.Event[:], a.Event[:]))
}

// compareEntity so hai thực thể theo tên rồi giá trị của từng trường.
func compareEntity(a, b []ids.EntityField) int {
	return slices.CompareFunc(a, b, func(x, y ids.EntityField) int {
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Value, y.Value))
	})
}
