package reconcile

import (
	"cmp"
	"slices"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Trần của một lượt (LLD 05 mục 5). Là trường của Reconciler chứ không dùng thẳng, để bài thử đi hết các
// nhánh mà không cần 300 triệu dòng.
type limits struct {
	perRun  int64 // offset đếm trong một lượt, mọi partition cộng lại
	recent  int64 // khi vượt perRun: phần đã kiểm được đếm lại trước, tính từ mới nhất
	excused int   // dải có lý do của một partition mà một lượt đọc lên, và dải hết hạn mà nó thêm vào
	refill  int64 // offset đọc bù trong một lượt, mọi partition cộng lại
	letters int64 // thư của topic lỗi đọc trong một lượt
}

var defaultLimits = limits{perRun: 300_000_000, recent: 200_000_000, excused: 10_000, refill: 5_000_000, letters: 100_000}

// partition là những gì một lượt biết về một partition trước khi đếm.
type partition struct {
	id int32
	mark
	from int64         // đầu của phần phải kiểm
	to   int64         // cuối của phần phải kiểm: dưới số này event-sink đã ghi xong
	kept offsets.Range // phần Kafka đang giữ, tức phần đọc bù được
}

// work là phần của một partition được kiểm trong lượt này. tail luôn chạm verified: nó gồm phần chưa kiểm
// lần nào, nối liền phía sau phần cũ được kiểm lại. slice là lát quay vòng của phần cũ hơn nữa, chỉ có
// khi một lượt không đếm hết được.
type work struct {
	tail, slice offsets.Range
	sweepTo     *int64 // chỗ quay vòng dừng sau lượt này; nil là quay lại từ đầu
	swept       bool   // lượt này có quay vòng, nên phải ghi sweepTo
}

// plan chia việc của một lượt cho các partition. Tổng không vượt perRun; hết hạn mức thì theo thứ tự:
// phần chưa kiểm lần nào, rồi phần đã kiểm mới nhất, rồi một lát của phần còn lại. Phần mới đứng trước vì
// verified_to không đi tiếp thì bản lưu không xuất được. behind nói còn phần chưa kiểm phải để lượt sau.
//
// rounds là số lượt để quay hết một vòng; 0 khi lượt này đếm hết mọi thứ. Hàm thuần.
func plan(ps []partition, lim limits) (out map[int32]work, behind bool, rounds int64) {
	fresh, old := make([]int64, len(ps)), make([]int64, len(ps))
	for i, p := range ps {
		fresh[i], old[i] = p.to-p.verified, p.verified-p.from
	}
	freshGot, left := share(lim.perRun, fresh)
	budget := left // đủ cho mọi thứ thì không có gì phải quay vòng
	if sum(old) > left {
		budget = min(left, lim.recent)
	}
	recentGot, unused := share(budget, old)
	left -= budget - unused

	rest := make([]int64, len(ps))
	for i := range ps {
		rest[i] = old[i] - recentGot[i]
	}
	sliceGot, _ := share(left, rest)
	out = make(map[int32]work, len(ps))
	for i, p := range ps {
		w := work{tail: offsets.Range{From: p.verified - recentGot[i], To: p.verified + freshGot[i]}}
		behind = behind || freshGot[i] < fresh[i]
		if rest[i] > 0 && sliceGot[i] > 0 {
			start := p.from
			if p.sweepTo != nil && *p.sweepTo > p.from && *p.sweepTo < w.tail.From {
				start = *p.sweepTo
			}
			end := min(start+sliceGot[i], w.tail.From)
			w.slice, w.swept = offsets.Range{From: start, To: end}, true
			if end < w.tail.From {
				w.sweepTo = new(end)
			}
			rounds = max(rounds, (rest[i]+sliceGot[i]-1)/sliceGot[i])
		}
		out[p.id] = w
	}
	return out, behind, rounds
}

// share chia budget cho các bên theo nhu cầu: ai cần ít được đủ, phần dư dồn cho ai cần nhiều. Nhờ vậy
// một partition dồn việc không làm partition khác bị bỏ đói, mà hạn mức cũng không bị bỏ phí. Trả phần
// mỗi bên nhận, và phần không ai cần.
func share(budget int64, want []int64) (got []int64, left int64) {
	order := make([]int, len(want))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(want[a], want[b]) })
	got = make([]int64, len(want))
	for n, i := range order {
		got[i] = min(want[i], budget/int64(len(order)-n))
		budget -= got[i]
	}
	return got, budget
}

// sum cộng các số.
func sum(ns []int64) int64 {
	var total int64
	for _, n := range ns {
		total += n
	}
	return total
}
