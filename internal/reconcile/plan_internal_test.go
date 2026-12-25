package reconcile

import (
	"math/rand/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Kế hoạch của một lượt là hàm thuần, nên thử thẳng nó: dựng được đúng cảnh vượt trần bằng vài con số nhỏ
// thay vì 300 triệu dòng.

// at dựng một partition từ bốn mốc.
func at(id int32, from, verified, to int64, sweepTo *int64) partition {
	return partition{id: id, verified: verified, sweepTo: sweepTo, from: from, to: to}
}

// rng viết gọn một dải.
func rng(from, to int64) offsets.Range { return offsets.Range{From: from, To: to} }

// TestPlan: mỗi ca một nhánh của thứ tự ưu tiên khi trần là 100 offset, trong đó 60 cho phần đã kiểm mới
// nhất.
func TestPlan(t *testing.T) {
	t.Parallel()
	lim := limits{perRun: 100, recent: 60}
	for _, c := range []struct {
		name   string
		parts  []partition
		want   map[int32]work
		behind bool
		rounds int64
	}{
		{
			"vừa trần: kiểm hết",
			[]partition{at(0, 0, 40, 50, nil), at(1, 10, 50, 60, nil)},
			map[int32]work{0: {tail: rng(0, 50)}, 1: {tail: rng(10, 60)}},
			false, 0,
		},
		{"không có gì mới, không có gì cũ", []partition{at(0, 7, 7, 7, nil)}, map[int32]work{0: {tail: rng(7, 7)}}, false, 0},
		{
			"chỉ phần mới đã quá trần: phần cũ chờ",
			[]partition{at(0, 0, 500, 900, nil)},
			map[int32]work{0: {tail: rng(500, 600)}},
			true, 0,
		},
		{
			"mới 10, cũ 1.000: 60 gần nhất, rồi 30 từ đầu",
			[]partition{at(0, 0, 1000, 1010, nil)},
			map[int32]work{0: {tail: rng(940, 1010), slice: rng(0, 30), sweepTo: new(int64(30)), swept: true}},
			false, 32,
		},
		{
			"quay tiếp từ chỗ dừng",
			[]partition{at(0, 0, 1000, 1010, new(int64(300)))},
			map[int32]work{0: {tail: rng(940, 1010), slice: rng(300, 330), sweepTo: new(int64(330)), swept: true}},
			false, 32,
		},
		{
			"chạm phần mới nhất thì lượt sau quay lại từ đầu",
			[]partition{at(0, 0, 1000, 1010, new(int64(920)))},
			map[int32]work{0: {tail: rng(940, 1010), slice: rng(920, 940), swept: true}},
			false, 32,
		},
		{
			"chỗ dừng đã trượt ra ngoài 6 ngày",
			[]partition{at(0, 500, 1000, 1010, new(int64(300)))},
			map[int32]work{0: {tail: rng(940, 1010), slice: rng(500, 530), sweepTo: new(int64(530)), swept: true}},
			false, 15,
		},
		{
			"partition dồn việc không bỏ đói partition khác",
			[]partition{at(0, 0, 0, 1000, nil), at(1, 0, 0, 20, nil)},
			map[int32]work{0: {tail: rng(0, 80)}, 1: {tail: rng(0, 20)}},
			true, 0,
		},
	} {
		got, behind, rounds := plan(c.parts, lim)
		if diff := cmp.Diff(c.want, got, cmp.AllowUnexported(work{})); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", c.name, diff)
		}
		if behind != c.behind || rounds != c.rounds {
			t.Errorf("%s: behind, rounds = %v, %d; muốn %v, %d", c.name, behind, rounds, c.behind, c.rounds)
		}
	}
}

// TestPlan_CoversEverything: chạy nhiều lượt trên các cảnh ngẫu nhiên. Không lượt nào vượt trần, hai phần
// của một lượt không đếm trùng, mốc đi tới đích, và từ lúc hết việc dồn thì trong số lượt mà rounds hứa
// (thêm một, vì có thể đang quay dở vòng) mọi offset đều được đếm lại.
func TestPlan_CoversEverything(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: cảnh thử lặp lại được
	for scene := range 300 {
		lim := limits{perRun: 40 + random.Int64N(200)}
		lim.recent = lim.perRun * 2 / 3
		parts := make([]partition, 1+random.IntN(5))
		for i := range parts {
			from := random.Int64N(50)
			verified := from + random.Int64N(400)
			parts[i] = at(int32(i), from, verified, verified+random.Int64N(100), nil) //nolint:gosec // G115: tối đa 5 partition
		}
		seen := make([][]offsets.Range, len(parts))
		// step chạy một lượt, kiểm nó, rồi dời mốc như một lượt đủ sẽ dời.
		step := func() (behind bool, rounds int64) {
			todo, behind, rounds := plan(parts, lim)
			var total int64
			for i := range parts {
				p, w := &parts[i], todo[parts[i].id]
				total += w.tail.Len() + w.slice.Len()
				if w.slice.Len() > 0 && w.slice.To > w.tail.From {
					t.Fatalf("cảnh %d: lát %v chồng lên %v", scene, w.slice, w.tail)
				}
				if w.tail.From > p.verified || w.tail.To < p.verified {
					t.Fatalf("cảnh %d: %v không chạm mốc %d", scene, w.tail, p.verified)
				}
				seen[i] = append(seen[i], w.tail, w.slice)
				p.verified = w.tail.To
				if w.swept {
					p.sweepTo = w.sweepTo
				}
			}
			if total > lim.perRun {
				t.Fatalf("cảnh %d: một lượt đếm %d, trần %d", scene, total, lim.perRun)
			}
			return behind, rounds
		}
		runs := 0
		for behind := true; behind; runs++ {
			if behind, _ = step(); runs > 100 {
				t.Fatalf("cảnh %d: 100 lượt mà phần mới chưa kiểm hết: %+v", scene, parts)
			}
		}
		clear(seen)
		_, rounds := step()
		for range rounds {
			step()
		}
		for i, p := range parts {
			whole := rng(p.from, p.to)
			if got := offsets.NewSet(seen[i]...).Within(whole).Len(); p.verified != p.to || got != whole.Len() {
				t.Fatalf("cảnh %d, partition %d: mốc %d, sau %d lượt mới đếm lại %d trên %v", scene, i, p.verified, rounds+1, got, whole)
			}
		}
	}
}
