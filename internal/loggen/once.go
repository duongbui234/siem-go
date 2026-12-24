package loggen

import (
	"context"
	"math/rand/v2"
	"slices"
	"time"
)

// Once phát đúng một kịch bản bắt đầu ở start vào out rồi đóng out. Nó là bên sinh thay cho
// Generator.Run khi người chạy muốn một đợt tấn công biết trước (cờ -scenario-once).
//
// Khác Run, Once không chờ tới giờ của từng bản ghi và không thêm traffic nền: mọi bản ghi đi
// ngay, giờ ghi trong log là start cộng độ lệch của kịch bản. Vì không phụ thuộc đồng hồ, cùng
// (sc, start, seed) luôn cho đúng một chuỗi bản ghi.
//
// Once chặn khi bên nhận chậm và trả về khi ctx bị huỷ. Chỉ gọi một lần cho mỗi kênh.
func Once(ctx context.Context, sc Scenario, start time.Time, seed uint64, out chan<- Record) {
	defer close(out)
	recs := sc.Build(start, rand.New(rand.NewPCG(seed, 0))) // ssh-bruteforce ⇒ 20 tới 41 bản ghi
	// Run cũng sắp ổn định theo giờ, nên thứ tự ở hai đường giống nhau.
	slices.SortStableFunc(recs, func(a, b Record) int { return a.Time.Compare(b.Time) })
	for _, r := range recs {
		if !send(ctx, out, r) {
			return
		}
	}
}
