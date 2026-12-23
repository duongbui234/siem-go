package loggen

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"
)

// Config cấu hình Generator.
type Config struct {
	Rate float64 // số bản ghi NỀN mỗi giây (EPS)

	Sources []WeightedSource

	// Scenarios: các kịch bản tấn công. ScenarioEvery là khoảng cách TRUNG BÌNH
	// giữa hai lần tấn công (dao động ±50% cho tự nhiên). 0 = tắt.
	Scenarios     []Scenario
	ScenarioEvery time.Duration

	Seed uint64 // cùng seed ⇒ cùng chuỗi bản ghi
}

// tick là chu kỳ phát. Thay vì hẹn giờ cho TỪNG bản ghi (100k EPS = 100k
// timer/giây, quá tốn), cứ 10ms ta tính "đã nợ" bao nhiêu bản ghi rồi phát
// một mẻ. Đây là ý tưởng của token bucket, thuật toán giới hạn tốc độ kinh điển.
const tick = 10 * time.Millisecond

// maxCatchUp chặn trần lượng bù. Nếu tiến trình bị treo 30 giây (máy ngủ,
// debugger dừng), không dồn 30 giây bản ghi ra trong một lần.
const maxCatchUp = time.Second

// Generator sinh bản ghi theo Config. Tạo bằng New.
type Generator struct {
	cfg         Config
	totalWeight int
}

// New kiểm tra cấu hình rồi tạo Generator.
//
// Go không có constructor. Quy ước là hàm New/NewXxx trả về con trỏ và error.
// Trả CON TRỎ (*Generator) để mọi nơi dùng chung một đối tượng, không sao chép.
func New(cfg Config) (*Generator, error) {
	if cfg.Rate <= 0 {
		return nil, fmt.Errorf("loggen: rate must be > 0, got %v", cfg.Rate)
	}
	if len(cfg.Sources) == 0 {
		return nil, errors.New("loggen: at least one source is required")
	}
	total := 0
	for _, s := range cfg.Sources {
		if s.Weight <= 0 {
			return nil, fmt.Errorf("loggen: weight of source %s must be > 0", s.Source.Kind())
		}
		total += s.Weight
	}
	if cfg.ScenarioEvery < 0 {
		return nil, errors.New("loggen: ScenarioEvery must not be negative")
	}
	if cfg.ScenarioEvery > 0 && len(cfg.Scenarios) == 0 {
		return nil, errors.New("loggen: ScenarioEvery is set but no scenario is enabled")
	}
	return &Generator{cfg: cfg, totalWeight: total}, nil
}

// Run phát bản ghi vào `out` cho tới khi ctx bị huỷ, rồi ĐÓNG `out`. Người gọi chạy nó trong một
// goroutine riêng và đọc `out` ở goroutine khác.
//
// ── Ba khái niệm đồng thời của Go dùng ở đây ──
//
// GOROUTINE (`go f()`): một luồng chạy nhẹ do runtime Go quản lý, chỉ tốn vài KB, chạy hàng trăm
// nghìn cái cũng được. Khác Node: Node chỉ có MỘT luồng chạy JS và dùng event loop; Go chạy THẬT SỰ
// song song trên mọi nhân CPU.
//
// CHANNEL (`chan Record`): ống truyền dữ liệu an toàn giữa các goroutine.
// `out <- r` gửi, `r := <-out` nhận. Gửi vào channel đầy (hoặc không có bộ
// đệm) sẽ CHẶN cho tới khi có người nhận. Chính sự chặn này tạo ra BACKPRESSURE:
// bên ghi chậm thì bên sinh tự chậm theo, không phình bộ nhớ. Nhớ khái niệm này,
// nó là xương sống của mọi pipeline log.
// `chan<- Record` là channel CHỈ GỬI: Run không thể nhận nhầm từ out.
//
// CONTEXT (`context.Context`): tín hiệu huỷ truyền xuống mọi goroutine, giống
// AbortSignal trong JS. Khi người dùng bấm Ctrl+C, main huỷ ctx ⇒ ctx.Done()
// đóng ⇒ mọi goroutine đang chờ thấy và thoát.
//
// Quy ước của Go: BÊN GỬI ĐÓNG channel, bên nhận không đóng. Run là bên gửi
// nên Run đóng `out` khi nó trả về.
func (g *Generator) Run(ctx context.Context, out chan<- Record) {
	// defer: chạy khi hàm return, giống `finally`. Nhiều defer chạy theo thứ tự
	// ngược (LIFO).
	defer close(out)

	// PCG là bộ sinh số giả ngẫu nhiên; hai tham số là seed. Rng chỉ goroutine này dùng, nên
	// không cần khoá, và cùng Seed thì ra cùng chuỗi bản ghi.
	rng := rand.New(rand.NewPCG(g.cfg.Seed, 0))

	ticker := time.NewTicker(tick)
	defer ticker.Stop() // không Stop thì ticker có thể giữ tài nguyên

	last := time.Now()
	var owed float64     // số bản ghi "đang nợ", có phần lẻ
	var pending []Record // bản ghi kịch bản chờ tới giờ phát, sắp theo Time

	var nextScenario time.Time // zero value = "chưa hẹn"
	if g.cfg.ScenarioEvery > 0 {
		nextScenario = last.Add(jitter(g.cfg.ScenarioEvery, rng))
	}

	for {
		// select chờ NHIỀU channel cùng lúc, cái nào sẵn sàng trước thì chạy
		// nhánh đó. Giống Promise.race nhưng dùng lặp lại được trong vòng for.
		var now time.Time
		select {
		case <-ctx.Done(): // context bị huỷ ⇒ thoát Run
			return
		case now = <-ticker.C: // ví dụ tick đầu: now = 09:00:00.010
		}

		elapsed := min(now.Sub(last), maxCatchUp) // last = 09:00:00 ⇒ elapsed = 10ms
		last = now                                // mốc cho lần sau: 09:00:00.010
		owed += g.cfg.Rate * elapsed.Seconds()    // Rate = 150 ⇒ owed = 0 + 150*0.010 = 1.5

		if !nextScenario.IsZero() && !now.Before(nextScenario) { // kịch bản tắt ⇒ bỏ qua khối này
			sc := oneOf(rng, g.cfg.Scenarios)
			pending = append(pending, sc.Build(now, rng)...)
			// Sắp ổn định theo thời gian. Hàm so sánh trả âm/0/dương như sort() của JS.
			slices.SortStableFunc(pending, func(a, b Record) int { return a.Time.Compare(b.Time) })
			nextScenario = now.Add(jitter(g.cfg.ScenarioEvery, rng))
		}

		// Giữ phần lẻ qua các tick, để tốc độ dưới 1 bản ghi/tick vẫn phát đủ.
		n := int(owed)            // owed = 1.5 ⇒ phát 1 bản ghi ở tick này
		owed -= float64(n)        // owed = 0.5 ⇒ cộng tiếp ở tick sau
		from := now.Add(-elapsed) // 09:00:00.010 - 10ms = 09:00:00
		for i := range n {        // n = 1 ⇒ chỉ chạy với i = 0
			// Rải đều timestamp trong (from, now] để các bản ghi cùng mẻ có thứ tự thời gian.
			t := from.Add(elapsed * time.Duration(i+1) / time.Duration(n)) // 09:00:00 + 10ms*1/1 = 09:00:00.010

			// Phát xen các bản ghi kịch bản đã tới giờ, để luồng luôn
			// tăng dần theo thời gian (TestGenerator_ThoiGianTangDan kiểm tra điều này).
			for len(pending) > 0 && !pending[0].Time.After(t) { // pending rỗng ⇒ đi thẳng tới pick
				if !send(ctx, out, pending[0]) {
					return
				}
				pending = pending[1:]
			}

			src := pick(g.cfg.Sources, g.totalWeight, rng) // ví dụ chọn Nginx
			if !send(ctx, out, src.Next(t, rng)) {         // gửi bản ghi nginx lúc 09:00:00.010
				return
			}
		}
		for len(pending) > 0 && !pending[0].Time.After(now) {
			if !send(ctx, out, pending[0]) {
				return
			}
			pending = pending[1:]
		}
	}
}

// send gửi r vào out, nhưng bỏ cuộc nếu ctx bị huỷ trong lúc chờ.
//
// Đây là chỗ RẤT hay sai. Nếu viết thẳng `out <- r` mà bên nhận đã dừng đọc,
// goroutine sẽ chặn MÃI MÃI: "goroutine leak", rò rỉ âm thầm, không báo lỗi.
// Quy tắc: mọi thao tác có thể chặn đều phải select cùng ctx.Done().
func send(ctx context.Context, out chan<- Record, r Record) bool {
	select {
	case out <- r:
		return true // kênh còn chỗ, context chưa huỷ ⇒ bản ghi đã được gửi
	case <-ctx.Done():
		return false // kênh vẫn đầy khi context bị huỷ ⇒ thoát mà chưa gửi bản ghi
	}
}

// jitter trả về d ± 50%: trong [d/2, 3d/2).
func jitter(d time.Duration, rng *rand.Rand) time.Duration {
	return d/2 + time.Duration(rng.Int64N(int64(d)))
}
