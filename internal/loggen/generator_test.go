package loggen

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// ── Test code đồng thời và thời gian ──
//
// Test code có time.Ticker bằng đồng hồ thật thì chậm (chờ 10 giây thật) và
// chập chờn (máy CI chậm ⇒ đếm lệch). Go 1.25 có testing/synctest: mọi thứ
// chạy trong synctest.Test dùng ĐỒNG HỒ GIẢ. Thời gian chỉ "nhảy" tới mốc kế
// tiếp khi mọi goroutine trong bong bóng đều đang chờ. Nên test "chạy 10 giây"
// xong trong vài mili giây, và kết quả lần nào cũng như nhau.
// Giống jest.useFakeTimers() nhưng tự động hơn: không cần gọi advanceTimersByTime.
//
// Đồng hồ giả bắt đầu lúc 2000-01-01 00:00:00 UTC.

// collect chạy generator trong `d` (thời gian giả) và gom mọi bản ghi.
func collect(t *testing.T, cfg Config, d time.Duration) []Record {
	t.Helper() // khi lỗi, báo dòng của NGƯỜI GỌI collect chứ không phải dòng trong collect
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()

	out := make(chan Record, 64)
	go g.Run(ctx, out)

	var recs []Record
	for r := range out { // dừng khi Run đóng out
		recs = append(recs, r)
	}
	return recs
}

func baseConfig() Config {
	return Config{
		Tenants: []string{"acme", "globex"},
		Rate:    200,
		Sources: DefaultSources(),
		Seed:    42,
	}
}

func TestGenerator_DungToc(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recs := collect(t, baseConfig(), 10*time.Second)

		perTenant := map[string]int{}
		for _, r := range recs {
			perTenant[r.Tenant]++
		}
		// 200 EPS chia 2 tenant × 10 giây = 1000 mỗi tenant. Cho lệch ±1 tick
		// (5 bản ghi): ở đúng mốc 10s, ticker và timeout cùng tới, select chọn ngẫu nhiên.
		for _, tenant := range []string{"acme", "globex"} {
			if n := perTenant[tenant]; n < 990 || n > 1005 {
				t.Errorf("tenant %s: %d bản ghi, muốn ~1000", tenant, n)
			}
		}
	})
}

// Trong luồng của MỖI tenant, thời gian phải tăng dần, kể cả khi bản ghi kịch
// bản được chèn xen vào. Về sau (ngày 15) detector tính cửa sổ thời gian dựa
// trên tính chất này.
func TestGenerator_ThoiGianTangDan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := baseConfig()
		cfg.Scenarios = DefaultScenarios()
		cfg.ScenarioEvery = 3 * time.Second
		recs := collect(t, cfg, 60*time.Second)

		last := map[string]time.Time{}
		scenarioRecs := 0
		for i, r := range recs {
			if r.Time.Before(last[r.Tenant]) {
				t.Fatalf("bản ghi %d của %s đi lùi thời gian: %v < %v", i, r.Tenant, r.Time, last[r.Tenant])
			}
			last[r.Tenant] = r.Time
			if r.Scenario != "" {
				scenarioRecs++
			}
		}
		if scenarioRecs == 0 {
			t.Fatal("60 giây với ScenarioEvery=3s mà không có bản ghi tấn công nào")
		}
	})
}

// Cùng seed ⇒ cùng chuỗi bản ghi của từng tenant. So phần đầu (500 bản ghi)
// vì ở mốc kết thúc, tick cuối có thể được xử lý hoặc không (xem DungToc).
func TestGenerator_TaiLapDuoc(t *testing.T) {
	run := func() map[string][]string {
		var msgs map[string][]string
		synctest.Test(t, func(t *testing.T) {
			cfg := baseConfig()
			cfg.Scenarios = DefaultScenarios()
			cfg.ScenarioEvery = 2 * time.Second
			msgs = map[string][]string{}
			for _, r := range collect(t, cfg, 5*time.Second) {
				msgs[r.Tenant] = append(msgs[r.Tenant], r.Message)
			}
		})
		return msgs
	}

	a, b := run(), run()
	for _, tenant := range []string{"acme", "globex"} {
		if len(a[tenant]) < 400 || len(b[tenant]) < 400 {
			t.Fatalf("quá ít bản ghi: %d, %d", len(a[tenant]), len(b[tenant]))
		}
		if !slices.Equal(a[tenant][:400], b[tenant][:400]) {
			t.Errorf("tenant %s: cùng seed nhưng chuỗi bản ghi khác nhau", tenant)
		}
	}
}

// Kiểm tra KHÔNG RÒ RỈ GOROUTINE: bên nhận dừng đọc giữa chừng rồi huỷ ctx thì
// Run phải trả về. Nếu runTenant gửi bằng `out <- r` trần (không select với
// ctx.Done), goroutine sẽ kẹt mãi và synctest báo "deadlock" thay vì treo.
func TestGenerator_HuyThiDungKhongRoRi(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, err := New(baseConfig())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())

		out := make(chan Record) // KHÔNG bộ đệm: mọi lần gửi đều chờ người nhận
		done := make(chan struct{})
		go func() {
			g.Run(ctx, out)
			close(done)
		}()

		for range 5 {
			<-out
		}
		cancel() // ngừng đọc và huỷ: generator đang kẹt ở lần gửi thứ 6

		<-done // phải tới được đây
		if _, ok := <-out; ok {
			t.Error("Run trả về nhưng chưa đóng out")
		}
	})
}

func TestNew_KiemTraCauHinh(t *testing.T) {
	ok := baseConfig()

	// Hàm tạo một bản sao cấu hình rồi sửa một chỗ. Config là struct (giá trị),
	// nên `c := ok` sao chép. Riêng slice trong đó vẫn trỏ chung mảng gốc; ta
	// chỉ gán slice mới chứ không sửa phần tử, nên không ảnh hưởng ok.
	with := func(f func(*Config)) Config {
		c := ok
		f(&c)
		return c
	}

	bad := map[string]Config{
		"không tenant":         with(func(c *Config) { c.Tenants = nil }),
		"tenant rỗng":          with(func(c *Config) { c.Tenants = []string{"acme", ""} }),
		"rate 0":               with(func(c *Config) { c.Rate = 0 }),
		"không nguồn":          with(func(c *Config) { c.Sources = nil }),
		"trọng số 0":           with(func(c *Config) { c.Sources = []WeightedSource{{Source: SSHD{}, Weight: 0}} }),
		"bật kịch bản mà rỗng": with(func(c *Config) { c.ScenarioEvery = time.Second }),
		"ScenarioEvery âm":     with(func(c *Config) { c.ScenarioEvery = -time.Second }),
	}
	for name, cfg := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg); err == nil {
				t.Error("New phải báo lỗi")
			}
		})
	}

	if _, err := New(ok); err != nil {
		t.Errorf("cấu hình hợp lệ bị từ chối: %v", err)
	}
}
