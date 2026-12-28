package alert_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: alert.Decide và alert.Spans, hai hàm thuần quyết một lần khớp vào cảnh báo nào và phải đếm lại quãng nào
// (LLD 09 mục 3.6). jobs chạy chúng trước và trong giao dịch; thử trên dữ liệu cũ chạy đúng chúng.

// at trả giờ trong ngày 28/12/2026 từ chữ "giờ:phút".
func at(clock string) time.Time {
	t, err := time.Parse("2006-01-02 15:04", "2026-12-28 "+clock)
	if err != nil {
		panic(err)
	}
	return t
}

// hit là lần khớp của địa chỉ ip trong cửa sổ 5 phút bắt đầu lúc clock, luật nguội 60 phút; 12 sự kiện nằm gọn trong
// phút đầu.
func hit(ip, clock string) alert.Firing {
	start := at(clock)
	return alert.Firing{
		RuleID: "do-mat-khau", Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}}, Cooldown: time.Hour,
		WindowStart: start, WindowEnd: start.Add(5 * time.Minute), EventCount: 12,
		FirstEventTime: start, LastEventTime: start.Add(time.Minute), SourceIDs: []string{"bastion"},
	}
}

// own là mã cảnh báo mà riêng cửa sổ của f sẽ mang.
func own(f alert.Firing) string {
	return ids.NewAlertID(testkit.InstallID, f.RuleID, f.Entity, f.WindowStart).String()
}

// candidate là cảnh báo đã tạo từ f, nguội theo f.
func candidate(f alert.Firing) alert.Candidate { return alert.NewCandidate(own(f), f) }

// TestDecide_Table: cùng thực thể thì nhập khi [đầu cảnh báo, hết nguội) giao với [đầu W, cuối W + nguội), nhìn cả hai
// phía; mã của chính cửa sổ luôn thắng; nguội tắt hay thực thể rỗng thì chỉ cửa sổ giao nhau mới nhập.
func TestDecide_Table(t *testing.T) {
	t.Parallel()
	first := candidate(hit("45.9.1.2", "10:00")) // nguội tới 11:05
	later := candidate(hit("45.9.1.2", "12:00"))
	off := func(clock string) alert.Firing {
		f := hit("45.9.1.2", clock)
		f.Cooldown = 0
		return f
	}
	empty := func(clock string) alert.Firing { return hit("", clock) }
	legacy := first
	legacy.Hash, legacy.QuietUntil = [32]byte{}, legacy.WindowEnd // dòng tạo trước khi có hai cột
	two := hit("45.9.1.2", "10:00")
	two.Entity = append(two.Entity, ids.EntityField{Name: "user.name", Value: ""})
	for name, tc := range map[string]struct {
		f          alert.Firing
		candidates []alert.Candidate
		want       int
	}{
		"trong nguội":                      {hit("45.9.1.2", "10:30"), []alert.Candidate{first}, 0},
		"đúng lúc hết nguội":               {hit("45.9.1.2", "11:05"), []alert.Candidate{first}, -1},
		"cửa sổ sớm hơn tới muộn":          {hit("45.9.1.2", "09:00"), []alert.Candidate{first}, 0},
		"sớm hơn quá cả nguội":             {hit("45.9.1.2", "08:55"), []alert.Candidate{first}, -1},
		"thực thể khác":                    {hit("45.9.1.3", "10:30"), []alert.Candidate{first}, -1},
		"cảnh báo sớm nhất thắng":          {hit("45.9.1.2", "11:00"), []alert.Candidate{first, later}, 0},
		"mã của chính cửa sổ thắng":        {hit("45.9.1.2", "10:30"), []alert.Candidate{first, candidate(hit("45.9.1.2", "10:30"))}, 1},
		"nguội tắt":                        {off("10:30"), []alert.Candidate{candidate(off("10:00"))}, -1},
		"tắt nguội sau khi tạo":            {off("10:30"), []alert.Candidate{first}, 0},
		"nguội tắt mà cửa sổ giao":         {off("10:02"), []alert.Candidate{candidate(off("10:00"))}, 0},
		"thực thể rỗng không nguội":        {empty("10:05"), []alert.Candidate{candidate(empty("10:00"))}, -1},
		"thực thể rỗng, cửa sổ giao":       {empty("10:02"), []alert.Candidate{candidate(empty("10:00"))}, 0},
		"một trong hai trường rỗng":        {func() alert.Firing { f := two; f.WindowStart, f.WindowEnd = at("10:30"), at("10:35"); return f }(), []alert.Candidate{candidate(two)}, 0},
		"dòng cũ, cửa sổ giao":             {hit("45.9.1.2", "10:02"), []alert.Candidate{legacy}, 0},
		"dòng cũ không có thời gian nguội": {hit("45.9.1.2", "10:30"), []alert.Candidate{legacy}, -1},
	} {
		if got := alert.Decide(tc.f, own(tc.f), tc.candidates); got != tc.want {
			t.Errorf("%s: Decide = %d, muốn %d", name, got, tc.want)
		}
	}
}

// TestSpans: chỉ cảnh báo phủ hơn một cửa sổ mới cần đếm lại; quãng đi từ đầu cảnh báo tới hết cửa sổ muộn nhất, và các
// lần khớp cùng vào một cảnh báo chung một quãng, kể cả cảnh báo mà chính lần chạy này sẽ tạo.
func TestSpans(t *testing.T) {
	t.Parallel()
	old := candidate(hit("1.1.1.1", "09:00"))
	firings := []alert.Firing{
		hit("1.1.1.1", "09:00"), // chạy lại cửa sổ của cảnh báo cũ: đếm cùng lần khớp thứ tư
		hit("2.2.2.2", "09:30"), // cảnh báo mới của lần này
		hit("3.3.3.3", "09:30"), // mới, không ai gộp vào: không đếm
		hit("1.1.1.1", "09:30"), // vào cảnh báo cũ
		hit("2.2.2.2", "09:35"), // vào cảnh báo mới ở trên
	}
	got := alert.Spans(testkit.InstallID, firings, []alert.Candidate{old})
	want := []alert.Span{
		{AlertID: old.ID, Entity: firings[0].Entity, From: at("09:00"), To: at("09:35"), Firings: []int{0, 3}},
		{AlertID: own(firings[1]), Entity: firings[1].Entity, From: at("09:30"), To: at("09:40"), Firings: []int{1, 4}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Spans (-muốn +được):\n%s", diff)
	}
}
