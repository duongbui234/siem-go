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

// shut là c đã đóng lúc clock với kết luận v, mang các nguồn đang có.
func shut(c alert.Candidate, clock string, v alert.Verdict) alert.Candidate {
	c.ClosedAt, c.Verdict, c.ClosedSources = at(clock), v, c.Sources
	return c
}

// from là f với các nguồn sources.
func from(f alert.Firing, sources ...string) alert.Firing {
	f.SourceIDs = sources
	return f
}

// TestDecide_Table: cùng thực thể thì nhập khi [đầu cảnh báo, hết nguội) giao với [đầu W, cuối W + nguội), nhìn cả hai
// phía; mã của chính cửa sổ luôn thắng; nguội tắt hay thực thể rỗng thì chỉ cửa sổ giao nhau mới nhập. Cảnh báo đã đóng
// thì nhả cửa sổ bắt đầu từ lúc đóng trở đi khi kết luận là tấn công, hay khi cửa sổ có nguồn lúc đóng chưa có.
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
		"đóng tấn công, cửa sổ trước đó":   {hit("45.9.1.2", "10:05"), []alert.Candidate{shut(first, "10:12", alert.TruePositive)}, 0},
		"đóng tấn công, cửa sổ vắt qua":    {hit("45.9.1.2", "10:10"), []alert.Candidate{shut(first, "10:12", alert.TruePositive)}, 0},
		"đóng tấn công, đúng lúc đóng":     {hit("45.9.1.2", "10:15"), []alert.Candidate{shut(first, "10:15", alert.TruePositive)}, -1},
		"đóng tấn công, sau lúc đóng":      {hit("45.9.1.2", "10:30"), []alert.Candidate{shut(first, "10:12", alert.TruePositive)}, -1},
		"báo nhầm, cùng nguồn":             {hit("45.9.1.2", "10:30"), []alert.Candidate{shut(first, "10:12", alert.FalsePositive)}, 0},
		"báo nhầm, thêm nguồn sau":         {from(hit("45.9.1.2", "10:30"), "bastion", "web"), []alert.Candidate{shut(first, "10:12", alert.FalsePositive)}, -1},
		"báo nhầm, thêm nguồn trước":       {from(hit("45.9.1.2", "10:10"), "web"), []alert.Candidate{shut(first, "10:12", alert.FalsePositive)}, 0},
		"vô hại như báo nhầm":              {from(hit("45.9.1.2", "10:30"), "web"), []alert.Candidate{shut(first, "10:12", alert.Benign)}, -1},
		"nhả thì vào cảnh báo thay nó": {
			from(hit("45.9.1.2", "10:35"), "bastion", "web"),
			[]alert.Candidate{shut(first, "10:12", alert.FalsePositive), candidate(from(hit("45.9.1.2", "10:30"), "web"))},
			1,
		},
	} {
		if got := alert.Decide(tc.f, own(tc.f), tc.candidates); got != tc.want {
			t.Errorf("%s: Decide = %d, muốn %d", name, got, tc.want)
		}
	}
}

// TestSpans_EarlierWindowMerged: cảnh báo đã nhập một cửa sổ sớm hơn cửa sổ tạo ra nó (chuyện thường khi cửa sổ gối
// nhau). Đếm lại phải bắt đầu từ sự kiện đầu đã biết, không từ đầu cửa sổ tạo cảnh báo, không thì số bị hụt.
func TestSpans_EarlierWindowMerged(t *testing.T) {
	t.Parallel()
	old := candidate(hit("1.1.1.1", "09:05"))
	old.FirstEventTime = at("09:03")
	got := alert.Spans(testkit.InstallID, []alert.Firing{hit("1.1.1.1", "09:30")}, []alert.Candidate{old})
	if len(got) != 1 || !got[0].From.Equal(at("09:03")) {
		t.Errorf("Spans = %+v, muốn một quãng bắt đầu 09:03", got)
	}
}

// TestSpans_Closed: cảnh báo đã đóng chỉ được đếm lại trên nguồn của nó và của những lần khớp nhập vào nó, để sự kiện
// thuộc cảnh báo đã thay nó không chảy ngược vào.
func TestSpans_Closed(t *testing.T) {
	t.Parallel()
	old := shut(candidate(hit("1.1.1.1", "09:00")), "09:12", alert.FalsePositive)
	got := alert.Spans(testkit.InstallID, []alert.Firing{hit("1.1.1.1", "09:30")}, []alert.Candidate{old})
	if len(got) != 1 || !cmp.Equal(got[0].Only, []string{"bastion"}) {
		t.Errorf("Spans = %+v, muốn một quãng chỉ đếm bastion", got)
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
