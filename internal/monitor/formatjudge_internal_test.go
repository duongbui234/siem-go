package monitor

import (
	"slices"
	"testing"
	"time"
)

// Bài cho phần thuần của việc báo đổi định dạng (LLD 11e mục 3, 4). Nằm cùng gói vì hàm xét không xuất ra ngoài.

// lines dựng cửa sổ của một nguồn parser khai core user.name: events dòng đều có lớp, có dòng user.name.
func lines(events, userName uint64) formatWindow {
	return formatWindow{Events: events, Expected: events, Classified: events, Core: map[string]uint64{"user.name": userName}}
}

// states đi qua một chuỗi giờ từ trạng thái rỗng, so với cùng một mốc, và trả số lần vào và ra khỏi trạng thái đổi.
func states(t *testing.T, base formatWindow, hours []formatWindow) (entered, left int) {
	t.Helper()
	var st formatState
	for i, hour := range hours {
		next := judge(st, hour, hour, base, []string{"user.name"})
		if next.Drifting != (next.Baseline != nil) {
			t.Fatalf("giờ %d: đang đổi = %v mà mốc đóng băng = %v", i, next.Drifting, next.Baseline)
		}
		if next.Drifting && !st.Drifting {
			entered++
		}
		if !next.Drifting && st.Drifting {
			left++
		}
		st = next
	}
	return entered, left
}

// TestFormatDrift_CoreGone: trường cốt lõi từ trên 90% xuống dưới 50% thì báo, không cần một khoá lạ hay một dòng hỏng nào.
func TestFormatDrift_CoreGone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		base formatWindow
		hour formatWindow
		want []string // trường mất
	}{
		{name: "mất hẳn", base: lines(10000, 9900), hour: lines(1000, 0), want: []string{"user.name"}},
		{name: "còn 49%", base: lines(10000, 9100), hour: lines(1000, 490), want: []string{"user.name"}},
		{name: "còn đúng 50% thì chưa", base: lines(10000, 9900), hour: lines(1000, 500)},
		{name: "mốc đúng 90% thì không coi là vốn có", base: lines(10000, 9000), hour: lines(1000, 0)},
		{name: "quá ít dòng được đòi trường", base: lines(10000, 9900), hour: formatWindow{Events: 1000, Classified: 19, Expected: 19}, want: []string{classField}},
		{
			name: "dòng không có lớp không kéo trường xuống",
			base: formatWindow{Events: 10000, Expected: 4000, Classified: 4000, Core: map[string]uint64{"user.name": 3900}},
			hour: formatWindow{Events: 1000, Expected: 400, Classified: 400, Core: map[string]uint64{"user.name": 390}},
		},
		{
			name: "mọi dòng thành không có lớp", // parser có ca bắt mọi thứ ở lớp 0: không lỗi, không dòng nào được đòi trường
			base: lines(10000, 9900),
			hour: formatWindow{Events: 1000},
			want: []string{classField},
		},
		{name: "chưa đủ mẫu", base: lines(10000, 9900), hour: lines(199, 0)},
		{name: "mốc chưa đủ mẫu", base: lines(199, 199), hour: lines(1000, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := judge(formatState{}, tc.hour, tc.hour, tc.base, []string{"user.name"})
			var fields []string
			for _, d := range got.Findings.Fields {
				fields = append(fields, d.Field)
			}
			if !slices.Equal(fields, tc.want) || got.Drifting != (len(tc.want) > 0) {
				t.Errorf("trường mất = %v, đang đổi = %v; muốn %v", fields, got.Drifting, tc.want)
			}
			if got.Findings.Strange != nil || got.Findings.Unparsed != nil {
				t.Errorf("không khoá lạ, không dòng hỏng mà vẫn báo: %+v", got.Findings)
			}
		})
	}
}

// TestFormatDrift_NoFlap: một tỉ lệ lượn quanh ngưỡng chỉ vào một lần và ra một lần, nhờ ngưỡng ra khác ngưỡng vào; một
// dòng khoá lạ đơn lẻ không báo gì; giờ chưa đủ mẫu không đóng sự cố.
func TestFormatDrift_NoFlap(t *testing.T) {
	t.Parallel()
	odd := func(events, strange uint64) formatWindow {
		w := lines(events, events)
		w.Strange = strange
		return w
	}
	broken := func(events, unparsed uint64) formatWindow {
		w := lines(events, events)
		w.Unparsed = unparsed
		return w
	}
	core := func(perMille ...uint64) (out []formatWindow) {
		for _, n := range perMille {
			out = append(out, lines(1000, n))
		}
		return out
	}
	for _, tc := range []struct {
		name          string
		hours         []formatWindow
		entered, left int
	}{
		{name: "trường lượn quanh ngưỡng vào", hours: core(990, 510, 490, 510, 490, 510, 700, 790, 490, 850, 790, 600, 510), entered: 1, left: 1},
		{name: "dòng không hiểu lượn quanh ngưỡng vào", hours: []formatWindow{broken(1000, 290), broken(1000, 310), broken(1000, 290), broken(1000, 310), broken(1000, 160), broken(1000, 140), broken(1000, 290)}, entered: 1, left: 1},
		{name: "một dòng khoá lạ", hours: []formatWindow{odd(1000, 1), odd(1000, 1)}},
		{name: "khoá lạ tăng vọt rồi hết", hours: []formatWindow{odd(1000, 400), odd(1000, 200), odd(1000, 100)}, entered: 1, left: 1},
		{name: "nguồn thưa đi thì không đóng", hours: []formatWindow{lines(1000, 0), lines(5, 5), lines(0, 0), lines(150, 150)}, entered: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			entered, left := states(t, lines(10000, 10000), tc.hours)
			if entered != tc.entered || left != tc.left {
				t.Errorf("vào %d lần, ra %d lần; muốn %d và %d", entered, left, tc.entered, tc.left)
			}
		})
	}
}

// Đang đổi thì so với mốc đã đóng băng, không với mốc mới: bảy ngày log hỏng không biến hỏng thành bình thường. Ca dòng
// không hiểu mới là ca cần mốc đóng băng (một tỉ lệ "tăng so với mốc"); trường đã mất thì ở lại cho tới khi về 80%, mốc
// là gì cũng vậy. Trường mà parser mới không còn khai thì thôi đòi.
func TestFormatDrift_FrozenBaseline(t *testing.T) {
	t.Parallel()
	broken := lines(1000, 0)
	broken.Unparsed, broken.Classified = 1000, 0
	st := judge(formatState{}, broken, broken, lines(10000, 9900), []string{"user.name"})
	if !st.Drifting || st.Findings.Unparsed == nil {
		t.Fatalf("không vào trạng thái đổi: %+v", st.Findings)
	}
	rotten := lines(10000, 0) // mốc trượt đã toàn log hỏng
	rotten.Unparsed, rotten.Classified = 10000, 0
	got := judge(st, broken, broken, rotten, []string{"user.name"})
	if !got.Drifting || got.Findings.Unparsed == nil || got.Findings.Unparsed.Base != 0 {
		t.Errorf("không còn so với mốc đóng băng: đang đổi = %v, %+v", got.Drifting, got.Findings)
	}
	if got := judge(st, lines(1000, 0), lines(1000, 0), rotten, []string{"src_endpoint.ip"}); got.Drifting {
		t.Errorf("parser không còn khai user.name mà vẫn đòi: %+v", got.Findings)
	}
}

// Giờ lệch vào khi cả giờ vừa qua lẫn khoảng mới nhất lệch từ 80%, ra khi dưới 50%, và không cần mốc.
func TestSourceClock_Hysteresis(t *testing.T) {
	t.Parallel()
	skew := func(events, skewed uint64) formatWindow {
		return formatWindow{Events: events, Skewed: skewed, SkewMedian: 7 * 3600}
	}
	for _, tc := range []struct {
		name         string
		was          bool
		hour, latest formatWindow
		want         bool
	}{
		{name: "lệch hẳn", hour: skew(100, 100), latest: skew(10, 10), want: true},
		{name: "một đợt gửi bù đã hết", hour: skew(100, 90), latest: skew(10, 0)},
		{name: "dưới 80%", hour: skew(100, 79), latest: skew(10, 10)},
		{name: "quá ít dòng", hour: skew(19, 19), latest: skew(19, 19)},
		{name: "đang lệch, còn 60%", was: true, hour: skew(100, 60), latest: skew(10, 6), want: true},
		{name: "đang lệch, còn 49%", was: true, hour: skew(100, 49), latest: skew(10, 0)},
		{name: "đang lệch, nguồn im", was: true, hour: skew(0, 0), latest: skew(0, 0), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			old := formatState{Skewed: tc.was}
			if tc.was {
				old.Findings.Skew = &Skew{Share: 1, Seconds: 7 * 3600}
			}
			got := judge(old, tc.hour, tc.latest, formatWindow{}, nil)
			if got.Skewed != tc.want || (got.Findings.Skew != nil) != tc.want {
				t.Fatalf("lệch = %v, %+v; muốn %v", got.Skewed, got.Findings.Skew, tc.want)
			}
			if tc.want && got.Findings.Skew.Seconds != 7*3600 {
				t.Errorf("độ lệch = %d giây", got.Findings.Skew.Seconds)
			}
		})
	}
}

// Khoá lạ: 200 dòng đầu chỉ học; khoá mới sau đó còn lạ đúng một giờ; đang đổi thì không học thêm; đủ 500 khoá thì tắt.
func TestStrangeLines(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	shape := func(n uint64, keys ...int64) KeyShape { return KeyShape{Keys: keys, Events: n} }
	known, st := map[int64]time.Time{}, &formatState{}
	// step đếm một khoảng cách at chừng after, và so số dòng lạ.
	step := func(after time.Duration, events, want uint64, shapes ...KeyShape) {
		t.Helper()
		got, _ := strangeLines(known, st, at.Add(after), events, shapes)
		if got != want {
			t.Errorf("sau %s: %d dòng lạ, muốn %d", after, got, want)
		}
	}
	step(0, 150, 0, shape(150, 1, 2))
	step(5*time.Minute, 100, 0, shape(100, 3)) // vẫn đang học: khoảng bắt đầu khi mới 150 dòng
	step(10*time.Minute, 100, 40, shape(60, 1, 2), shape(40, 1, 9))
	step(65*time.Minute, 100, 100, shape(100, 9)) // 55 phút sau lần đầu thấy
	step(70*time.Minute, 100, 0, shape(100, 9))   // đúng một giờ: đã quen

	st.Drifting = true
	step(75*time.Minute, 100, 100, shape(100, 77))
	step(3*time.Hour, 100, 100, shape(100, 77)) // không được học nên vẫn lạ
	if _, ok := known[77]; ok {
		t.Error("học khoá mới trong lúc đang đổi")
	}

	st.Drifting = false
	for k := int64(1000); len(known) < maxKeys; k++ {
		known[k] = time.Unix(0, 0)
	}
	step(4*time.Hour, 100, 0, shape(100, 5555))
	if len(known) != maxKeys {
		t.Errorf("%d khoá, trần %d", len(known), maxKeys)
	}
}
