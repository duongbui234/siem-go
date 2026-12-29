package web

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/query"
)

// panel dựng một ô đã có số, rộng 6 cao 3, với kiểu vẽ viz, cột of (nếu là ô tỉ lệ), tên cột và các dòng.
func panel(viz api.DashboardViz, of string, columns []string, rows ...[]string) api.DashboardPanel {
	return api.DashboardPanel{
		Spec:    api.DashboardPanelSpec{Viz: viz, Of: of, Width: 6, Height: 3},
		State:   api.DashboardDone,
		Columns: columns, Rows: rows,
	}
}

// TestPanel_SampleSize: tỉ lệ nào cũng kèm "phần / tổng"; không đo được thì "chưa đo", không phải 0.
func TestPanel_SampleSize(t *testing.T) {
	t.Parallel()
	cols := []string{"hong", "tong"}
	cases := []struct {
		name          string
		panel         api.DashboardPanel
		value, sample string
	}{
		{"nửa", panel(api.DashboardNumber, "tong", cols, []string{"20", "40"}), "50%", "20 / 40"},
		{"một chữ số lẻ", panel(api.DashboardNumber, "tong", cols, []string{"5", "40"}), "12,5%", "5 / 40"},
		{"không phần nào", panel(api.DashboardNumber, "tong", cols, []string{"0", "40"}), "0%", "0 / 40"},
		{"rất nhỏ không thành 0", panel(api.DashboardNumber, "tong", cols, []string{"1", "100000"}), "<0,1%", "1 / 100000"},
		{"tổng bằng 0", panel(api.DashboardNumber, "tong", cols, []string{"0", "0"}), notMeasured, "trên 0"},
		{"tổng trống", panel(api.DashboardNumber, "tong", cols, []string{"0", ""}), notMeasured, ""},
		{"phần trống", panel(api.DashboardNumber, "tong", cols, []string{"", "40"}), notMeasured, "trên 40"},
		{"số thường trống", panel(api.DashboardNumber, "", []string{"avg(x)"}, []string{""}), notMeasured, ""},
		{"số thường 0 là đo được", panel(api.DashboardNumber, "", []string{"count"}, []string{"0"}), "0", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := drawPanel(c.panel, time.UTC)
			if got.Number == nil || got.Number.Value != c.value || got.Number.Sample != c.sample {
				t.Errorf("drawPanel = %+v %+v, muốn %q %q", got, got.Number, c.value, c.sample)
			}
		})
	}
}

// TestDrawPanel_Problems: bảng không hợp kiểu vẽ thì ô nói thiếu gì thay vì vẽ sai.
func TestDrawPanel_Problems(t *testing.T) {
	t.Parallel()
	wide := []string{"time", "a", "b", "c", "d", "e", "f", "g", "h", "i"}
	cases := []struct {
		name  string
		panel api.DashboardPanel
		want  string
	}{
		{"số nhiều dòng", panel(api.DashboardNumber, "", []string{"a"}, []string{"1"}, []string{"2"}), "đúng một dòng"},
		{"cột một cột", panel(api.DashboardBar, "", []string{"a"}, []string{"1"}), "cột nhãn"},
		{"cột không phải số", panel(api.DashboardBar, "", []string{"a", "b"}, []string{"x", "y"}), "phải là số"},
		{"bản đồ NaN", panel(api.DashboardMap, "", []string{"a", "b"}, []string{"VN", "NaN"}), "phải là số"},
		{"đường không có time", panel(api.DashboardLine, "", []string{"a", "b"}, []string{"x", "1"}), "timechart"},
		{"đường quá nhiều", panel(api.DashboardLine, "", wide), "9 đường"},
		{"đường giờ hỏng", panel(api.DashboardLine, "", []string{"time", "count"}, []string{"hôm qua", "1"}), "time"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := drawPanel(c.panel, time.UTC); !strings.Contains(got.Problem, c.want) {
				t.Errorf("Problem = %q, muốn chứa %q", got.Problem, c.want)
			}
		})
	}
}

// TestDrawPanel_Empty: ô không có gì để vẽ nói vì sao, không để trống và không báo nhầm là trang viết sai.
func TestDrawPanel_Empty(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		panel api.DashboardPanel
		want  string
	}{
		"cột":                  {panel(api.DashboardBar, "", []string{"ip", "count"}), noMatch},
		"bảng":                 {panel(api.DashboardTable, "", []string{"ip", "count"}), noMatch},
		"bản đồ":               {panel(api.DashboardMap, "", []string{"nước", "count"}), noCountry},
		"đường không ô nào":    {panel(api.DashboardLine, "", []string{"time", "count"}), noMatch},
		"đường by không đường": {panel(api.DashboardLine, "", []string{"time"}, []string{"2026-12-30T01:00:00Z"}), noMatch},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := drawPanel(c.panel, time.UTC)
			if got != (chart{Empty: c.want}) {
				t.Errorf("drawPanel = %+v, muốn chỉ Empty %q", got, c.want)
			}
		})
	}
}

// TestDrawPanel_Geometry: cột dài theo tỉ lệ và số khác 0 luôn thấy được; chỗ thiếu số làm đứt đường; dư quá trần được
// đếm; nhãn dài bị cắt mà vẫn đủ chữ ở chú thích.
func TestDrawPanel_Geometry(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("ă", 200)
	rows := [][]string{{long, "1000"}, {"b", "1"}, {"", "0"}}
	for len(rows) < maxBars+5 {
		rows = append(rows, []string{"x", "0"})
	}
	bars := drawPanel(panel(api.DashboardBar, "", []string{"a", "count"}, rows...), time.UTC).Bars
	width := unit * 6 // panel dựng ô rộng 6 cột
	labelW := min(240, width*2/5)
	room := width - labelW - valueRoom
	if len(bars.Bars) != maxBars || bars.More != 5 || bars.Bars[0].Width != room || bars.Bars[1].Width != 2 ||
		bars.Bars[2].Width != 0 || bars.Bars[2].Path != "" || bars.Bars[2].Full != "(trống)" || bars.Height != maxBars*barRow {
		t.Errorf("cột: %d thanh, dư %d, %+v", len(bars.Bars), bars.More, bars.Bars[:3])
	}
	if got := []rune(bars.Bars[0].Label); len(got) != labelW/charWidth-1 || got[len(got)-1] != '…' || bars.Bars[0].Full != long {
		t.Errorf("nhãn dài thành %q", bars.Bars[0].Label)
	}

	line := drawPanel(panel(api.DashboardLine, "", []string{"time", "avg"},
		[]string{"2026-01-02T00:00:00.000Z", "4"}, []string{"2026-01-02T01:00:00.000Z", "7"},
		[]string{"2026-01-02T02:00:00.000Z", ""}, []string{"2026-01-02T03:00:00.000Z", "10"}), time.UTC).Line
	s := line.Series[0]
	if line.Max != "10" || len(s.Lines) != 2 || len(s.Dots) != 3 || line.First != "02/01 00:00" || line.Last != "02/01 03:00" {
		t.Fatalf("đường: %d đoạn, %d chấm, đỉnh %q, từ %q tới %q: %v", len(s.Lines), len(s.Dots), line.Max, line.First, line.Last, s.Lines)
	}
	if points := strings.Fields(s.Lines[1]); len(points) != 2 || points[0] != points[1] {
		t.Errorf("đoạn một điểm: %q", s.Lines[1])
	}
}

// TestDrawLine_Colors: màu đi theo tên đường chứ không theo thứ hạng, "khác" đứng cuối màu xám, một đường thì không có
// chú giải, và bảng đi kèm ghi "chưa đo" ở ô trống.
func TestDrawLine_Colors(t *testing.T) {
	t.Parallel()
	row := []string{"2026-01-02T00:00:00.000Z", "1", "2", ""}
	line := drawPanel(panel(api.DashboardLine, "", []string{"time", "web2", otherSeries, "web1"}, row), time.UTC).Line
	var got []string
	for _, s := range line.Series {
		got = append(got, s.Name+"="+s.Class)
	}
	if strings.Join(got, " ") != "web1=s0 web2=s1 khác=other" || !line.Legend {
		t.Errorf("đường: %v, chú giải %v", got, line.Legend)
	}
	if cells := line.Twin.Rows[0]; cells[3].Text != notMeasured || cells[0].Text != "02/01 00:00" {
		t.Errorf("bảng đi kèm: %+v", cells)
	}
	if one := drawPanel(panel(api.DashboardLine, "", []string{"time", "count"}, []string{row[0], "20000"}), time.UTC).Line; one.Legend || one.Max != "20K" {
		t.Errorf("một đường: chú giải %v, đỉnh %q", one.Legend, one.Max)
	}
}

// TestDrawPanel_DrillOnlyCounts: cột chỉ bấm được khi số của nó đúng là số sự kiện mở ra: gom theo một trường và đếm
// thường. Tổng, đếm khác nhau hay gom hai trường thì không có liên kết, còn ô nhóm của bảng vẫn bấm được.
func TestDrawPanel_DrillOnlyCounts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		query string
		bar   bool
	}{
		{"đếm theo một trường", "* | stats count() by device.hostname", true},
		{"top", "* | top 5 device.hostname", true},
		{"đếm khác nhau", "* | stats dc(user.name) by device.hostname", false},
		{"đếm có điều kiện", "* | stats count(eval(status_id=2)) by device.hostname", false},
		{"gom hai trường", "* | stats count() by device.hostname, user.name", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan, err := query.Compile(c.query)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			p := panel(api.DashboardBar, "", []string{"device.hostname", "n"}, []string{"web1", "3"})
			p.Plan, p.From, p.To = plan, time.Unix(0, 0), time.Unix(3600, 0)
			if got := drawPanel(p, time.UTC).Bars.Bars[0].Href != ""; got != c.bar {
				t.Errorf("cột có liên kết = %v, muốn %v", got, c.bar)
			}
			p.Spec.Viz = api.DashboardTable
			if drawPanel(p, time.UTC).Table.Rows[0][0].Href == "" {
				t.Error("ô nhóm của bảng không bấm được")
			}
		})
	}
}

// TestNiceCeil: đỉnh trục đứng là số 1, 2, 5 nhân luỹ thừa 10, không bao giờ 0.
func TestNiceCeil(t *testing.T) {
	t.Parallel()
	for in, want := range map[float64]float64{0: 1, 0.5: 1, 1: 1, 1.5: 2, 3: 5, 5: 5, 7: 10, 11: 20, 99: 100, 101: 200, 1e9: 1e9} {
		if got := niceCeil(in); got != want {
			t.Errorf("niceCeil(%v) = %v, muốn %v", in, got, want)
		}
	}
}

// TestWorld: tệp đường biên đọc được, mỗi mã một lần, và có những nước lớn; nước quá nhỏ cho tỉ lệ 1:110 triệu thì
// không có, nên trang bản đồ phải ghi chúng riêng.
func TestWorld(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, c := range world {
		if c.name == "" || !strings.HasPrefix(c.d, "M") || !strings.HasSuffix(c.d, "Z") {
			t.Errorf("nước %q hỏng: %.40s", c.code, c.d)
		}
		if c.code != "" && seen[c.code] {
			t.Errorf("mã %q hai lần", c.code)
		}
		seen[c.code] = true
	}
	if len(world) != 176 || !seen["VN"] || !seen["US"] || !seen["FR"] || !seen["NO"] || seen["SG"] || seen["AQ"] {
		t.Errorf("%d nước, VN=%v US=%v FR=%v NO=%v SG=%v AQ=%v", len(world), seen["VN"], seen["US"], seen["FR"], seen["NO"], seen["SG"], seen["AQ"])
	}
}
