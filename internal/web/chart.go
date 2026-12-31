package web

// Tệp này dựng hình của một ô dashboard (LLD 11b mục 3.4, 3.5): từ bảng kết quả ra toạ độ và chữ, còn mẫu chart.html
// viết thẻ SVG. Ở đây không tạo HTML: mọi chữ, kể cả chữ do người gửi log đặt, đi ra qua html/template, nên được thoát
// đúng theo chỗ đứng (chữ, thuộc tính, địa chỉ liên kết) (T-04).

import (
	_ "embed"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/query"
)

// Kích thước và trần của hình (LLD 11b mục 3.7). Đơn vị là đơn vị viewBox: một cột lưới rộng unit, nên chữ trong mọi ô
// hiện cùng cỡ dù ô rộng hay hẹp.
const (
	unit         = 85 // bề rộng viewBox của một cột lưới, xấp xỉ bề rộng thật trên trang 70rem
	barRow       = 22 // chiều cao một cột ngang kèm khoảng cách
	valueRoom    = 80 // chỗ cho số đứng sau cột
	charWidth    = 7  // bề rộng ước của một chữ 12px, để cắt nhãn
	plotLeft     = 48 // lề trái của hình đường, cho nhãn trục đứng
	plotBottom   = 18 // lề dưới của hình đường, cho giờ
	plotTop      = 10
	lineRow      = 60 // chiều cao hình đường cho mỗi hàng lưới
	maxBars      = 20
	maxTableRows = 50
	maxSeries    = 8 // tám màu phân loại đã kiểm cho người mù màu; không sinh thêm màu thứ chín
	maxDots      = 100
	maxTwinRows  = 200 // dòng của bảng số đi kèm hình đường và bản đồ
	barHeight    = 16
	barRadius    = 4 // đầu cột bo tròn, gốc vuông
)

// otherSeries là tên cột mà timechart gộp những đường ngoài limit vào; nó vẽ màu xám, không lấy một màu phân loại.
const otherSeries = "khác"

// notMeasured là chữ cho một số không đo được. Không bao giờ thay bằng 0 (ý 8 của báo cáo AiSOC).
const notMeasured = "chưa đo"

// worldFile là đường biên sinh bởi genworld.go.
//
//go:embed world110.txt
var worldFile string

// land là một nước trên bản đồ.
type land struct{ code, name, d string }

// world là các nước đọc từ worldFile, một lần lúc khởi động gói.
var world = parseWorld(worldFile)

// parseWorld đọc worldFile: mỗi dòng "mã\ttên\tđường vẽ", bỏ dòng chú thích. Mã "-" là vùng không có mã ISO.
func parseWorld(text string) []land {
	var out []land
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\n")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		code, rest, _ := strings.Cut(line, "\t")
		name, d, _ := strings.Cut(rest, "\t")
		if code == "-" {
			code = ""
		}
		out = append(out, land{code: code, name: name, d: d})
	}
	return out
}

// Hai câu cho ô không có gì để vẽ. Ô trống mà không nói gì thì người xem không biết là "không có chuyện gì" hay "trang
// hỏng". Bản đồ có câu riêng vì nguyên nhân hay gặp nhất không phải là thiếu log mà là thiếu tệp GeoIP.
const (
	noMatch   = "Không có sự kiện nào khớp trong khoảng này."
	noCountry = "Không có sự kiện nào có nước trong khoảng này. Nước lấy từ tệp GeoIP lúc nhận log; địa chỉ nội bộ không có nước."
)

// chart là hình của một ô: đúng một trong các trường hình khác nil, hay Problem nói vì sao bảng không vẽ được, hay Empty
// nói vì sao không có gì để vẽ.
type chart struct {
	Problem string
	Empty   string
	Number  *numberChart
	Bars    *barChart
	Line    *lineChart
	Table   *tableChart
	Map     *mapChart
}

// numberChart là một số lớn, và với ô tỉ lệ là phần trên tổng (cỡ mẫu). Hình của nó có bề rộng cố định: ô rộng cũng
// không làm chữ to ra.
type numberChart struct{ Value, Sample string }

// barChart là các cột ngang. More là số dòng không vẽ.
type barChart struct {
	Width, Height, ValueX int
	Bars                  []bar
	More                  int
}

// bar là một cột: Label đã cắt để vừa chỗ, Full đủ chữ cho <title>, Path là đường vẽ (rỗng khi cột dài 0). Href mở ô tìm
// với đúng những sự kiện của cột; Profile khác rỗng khi nhãn là máy, người, địa chỉ, và khi đó riêng nhãn dẫn tới hồ sơ.
type bar struct {
	TextY, Width, ValueX                    int
	Path, Label, Full, Value, Href, Profile string
}

// lineChart là các đường theo giờ. Trục đứng từ 0 tới Max. Legend chỉ bật khi từ hai đường; Twin là cùng số dạng bảng,
// cho người không rê chuột được hay không phân biệt được màu.
type lineChart struct {
	Width, Height, Left, Bottom, Right, Top int
	Max, First, Last                        string
	Series                                  []series
	Legend                                  bool
	Twin                                    tableChart
}

// series là một đường. Lines là các đoạn liền (chỗ thiếu số làm đứt đường), mỗi đoạn là thuộc tính points.
type series struct {
	Class, Name string
	Lines       []string
	Dots        []dot
}

// dot là một điểm có chú thích khi rê chuột. Điểm thường ẩn tới khi rê vào, để tám đường không thành một đám chấm; điểm
// đơn độc (hai bên không có số) thì luôn hiện, vì không có đoạn thẳng nào chỉ ra nó.
type dot struct {
	X, Y  string
	Title string
	Lone  bool
}

// tableChart là bảng HTML.
type tableChart struct {
	Columns []string
	Rows    [][]tableCell
	More    int
}

// tableCell là một ô bảng; Href khác rỗng ở ô bấm được. Filter khác rỗng khi chữ đã dẫn tới hồ sơ mà ô vẫn lọc được ở
// ô tìm: nó thành liên kết "lọc" đứng cạnh.
type tableCell struct{ Text, Href, Filter string }

// mapChart là bản đồ tô màu. Other là số của những mã không có trên bản đồ, gồm nhóm không rõ nước; Twin là cùng số dạng
// bảng.
type mapChart struct {
	Shapes []shape
	Other  []string
	Max    string
	Twin   tableChart
}

// shape là một nước đã tô bậc Class (l0 không có số, l1 tới l4 nhiều dần).
type shape struct{ D, Class, Title, Href string }

// seenHeads là tên cột của bảng ô "seen" trên web, theo tên cột của dashboard.
var seenHeads = map[string]string{"src_endpoint.ip": "Địa chỉ nguồn", "first_seen": "Lần đầu", "last_seen": "Lần cuối"}

// drawSeen vẽ bảng của một ô "seen": hai mốc giờ in theo múi người xem, địa chỉ nguồn dẫn tới hồ sơ của nó. Không có liên
// kết sang ô tìm kiếm vì ô này không chạy câu nào (p.Plan nil). Bảng rỗng nói "chưa thấy", còn vì sao (chưa thấy bao giờ
// hay đang gom) thì dòng ghi chú của ô nói (seenNote).
func drawSeen(p api.DashboardPanel, zone *time.Location) chart {
	if len(p.Rows) == 0 {
		return chart{Empty: "Chưa thấy lần nào trong lịch sử."}
	}
	t := &tableChart{}
	for _, c := range p.Columns {
		t.Columns = append(t.Columns, seenHeads[c])
	}
	for _, row := range p.Rows {
		cells := make([]tableCell, len(row))
		for i, v := range row {
			cells[i] = tableCell{Text: v}
			if when, err := time.Parse(time.RFC3339Nano, v); err == nil {
				cells[i].Text = when.In(zone).Format(eventTime)
			} else if profile := profileLink(p.Columns[i], v); profile != "" {
				cells[i].Href = profile
			}
		}
		t.Rows = append(t.Rows, cells)
	}
	return chart{Table: t}
}

// seenNote là các câu dưới ô "seen": lịch sử có từ ngày nào hay đang gom, còn địa chỉ chưa hiện, và bảng từng đầy.
func seenNote(info *api.DashboardSeenInfo, zone *time.Location) string {
	note := "Đang gom lịch sử."
	if !info.Since.IsZero() {
		note = "Lịch sử từ " + info.Since.In(zone).Format("02/01/2006") + "."
	}
	if info.More {
		note += " Chỉ hiện 50 địa chỉ mới nhất."
	}
	if info.Gap {
		note += " Bảng từng đầy, nên lần đầu của vài giá trị có thể muộn hơn thật."
	}
	return note
}

// drawPanel dựng hình của ô p theo kiểu vẽ tệp trang khai. zone là múi giờ người xem, cho nhãn giờ và cho hai mốc của
// liên kết. Bảng không hợp kiểu vẽ thì Problem nói thiếu gì, không đoán.
func drawPanel(p api.DashboardPanel, zone *time.Location) chart {
	switch p.Spec.Viz {
	case api.DashboardNumber:
		return drawNumber(p)
	case api.DashboardBar:
		return drawBars(p, zone)
	case api.DashboardLine:
		return drawLine(p, zone)
	case api.DashboardTable:
		if p.Spec.Seen != nil {
			return drawSeen(p, zone)
		}
		return drawTable(p, zone)
	case api.DashboardMap:
		return drawMap(p, zone)
	case api.DashboardAttack:
		// Ô này không có bảng số: attackPanels điền lưới độ phủ, nơi gọi không đưa nó tới đây.
	}
	return chart{Problem: "Kiểu vẽ này chưa vẽ được."}
}

// drawNumber vẽ ô số: ô đầu của dòng duy nhất, hay với "of" là phần trên tổng kèm cả hai số.
func drawNumber(p api.DashboardPanel) chart {
	if len(p.Rows) != 1 || len(p.Columns) == 0 {
		return chart{Problem: "Ô số cần câu trả đúng một dòng."}
	}
	n := &numberChart{Value: p.Rows[0][0]}
	if n.Value == "" {
		n.Value = notMeasured
	}
	if p.Spec.Of == "" {
		return chart{Number: n}
	}
	whole := ""
	for i, c := range p.Columns {
		if c == p.Spec.Of {
			whole = p.Rows[0][i]
		}
	}
	part, errPart := strconv.ParseFloat(p.Rows[0][0], 64)
	total, errTotal := strconv.ParseFloat(whole, 64)
	if errPart != nil || errTotal != nil || total == 0 {
		n.Value = notMeasured
		if errTotal == nil {
			n.Sample = "trên " + whole
		}
		return chart{Number: n}
	}
	n.Value, n.Sample = ratioText(part*100/total), p.Rows[0][0]+" / "+whole
	return chart{Number: n}
}

// ratioText viết một tỉ lệ phần trăm một chữ số. Có nhưng rất nhỏ thì "<0,1%", để không đọc thành không có gì.
func ratioText(v float64) string {
	r := math.Round(v*10) / 10
	if r == 0 && v > 0 {
		return "<0,1%"
	}
	return strings.Replace(strconv.FormatFloat(r, 'f', -1, 64), ".", ",", 1) + "%"
}

// labelled trả cặp (nhãn, số) của bảng cho cột ngang và bản đồ: cột đầu là nhãn, cột hai là số không âm; số trống là 0
// độ dài nhưng vẫn ghi "chưa đo".
func labelled(p api.DashboardPanel) ([]float64, string) {
	if len(p.Columns) < 2 {
		return nil, "Ô này cần một cột nhãn rồi một cột số, ví dụ stats count() by một trường."
	}
	out := make([]float64, len(p.Rows))
	for i, row := range p.Rows {
		if row[1] == "" {
			continue
		}
		v, err := strconv.ParseFloat(row[1], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Sprintf("Cột thứ hai (%s) phải là số.", p.Columns[1])
		}
		out[i] = max(v, 0)
	}
	return out, ""
}

// drawBars vẽ cột ngang theo thứ tự câu trả, maxBars dòng đầu.
func drawBars(p api.DashboardPanel, zone *time.Location) chart {
	values, problem := labelled(p)
	if problem != "" {
		return chart{Problem: problem}
	}
	if len(p.Rows) == 0 {
		return chart{Empty: noMatch}
	}
	width := unit * p.Spec.Width
	labelW := min(240, width*2/5)
	b := &barChart{Width: width, ValueX: width, More: max(0, len(p.Rows)-maxBars)}
	rows := p.Rows[:min(len(p.Rows), maxBars)]
	peak := 0.0
	for i := range rows {
		peak = max(peak, values[i])
	}
	for i, row := range rows {
		w := 0
		if peak > 0 {
			w = int(math.Round(values[i] / peak * float64(width-labelW-valueRoom)))
		}
		if values[i] > 0 {
			w = max(w, 2) // một số khác 0 luôn thấy được
		}
		value := row[1]
		if value == "" {
			value = notMeasured
		}
		label := row[0]
		if label == "" {
			label = "(trống)"
		}
		b.Bars = append(b.Bars, bar{
			TextY: i*barRow + 13, Width: w, ValueX: labelW + w + 6, Path: barPath(labelW, i*barRow, w),
			Label: clip(label, max(8, labelW/charWidth-1)), Full: label, Value: value,
			Href: drill(p, row[0], true, zone), Profile: profileLink(p.Columns[0], row[0]),
		})
	}
	b.Height = max(barRow, len(rows)*barRow)
	return chart{Bars: b}
}

// barPath vẽ một cột ngang từ (x, y) dài w: vuông ở gốc, bo tròn ở đầu số liệu; w bằng 0 thì không vẽ gì.
func barPath(x, y, w int) string {
	if w <= 0 {
		return ""
	}
	r := min(barRadius, w)
	return fmt.Sprintf("M%d %dh%da%d %d 0 0 1 %d %dv%da%d %d 0 0 1 %d %dh%dz",
		x, y, w-r, r, r, r, r, barHeight-2*r, r, r, -r, r, -(w - r))
}

// clip cắt s còn nhiều nhất n chữ, thêm "…" khi cắt.
func clip(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}

// drill trả liên kết tới ô tìm kiếm với đúng câu lọc nhóm value của ô p, hay rỗng khi không có liên kết. counted đòi
// con số của nhóm là phép đếm sự kiện thường, để số trên hình khớp số sự kiện mở ra.
func drill(p api.DashboardPanel, value string, counted bool, zone *time.Location) string {
	if p.Plan == nil || p.Plan.Stats == nil || len(p.Columns) == 0 {
		return ""
	}
	if counted && (len(p.Plan.Stats.By) != 1 || p.Plan.Stats.Aggs[0].Fn != query.AggCount) {
		return ""
	}
	q, ok := query.Drill(p.Plan, p.Columns[0], value, p.From.In(zone), p.To.In(zone))
	if !ok {
		return ""
	}
	return "/search?q=" + url.QueryEscape(q)
}

// drawTable vẽ bảng, maxTableRows dòng đầu. Cột "percent" của top và rare bị bỏ: bảng không mang tổng, mà tỉ lệ nào cũng
// phải kèm cỡ mẫu. Ô nhóm đầu dòng dẫn tới ô tìm kiếm; ô máy, người, IP dẫn tới hồ sơ và giữ việc lọc thành liên kết
// "lọc". Bảng là danh sách sự kiện (có "time" và "event_id") thì ô giờ in theo múi người xem và dẫn tới trang sự kiện, còn cột event_id bị
// giấu: nó chỉ để dựng liên kết.
func drawTable(p api.DashboardPanel, zone *time.Location) chart {
	if len(p.Rows) == 0 {
		return chart{Empty: noMatch}
	}
	skip := -1
	if p.Plan != nil && p.Plan.Stats != nil && (p.Plan.Stats.Cmd == query.GatherTop || p.Plan.Stats.Cmd == query.GatherRare) {
		skip = slices.Index(p.Columns, "percent")
	}
	at, id := -1, -1
	if p.Plan != nil && p.Plan.ListsEvents() {
		at, id = slices.Index(p.Columns, "time"), slices.Index(p.Columns, "event_id")
	}
	if at < 0 || id < 0 {
		at, id = -1, -1
	}
	t := &tableChart{More: max(0, len(p.Rows)-maxTableRows)}
	for i, c := range p.Columns {
		if i != skip && i != id {
			t.Columns = append(t.Columns, c)
		}
	}
	for _, row := range p.Rows[:min(len(p.Rows), maxTableRows)] {
		var cells []tableCell
		for i, v := range row {
			if i == skip || i == id {
				continue
			}
			c := tableCell{Text: v}
			switch i {
			case at:
				if when, err := time.Parse(time.RFC3339Nano, v); err == nil {
					c = tableCell{Text: when.In(zone).Format(eventTime), Href: eventLink(row[id], v)}
				}
			case 0:
				c.Href = drill(p, v, false, zone)
			}
			if profile := profileLink(p.Columns[i], v); profile != "" {
				c.Href, c.Filter = profile, c.Href
			}
			cells = append(cells, c)
		}
		t.Rows = append(t.Rows, cells)
	}
	return chart{Table: t}
}

// drawLine vẽ đường theo giờ từ bảng của timechart: cột "time" rồi mỗi đường một cột. Ô trống làm đứt đường thay vì vẽ
// xuống 0.
func drawLine(p api.DashboardPanel, zone *time.Location) chart {
	if len(p.Columns) == 0 || p.Columns[0] != "time" {
		return chart{Problem: "Ô đường cần một câu timechart."}
	}
	if len(p.Columns)-1 > maxSeries {
		return chart{Problem: fmt.Sprintf("Câu có %d đường, nhiều hơn %d: thêm limit vào timechart.", len(p.Columns)-1, maxSeries)}
	}
	// "timechart … by" không khớp gì chỉ trả cột time: không phải câu sai, chỉ là không có đường nào.
	if len(p.Columns) == 1 || len(p.Rows) == 0 {
		return chart{Empty: noMatch}
	}
	times := make([]time.Time, len(p.Rows))
	values := make([][]float64, len(p.Rows))
	peak := 0.0
	for i, row := range p.Rows {
		at, err := time.Parse(time.RFC3339Nano, row[0])
		if err != nil {
			return chart{Problem: "Cột time không đọc được."}
		}
		times[i] = at
		values[i] = make([]float64, len(p.Columns)-1)
		for j := range values[i] {
			values[i][j] = math.NaN()
			if row[j+1] == "" {
				continue
			}
			v, err := strconv.ParseFloat(row[j+1], 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				return chart{Problem: fmt.Sprintf("Cột %s phải là số.", p.Columns[j+1])}
			}
			values[i][j] = max(v, 0)
			peak = max(peak, v)
		}
	}
	top := niceCeil(peak)
	width, height := unit*p.Spec.Width, lineRow*max(2, p.Spec.Height)
	l := &lineChart{
		Width: width, Height: height, Left: plotLeft, Bottom: height - plotBottom, Right: width - 4, Top: plotTop,
		Max: axisNumber(top), First: shortTime(times[0], zone), Last: shortTime(times[len(times)-1], zone),
		Legend: len(p.Columns) > 2,
	}
	x := func(i int) string {
		if len(times) == 1 {
			return coord(float64(l.Left+l.Right) / 2)
		}
		return coord(float64(l.Left) + float64(i)*float64(l.Right-l.Left)/float64(len(times)-1))
	}
	y := func(v float64) string { return coord(float64(l.Bottom) - v/top*float64(l.Bottom-l.Top)) }
	// Màu đi theo tên, không theo thứ hạng: xếp đường theo tên rồi gán màu, nên hai đường đổi hạng giữa hai lượt không đổi
	// màu cho nhau. "khác" đứng cuối, màu xám.
	order := make([]int, 0, len(p.Columns)-1)
	for j := range p.Columns[1:] {
		order = append(order, j)
	}
	slices.SortStableFunc(order, func(a, b int) int {
		na, nb := p.Columns[a+1], p.Columns[b+1]
		if (na == otherSeries) != (nb == otherSeries) {
			if na == otherSeries {
				return 1
			}
			return -1
		}
		return strings.Compare(na, nb)
	})
	for slot, j := range order {
		name := p.Columns[j+1]
		s := series{Class: "s" + strconv.Itoa(slot), Name: name}
		if name == otherSeries {
			s.Class = "other"
		}
		var segment []string
		flush := func() {
			// Đoạn một điểm vẽ thành hai điểm trùng nhau, để nét tròn đầu vẫn hiện.
			if len(segment) == 1 {
				segment = append(segment, segment[0])
			}
			if len(segment) > 0 {
				s.Lines = append(s.Lines, strings.Join(segment, " "))
			}
			segment = nil
		}
		for i := range times {
			v := values[i][j]
			if math.IsNaN(v) {
				flush()
				continue
			}
			segment = append(segment, x(i)+","+y(v))
			lone := (i == 0 || math.IsNaN(values[i-1][j])) && (i == len(times)-1 || math.IsNaN(values[i+1][j]))
			if lone || len(times) <= maxDots {
				title := name + " · " + shortTime(times[i], zone) + ": " + p.Rows[i][j+1]
				s.Dots = append(s.Dots, dot{X: x(i), Y: y(v), Title: title, Lone: lone})
			}
		}
		flush()
		l.Series = append(l.Series, s)
	}
	// Bảng đi kèm giữ những ô mới nhất.
	l.Twin = tableChart{Columns: p.Columns, More: max(0, len(p.Rows)-maxTwinRows)}
	for i := l.Twin.More; i < len(p.Rows); i++ {
		cells := []tableCell{{Text: shortTime(times[i], zone)}}
		for _, v := range p.Rows[i][1:] {
			if v == "" {
				v = notMeasured
			}
			cells = append(cells, tableCell{Text: v})
		}
		l.Twin.Rows = append(l.Twin.Rows, cells)
	}
	return chart{Line: l}
}

// axisNumber viết đỉnh trục đứng: đủ chữ số dưới 10.000, rút gọn từ đó (20K, 5M).
func axisNumber(v float64) string {
	switch {
	case v >= 1e9:
		return strconv.FormatFloat(v/1e9, 'f', -1, 64) + "B"
	case v >= 1e6:
		return strconv.FormatFloat(v/1e6, 'f', -1, 64) + "M"
	case v >= 1e4:
		return strconv.FormatFloat(v/1e3, 'f', -1, 64) + "K"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// niceCeil làm tròn lên số đẹp 1, 2, 5 nhân luỹ thừa 10 cho đỉnh trục đứng; 0 thành 1 để không chia cho 0.
func niceCeil(v float64) float64 {
	if v <= 1 {
		return 1
	}
	base := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 5} {
		if v <= m*base {
			return m * base
		}
	}
	return 10 * base
}

// coord viết một toạ độ với một chữ số thập phân.
func coord(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) }

// shortTime viết giờ ngắn theo múi người xem, cho nhãn trục và chú thích.
func shortTime(t time.Time, zone *time.Location) string { return t.In(zone).Format("02/01 15:04") }

// drawMap tô bản đồ: cột đầu là mã nước ISO 3166 hai chữ, cột hai là số. Bậc màu theo thang log, để một nước gửi áp đảo
// không làm mọi nước khác trông như trống. Mã không có trên bản đồ (nước nhỏ, mã lạ, nhóm không rõ nước) ghi ở Other,
// không bị mất.
func drawMap(p api.DashboardPanel, zone *time.Location) chart {
	values, problem := labelled(p)
	if problem != "" {
		return chart{Problem: problem}
	}
	if len(p.Rows) == 0 {
		return chart{Empty: noCountry}
	}
	byCode := map[string]int{}
	peak := 0.0
	for i, row := range p.Rows {
		byCode[strings.ToUpper(row[0])] = i
		peak = max(peak, values[i])
	}
	m := &mapChart{Max: strconv.FormatFloat(peak, 'f', -1, 64)}
	drawn := map[string]bool{}
	for _, c := range world {
		s := shape{D: c.d, Class: "l0", Title: c.name}
		if i, ok := byCode[c.code]; ok && c.code != "" {
			drawn[c.code] = true
			s.Title += ": " + p.Rows[i][1]
			if values[i] > 0 {
				level := 1
				if peak > 1 {
					level += min(3, int(4*math.Log(max(values[i], 1))/math.Log(peak)))
				}
				s.Class = "l" + strconv.Itoa(level)
				s.Href = drill(p, p.Rows[i][0], true, zone)
			}
		}
		m.Shapes = append(m.Shapes, s)
	}
	for _, row := range p.Rows {
		if drawn[strings.ToUpper(row[0])] {
			continue
		}
		code := row[0]
		if code == "" {
			code = "không rõ"
		}
		value := row[1]
		if value == "" {
			value = notMeasured
		}
		m.Other = append(m.Other, code+" "+value)
	}
	m.Twin = tableChart{Columns: p.Columns[:2], More: max(0, len(p.Rows)-maxTwinRows)}
	for _, row := range p.Rows[:min(len(p.Rows), maxTwinRows)] {
		m.Twin.Rows = append(m.Twin.Rows, []tableCell{{Text: row[0]}, {Text: row[1]}})
	}
	return chart{Map: m}
}

// panelNote nói số của ô là của lúc nào, theo giờ người xem.
func panelNote(p api.DashboardPanel, zone *time.Location) string {
	if p.At.IsZero() {
		return ""
	}
	at := localtime.Format(p.At, zone)
	if p.State == api.DashboardStale {
		return "Số cũ, tính lúc " + at
	}
	return "Tính lúc " + at
}
