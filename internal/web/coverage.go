package web

// Trang độ phủ ATT&CK (ADR-0059, LLD 13 mục 3.6): lưới chiến thuật × kỹ thuật, tô theo luật đang chạy và trường đã thấy,
// cùng bảng kênh Windows mà luật đọc. Số lấy từ api.Coverage, cùng bàn đọc với REST. Màu không phải dấu duy nhất: ô có
// luật còn ghi trạng thái bằng chữ, và "không có dữ liệu" gạch chéo, để người mù màu và bản in đen trắng đọc được.

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// coverageData là dữ liệu của trang độ phủ.
type coverageData struct {
	Measured                    bool
	MeasuredAt                  string // rỗng khi chưa đo lần nào
	Version, Copyright, License string
	Rules                       int // số luật đang chạy
	Covered, NoData, None       int // đếm kỹ thuật cha; kỹ thuật con đã tính vào cha
	Parents                     int
	Channels                    []coverageChannelRow
	Tactics                     []tacticColumn
	Unknown                     []string
	CanRules                    bool // có rules.read thì tên luật thành liên kết
}

// coverageChannelRow là một kênh Windows mà luật đang chạy đọc.
type coverageChannelRow struct {
	Name     string
	Rules    int
	LastSeen string // rỗng: không thấy trong 24 giờ
}

// tacticColumn là một cột của lưới.
type tacticColumn struct {
	Name  string
	Cells []techniqueCell
}

// techniqueCell là một ô kỹ thuật. State là "covered", "no_data", "none" hay "unmeasured", vừa là tên lớp CSS.
type techniqueCell struct {
	ID, Name, State, Label string
	Rules                  []ruleLink
	Count                  int // số luật, kể cả khi người xem không được thấy tên
	Subs                   []techniqueCell
}

// ruleLink là một luật trong ô; NoData đánh dấu luật chưa thoả được.
type ruleLink struct {
	ID, Name string
	NoData   bool
}

// coverageLabels là chữ của từng trạng thái; ô trống không ghi gì để lưới đỡ rối.
var coverageLabels = map[api.CoverageState]string{
	api.CoverageCovered: "có phủ", api.CoverageNoData: "có luật, không có dữ liệu", api.CoverageUnmeasured: "có luật, chưa đo",
}

// coverageClass đổi trạng thái thành tên lớp CSS và thứ tự xếp: có phủ trước, rồi thiếu dữ liệu, chưa đo, trống.
func coverageClass(state api.CoverageState) (string, int) {
	switch state {
	case api.CoverageCovered:
		return "covered", 0
	case api.CoverageNoData:
		return "no_data", 1
	case api.CoverageUnmeasured:
		return "unmeasured", 2
	case api.CoverageNone:
	}
	return "none", 3
}

// cellOf đổi một kỹ thuật thành ô.
func cellOf(t api.CoverageTechnique) techniqueCell {
	class, _ := coverageClass(t.State)
	cell := techniqueCell{ID: t.ID, Name: t.Name, State: class, Label: coverageLabels[t.State], Count: len(t.Rules)}
	for _, r := range t.Rules {
		if r.ID != "" {
			cell.Rules = append(cell.Rules, ruleLink{ID: r.ID, Name: r.Name, NoData: !r.HasData && t.State != api.CoverageUnmeasured})
		}
	}
	return cell
}

// coveragePage đổi số đo thành dữ liệu của trang: mỗi cột một chiến thuật, mỗi ô một kỹ thuật cha xếp theo trạng thái
// rồi mã, kỹ thuật con có luật nằm trong ô cha. Chỉ kỹ thuật con có luật được liệt kê: hơn bốn trăm kỹ thuật con trống
// làm lưới dài gấp ba mà không nói thêm gì.
func coveragePage(v api.CoverageView, zone *time.Location) coverageData {
	data := coverageData{
		Measured: v.Measured, Version: v.Version, Copyright: v.Copyright, License: v.License,
		Rules: v.Rules, Unknown: v.Grid.Unknown,
	}
	if !v.MeasuredUntil.IsZero() {
		data.MeasuredAt = localtime.Format(v.MeasuredUntil, zone)
	}
	for _, c := range v.Grid.Channels {
		row := coverageChannelRow{Name: c.Name, Rules: c.Rules}
		if !c.LastSeen.IsZero() {
			row.LastSeen = localtime.Format(c.LastSeen, zone)
		}
		data.Channels = append(data.Channels, row)
	}
	subs := map[string][]techniqueCell{}
	for _, t := range v.Grid.Techniques {
		if parent, _, sub := strings.Cut(t.ID, "."); sub && len(t.Rules) > 0 {
			subs[parent] = append(subs[parent], cellOf(t))
		}
	}
	columns := map[string][]api.CoverageTechnique{}
	for _, t := range v.Grid.Techniques {
		if strings.Contains(t.ID, ".") {
			continue
		}
		data.Parents++
		switch t.State {
		case api.CoverageCovered:
			data.Covered++
		case api.CoverageNone:
			data.None++
		case api.CoverageNoData, api.CoverageUnmeasured:
			data.NoData++
		}
		for _, tactic := range t.Tactics {
			columns[tactic] = append(columns[tactic], t)
		}
	}
	for _, tactic := range v.Tactics {
		list := columns[tactic.Shortname]
		slices.SortStableFunc(list, func(a, b api.CoverageTechnique) int {
			_, x := coverageClass(a.State)
			_, y := coverageClass(b.State)
			return cmp.Or(cmp.Compare(x, y), cmp.Compare(a.ID, b.ID))
		})
		col := tacticColumn{Name: tactic.Name}
		for _, t := range list {
			cell := cellOf(t)
			cell.Subs = subs[t.ID]
			col.Cells = append(col.Cells, cell)
		}
		data.Tactics = append(data.Tactics, col)
	}
	return data
}

// coverage là GET /coverage.
func (s *Site) coverage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	got, err := s.coverageDesk.Coverage(r.Context(), who)
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	data := coveragePage(got, localtime.Zone(who.TimeZone))
	data.CanRules = who.Allows(auth.RulesRead)
	s.render(w, r, http.StatusOK, s.pages.coverage, view{Title: "Độ phủ ATT&CK", Who: who, Data: data})
}
