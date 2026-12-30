package coverage

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
)

// Phép tính độ phủ (LLD 13 mục 3.6). Hàm thuần: luật đang chạy, nhóm sự kiện đã thấy và bảng ATT&CK vào, trạng thái từng
// kỹ thuật ra. Một luật "có dữ liệu" khi có ít nhất một nhóm mang mọi trường nó khai cần, và bộ lọc của nó có thể khớp một
// sự kiện của nhóm (query.Plan.CanMatch). Đó là câu trả lời "trường từng tới", không phải "giá trị luật tìm có thể xuất
// hiện": sai về phía tô thừa ở giá trị, sai về phía báo thiếu ở trường bị cắt vì trần.

// channelField là trường mang kênh Windows.
const channelField = "unmapped.Channel"

// State là trạng thái của một kỹ thuật; chuỗi đi ra REST và web.
type State string

// Ba trạng thái (ADR-0059).
const (
	Covered State = "covered" // có luật đang chạy thoả được trên dữ liệu đã tới
	NoData  State = "no_data" // có luật đang chạy, không luật nào có dữ liệu
	None    State = "none"    // không luật nào
)

// Rule là phần của một luật đang chạy mà phép tính cần. Người gọi chỉ đưa luật đang chạy (record hay alert) và biên dịch
// được.
type Rule struct {
	ID        string
	Name      string
	Technique []string // "T1110", "T1059.001"
	Requires  []string // trường luật khai là phải có
	Plan      *query.Plan
}

// RuleState là một luật của một kỹ thuật và việc nó đã có dữ liệu chưa.
type RuleState struct {
	ID      string
	Name    string
	HasData bool
}

// TechniqueState là một kỹ thuật của bảng cùng trạng thái. Luật của kỹ thuật con được tính cả vào kỹ thuật cha.
type TechniqueState struct {
	Technique
	State State
	Rules []RuleState // theo thứ tự luật đưa vào
}

// ChannelState là một kênh Windows mà luật đang chạy đọc (TD-110): collector thiếu một kênh thì mọi luật của kênh đó im,
// dù các kênh khác vẫn chảy.
type ChannelState struct {
	Name     string // như luật viết
	Rules    int
	LastSeen time.Time // zero: không thấy trong quãng
}

// Grid là kết quả của Compute.
type Grid struct {
	Techniques []TechniqueState // mọi kỹ thuật của bảng, theo id
	Channels   []ChannelState   // theo tên
	Unknown    []string         // id kỹ thuật mà luật nêu nhưng bảng không có, đã xếp
}

// Compute tính lưới độ phủ. groups là nhóm người xem được phép thấy, trong quãng Window. Không sửa đối số nào, gọi đồng
// thời được.
func Compute(a *Attack, rules []Rule, groups []Group) Grid {
	has := make([]map[string]bool, len(groups))
	for i, g := range groups {
		has[i] = make(map[string]bool, len(g.Fields)+1)
		for _, f := range g.Fields {
			has[i][f] = true
		}
		if g.Parser != "" {
			has[i]["parser"] = true
		}
	}
	byTechnique := map[string][]RuleState{}
	for _, r := range rules {
		state := RuleState{ID: r.ID, Name: r.Name}
		for i, g := range groups {
			if satisfies(r, g, has[i]) {
				state.HasData = true
				break
			}
		}
		ids := map[string]bool{}
		for _, id := range r.Technique {
			ids[id] = true
			if parent, _, sub := strings.Cut(id, "."); sub {
				ids[parent] = true
			}
		}
		for id := range ids {
			byTechnique[id] = append(byTechnique[id], state)
		}
	}
	out := Grid{Techniques: make([]TechniqueState, len(a.Techniques)), Channels: channels(rules, groups)}
	for i, t := range a.Techniques {
		ts := TechniqueState{Technique: t, State: None, Rules: byTechnique[t.ID]}
		if len(ts.Rules) > 0 {
			ts.State = NoData
			if slices.ContainsFunc(ts.Rules, func(r RuleState) bool { return r.HasData }) {
				ts.State = Covered
			}
		}
		out.Techniques[i] = ts
		delete(byTechnique, t.ID)
	}
	out.Unknown = slices.Sorted(maps.Keys(byTechnique))
	return out
}

// satisfies báo luật r có thể khớp một sự kiện của nhóm g; has là tập trường của g.
func satisfies(r Rule, g Group, has map[string]bool) bool {
	for _, name := range r.Requires {
		// Trường mà sự kiện nào cũng mang thì không cần thấy.
		if f, ok := query.FieldByName(name); ok && !f.MayBeMissing() {
			continue
		}
		if !has[name] {
			return false
		}
	}
	known := map[string]string{"source_id": g.SourceID}
	if g.Channel != "" {
		known[channelField] = g.Channel
	}
	return r.Plan.CanMatch(query.Group{
		Class: g.Class, Parser: g.Parser,
		Value: func(name string) (string, bool) {
			v, ok := known[name]
			return v, ok
		},
		Has: func(name string) bool { return has[name] },
	})
}

// channels liệt kê các kênh Windows mà bộ lọc của luật đòi đích danh, cùng số luật và lần cuối kênh đó có sự kiện. Tên so
// gập A–Z, như phép "=" của câu.
func channels(rules []Rule, groups []Group) []ChannelState {
	byName := map[string]*ChannelState{}
	for _, r := range rules {
		mine := map[string]bool{}
		for _, name := range r.Plan.Equals(channelField) {
			key := strings.ToLower(name)
			if mine[key] {
				continue
			}
			mine[key] = true
			if byName[key] == nil {
				byName[key] = &ChannelState{Name: name}
			}
			byName[key].Rules++
		}
	}
	for _, g := range groups {
		if c := byName[strings.ToLower(g.Channel)]; c != nil && g.LastSeen.After(c.LastSeen) {
			c.LastSeen = g.LastSeen
		}
	}
	var out []ChannelState
	for _, key := range slices.Sorted(maps.Keys(byName)) {
		out = append(out, *byName[key])
	}
	return out
}
