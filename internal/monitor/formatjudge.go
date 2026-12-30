package monitor

import (
	"slices"
	"time"
)

// Tệp này là phần thuần của việc báo đổi định dạng (LLD 11e mục 3 và 4): xét số đếm của một nguồn, và đếm dòng có khoá lạ.
// Không đụng kho nào và không đọc đồng hồ, nên mọi ngưỡng thử được bằng bảng ca trong make check.

const (
	// FormatSkew là độ lệch giữa giờ ghi trong log và giờ nhận từ đó một dòng được tính là lệch giờ (ca nano 23).
	FormatSkew = 30 * time.Minute

	// minSample là số dòng mà giờ vừa qua và mốc bảy ngày phải cùng có thì mới xét: dưới đó một tỉ lệ nhảy theo từng dòng.
	minSample = 200
	// minCoreLines là số dòng được đòi trường cốt lõi mà dưới đó trường không được xét; minSkewLines cũng vậy cho giờ lệch.
	// Thấp hơn minSample vì giờ lệch và trường mất là chuyện của gần như mọi dòng, không phải một tỉ lệ nhỏ.
	minCoreLines = 20
	minSkewLines = 20

	// Ngưỡng vào và ra khác nhau (có trễ), để một tỉ lệ lượn quanh một ngưỡng báo đúng một lần vào và một lần ra.
	coreUsual  = 0.90 // mốc phải trên mức này thì trường mới được coi là vốn có
	coreLost   = 0.50 // giờ vừa qua dưới mức này là mất
	coreBack   = 0.80 // trường đã mất phải về tới mức này
	riseEnter  = 0.30 // tỉ lệ dòng không hiểu hay khoá lạ tăng chừng này so với mốc thì báo
	riseExit   = 0.15 // và còn tăng dưới chừng này thì thôi
	skewEnter  = 0.80
	skewExit   = 0.50
	classField = "class_uid" // trường cốt lõi ngầm: dòng được xếp lớp (mục 3.1)

	// maxKeys là số khoá unmapped đã biết của một nguồn; tới đó thì tín hiệu khoá lạ tắt cho nguồn đó.
	maxKeys = 500
	// keyFresh là quãng một khoá vừa thấy lần đầu còn được tính là lạ, để khoá đi cùng mọi dòng kịp đẩy tỉ lệ một giờ lên.
	keyFresh = time.Hour
)

// formatWindow là số đếm cộng lại của một cửa sổ. Nó cũng là thứ được đóng băng vào trạng thái làm mốc, nên có thẻ JSON.
type formatWindow struct {
	Events     uint64            `json:"events"`
	Unparsed   uint64            `json:"unparsed"`
	Expected   uint64            `json:"expected"`
	Classified uint64            `json:"classified"`
	Strange    uint64            `json:"strange"`
	Skewed     uint64            `json:"skewed"`
	SkewMedian int64             `json:"skew_median,omitempty"` // giây; chỉ có nghĩa ở cửa sổ một khoảng
	Core       map[string]uint64 `json:"core,omitempty"`
}

// Share là một tỉ lệ của giờ vừa qua cạnh tỉ lệ của mốc.
type Share struct {
	Now  float64 `json:"now"`
	Base float64 `json:"base"`
}

// FieldDrop là một trường cốt lõi đã mất.
type FieldDrop struct {
	Field string `json:"field"`
	Share
}

// Skew là phần dòng lệch giờ và trung vị độ lệch của chúng, tính bằng giây.
type Skew struct {
	Share   float64 `json:"share"`
	Seconds int64   `json:"seconds"`
}

// Findings là những gì đang sai ở một nguồn. Trường nil hay rỗng là tín hiệu đó không sai.
type Findings struct {
	Unparsed *Share      `json:"unparsed,omitempty"`
	Strange  *Share      `json:"strange,omitempty"`
	Fields   []FieldDrop `json:"fields,omitempty"`
	Skew     *Skew       `json:"skew,omitempty"`
}

// formatState là một dòng của siem.source_format_state: những gì phải nhớ giữa hai lượt.
type formatState struct {
	Parser   string // dấu của parser đang được đếm
	Learned  uint64 // số dòng đã dùng để học khoá
	Thin     bool
	Drifting bool
	Skewed   bool
	Baseline *formatWindow // mốc đóng băng; khác nil đúng khi Drifting
	Findings Findings
	Entered  *time.Time
}

// ratio là part trên whole, 0 khi whole là 0.
func ratio(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

// judge xét một nguồn và trả trạng thái mới. hour là giờ vừa qua, latest là khoảng 5 phút mới nhất có dòng trong giờ đó,
// base là mốc bảy ngày tính từ các khoảng không bị đánh dấu, core là trường cốt lõi mà parser đang khai. Nguồn đang đổi
// được so với mốc đã đóng băng của nó, không so với base. Hàm không sửa old; Entered của trạng thái mới do người gọi đặt.
func judge(old formatState, hour, latest, base formatWindow, core []string) formatState {
	next := old
	next.judgeSkew(hour, latest)

	ref := base
	if old.Drifting && old.Baseline != nil {
		ref = *old.Baseline
	}
	// Chưa đủ mẫu thì giữ nguyên đang đổi hay không: nguồn im không phải là nguồn đã sửa.
	if next.Thin = hour.Events < minSample || ref.Events < minSample; next.Thin {
		return next
	}
	next.Findings.Unparsed = rise(old.Findings.Unparsed, ratio(hour.Unparsed, hour.Events), ratio(ref.Unparsed, ref.Events))
	next.Findings.Strange = rise(old.Findings.Strange, ratio(hour.Strange, hour.Events), ratio(ref.Strange, ref.Events))
	next.Findings.Fields = drops(old.Findings.Fields, hour, ref, core)
	next.Drifting = next.Findings.Unparsed != nil || next.Findings.Strange != nil || len(next.Findings.Fields) > 0
	switch {
	case !next.Drifting:
		next.Baseline = nil
	case !old.Drifting:
		next.Baseline = &ref
	}
	return next
}

// rise xét một tỉ lệ mà tăng là xấu. old khác nil là đang báo, nên chỉ thôi khi đã xuống dưới ngưỡng ra.
func rise(old *Share, now, base float64) *Share {
	limit := riseEnter
	if old != nil {
		limit = riseExit
	}
	if now-base < limit {
		return nil
	}
	return &Share{Now: now, Base: base}
}

// drops trả các trường cốt lõi đang mất, xếp theo thứ tự của core rồi tới class_uid. old là danh sách đang báo: trường ở
// đó ở lại cho tới khi về tới coreBack; trường parser không còn khai thì tự rơi ra. Parser không khai core thì không có
// trường ngầm class_uid: nó chỉ ra Base Event, không bao giờ xếp lớp.
func drops(old []FieldDrop, hour, ref formatWindow, core []string) []FieldDrop {
	if len(core) == 0 {
		return nil
	}
	var out []FieldDrop
	for _, field := range append(slices.Clone(core), classField) {
		have, of, usual, usualOf := hour.Core[field], hour.Expected, ref.Core[field], ref.Expected
		if field == classField {
			have, of, usual, usualOf = hour.Classified, hour.Events, ref.Classified, ref.Events
		}
		i := slices.IndexFunc(old, func(d FieldDrop) bool { return d.Field == field })
		if of < minCoreLines {
			if i >= 0 {
				out = append(out, old[i])
			}
			continue
		}
		now, was := ratio(have, of), ratio(usual, usualOf)
		if i >= 0 && now < coreBack || i < 0 && was > coreUsual && now < coreLost {
			out = append(out, FieldDrop{Field: field, Now: now, Base: was})
		}
	}
	return out
}

// judgeSkew xét giờ lệch. Không cần mốc: múi giờ khai sai là sai từ dòng đầu. Vào còn đòi khoảng mới nhất cũng lệch, để một
// đợt gửi bù ngắn không kêu.
func (s *formatState) judgeSkew(hour, latest formatWindow) {
	if hour.Events < minSkewLines {
		return
	}
	share := ratio(hour.Skewed, hour.Events)
	switch {
	case s.Skewed && share < skewExit:
		s.Skewed, s.Findings.Skew = false, nil
		return
	case !s.Skewed && (share < skewEnter || ratio(latest.Skewed, latest.Events) < skewEnter):
		return
	}
	found := Skew{Share: share, Seconds: latest.SkewMedian}
	if latest.Skewed == 0 && s.Findings.Skew != nil {
		found.Seconds = s.Findings.Skew.Seconds // khoảng mới nhất không có dòng lệch nào: giữ độ lệch đã biết
	}
	s.Skewed, s.Findings.Skew = true, &found
}

// strangeLines đếm số dòng mang khoá lạ trong một khoảng bắt đầu lúc bucket, và trả các khoá cần ghi: băm khoá tới lần đầu
// thấy. known là khoá đã biết của nguồn và được cập nhật tại chỗ, để khoảng sau trong cùng lượt thấy những gì khoảng trước
// vừa học; st.Learned cũng tăng khi đang học.
//
// Đang học (dưới minSample dòng) thì mọi khoá được ghi là có từ trước và không dòng nào lạ. Nguồn đang đổi thì không học
// thêm, để sự cố không tự đóng. Đủ maxKeys khoá thì tín hiệu tắt.
func strangeLines(known map[int64]time.Time, st *formatState, bucket time.Time, events uint64, shapes []KeyShape) (strange uint64, seen map[int64]time.Time) {
	learning := st.Learned < minSample
	if learning {
		st.Learned += events
	}
	full := len(known) >= maxKeys
	seen = map[int64]time.Time{}
	for _, shape := range shapes {
		odd := false
		for _, key := range shape.Keys {
			first, ok := known[key]
			if !ok {
				odd = odd || !learning
				if len(known) >= maxKeys || st.Drifting && !learning {
					continue
				}
				first = bucket
				if learning {
					first = time.Unix(0, 0).UTC()
				}
				known[key] = first
			} else {
				odd = odd || !learning && first.After(bucket.Add(-keyFresh))
			}
			seen[key] = first
		}
		if odd && !full {
			strange += shape.Events
		}
	}
	return strange, seen
}
