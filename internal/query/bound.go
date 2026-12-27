package query

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Bound là một mốc giờ viết trong câu (earliest=, latest=) hay trong yêu cầu: "now", lùi một khoảng,
// hay giờ tuyệt đối. Giữ cả chữ đã viết để in lại câu đúng như vậy.
type Bound struct {
	Text string        // như viết; "now" viết thường
	At   time.Time     // giờ tuyệt đối; zero khi tương đối
	Ago  time.Duration // lùi từ now khi At zero; 0 là now
}

// Resolve trả giờ của mốc tính từ now.
func (b Bound) Resolve(now time.Time) time.Time {
	if !b.At.IsZero() {
		return b.At
	}
	return now.Add(-b.Ago)
}

// agoRe là dạng lùi một khoảng: -15s, -15m, -24h, -7d, -4w.
var agoRe = regexp.MustCompile(`^-([1-9][0-9]*)([a-zA-Z]+)$`)

// boundUnits là độ dài của mỗi đơn vị. d và w là khoảng cố định, không theo lịch.
var boundUnits = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}

// maxAgo là khoảng lùi dài nhất. Không có trần thì "-999999d" tràn int64 và thành một giờ trong tương lai.
const maxAgo = 100 * 365 * 24 * time.Hour

// Các lỗi của ParseBound.
var (
	errUnit = errors.New("unknown time unit")
	errFar  = errors.New("the time is too far back")
	errTime = errors.New("not a time")
)

// ParseBound đọc một mốc giờ. Giờ tuyệt đối theo RFC 3339, từ năm 1970 tới 2100: ngoài đó gần như
// chắc chắn là gõ nhầm, và cột time của kho không giữ được.
func ParseBound(s string) (Bound, error) {
	if strings.EqualFold(s, "now") {
		return Bound{Text: "now"}, nil
	}
	if strings.HasPrefix(s, "-") {
		m := agoRe.FindStringSubmatch(s)
		if m == nil {
			return Bound{}, errTime
		}
		unit, ok := boundUnits[m[2]]
		if !ok {
			return Bound{}, errUnit
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n > int64(maxAgo/unit) {
			return Bound{}, errFar
		}
		return Bound{Text: s, Ago: time.Duration(n) * unit}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 1970 || t.Year() > 2100 {
		return Bound{}, errTime
	}
	return Bound{Text: s, At: t}, nil
}
