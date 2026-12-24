package alert

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// digits là một số nguyên viết trần được: chỉ chữ số, không có gì để thoát.
var digits = regexp.MustCompile(`^[0-9]+$`)

// Reason là câu nói vì sao cảnh báo kêu, dựng lúc đọc từ các cột của nó nên không bao giờ lệch dữ
// liệu (LLD 04 mục 3.4). Câu luôn nằm trên một dòng. Giá trị thực thể do người ghi log đặt được, nên
// chữ viết trong ngoặc kép bằng strconv.Quote (mã điều khiển thành \x1b…, T-42); địa chỉ IP và số
// viết trần.
func (a Alert) Reason() string {
	entity := make([]string, len(a.Entity))
	for i, e := range a.Entity {
		entity[i] = e.Name + " = " + literal(e.Value)
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	// Tệp luật được viết câu truy vấn trên nhiều dòng; ở đây xuống dòng thành một dấu cách.
	query := strings.TrimSpace(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(a.RuleQuery))
	return fmt.Sprintf("Luật %s (bản %d) thấy %d sự kiện có %s, từ %s tới %s, trong cửa sổ %s–%s, từ nguồn %s. Điều kiện của luật: %s",
		strconv.Quote(a.RuleName), a.RuleVersion, a.EventCount, strings.Join(entity, " và "),
		at(a.FirstEventTime), at(a.LastEventTime), at(a.WindowStart), at(a.WindowEnd),
		strings.Join(a.SourceIDs, ", "), query)
}

// literal viết một giá trị thực thể: địa chỉ IP và số nguyên viết trần, còn lại trong ngoặc kép.
// Địa chỉ có zone ("fe80::1%eth0") cũng trong ngoặc kép: netip nhận mọi ký tự sau dấu %.
func literal(v string) string {
	if digits.MatchString(v) {
		return v
	}
	if ip, err := netip.ParseAddr(v); err == nil && ip.Zone() == "" {
		return v
	}
	return strconv.Quote(v)
}
