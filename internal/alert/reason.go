package alert

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// digits là một số nguyên viết trần được: chỉ chữ số, không có gì để thoát.
var digits = regexp.MustCompile(`^[0-9]+$`)

// Reason là câu nói vì sao cảnh báo kêu, dựng lúc đọc từ các cột của nó nên không bao giờ lệch dữ
// liệu (LLD 04 mục 3.4). Câu luôn nằm trên một dòng. Giá trị thực thể do người ghi log đặt được, nên
// chữ viết trong ngoặc kép bằng strconv.Quote (mã điều khiển thành \x1b…, T-42); địa chỉ IP và số
// viết trần. Giờ là UTC, RFC 3339: câu này đi trong JSON của REST, thứ không đổi theo múi giờ của bản
// cài (ADR-0048). Trang web dùng ReasonIn.
func (a Alert) Reason() string {
	return a.reason(func(t time.Time) string { return t.UTC().Format(time.RFC3339) })
}

// ReasonIn là cùng câu đó cho người đọc: mọi mốc theo giờ loc, kèm độ lệch, ví dụ "28/12 09:06 +07:00".
func (a Alert) ReasonIn(loc *time.Location) string {
	return a.reason(func(t time.Time) string { return localtime.Format(t, loc) })
}

// reason dựng câu, viết mỗi mốc thời gian bằng at.
func (a Alert) reason(at func(time.Time) string) string {
	entity := make([]string, len(a.Entity))
	for i, e := range a.Entity {
		entity[i] = e.Name + " = " + literal(e.Value)
	}
	// Tệp luật được viết câu truy vấn trên nhiều dòng; ở đây xuống dòng thành một dấu cách.
	query := strings.TrimSpace(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(a.RuleQuery))
	// Cảnh báo đã gộp đếm cả các cửa sổ sau; chỉ nêu cửa sổ tạo ra nó thì người đọc tưởng mọi sự kiện nằm trong đó.
	window := "trong cửa sổ " + at(a.WindowStart) + "–" + at(a.WindowEnd)
	if a.MergedWindows > 0 {
		window += " và " + strconv.Itoa(a.MergedWindows) + " cửa sổ khác cũng khớp"
	}
	// Cảnh báo phát hiện muộn có "cửa sổ" là quãng từ lúc bản danh sách được tạo tới lúc dò, không chứa sự kiện nào của
	// nó (ADR-0062). Nói "trong cửa sổ" ở đó là nói sai; câu nói thẳng nó đến từ đâu.
	if a.RunKind == RunBackmatch {
		window = "phát hiện muộn khi dò lại log đã lưu theo danh sách cập nhật lúc " + at(a.WindowStart)
	}
	sources := strings.Join(a.SourceIDs, ", ")
	// Người đọc một cảnh báo "mới" từng được nhận cần biết vì sao nó quay lại (ADR-0047). Nhận lại rồi thì thôi nói.
	if a.Status == StatusNew && len(a.ReturnedSources) > 0 {
		sources += ". Thêm nguồn " + strings.Join(a.ReturnedSources, ", ") + ", trước đó " + a.AcknowledgedBy + " đã nhận"
	}
	// Luật "ít hơn N": người đọc cần biết điều cảnh báo nói không còn đúng với dữ liệu đã có đủ.
	if a.Recount > 0 {
		sources += ". Log tới muộn: cửa sổ đầu tính lại ra " + strconv.FormatInt(a.Recount, 10) + " sự kiện, không còn khớp"
	}
	return fmt.Sprintf("Luật %s (bản %d) thấy %d sự kiện có %s, từ %s tới %s, %s, từ nguồn %s. Điều kiện của luật: %s",
		strconv.Quote(a.RuleName), a.RuleVersion, a.EventCount, strings.Join(entity, " và "),
		at(a.FirstEventTime), at(a.LastEventTime), window, sources, query)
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
