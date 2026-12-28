package web

import (
	"slices"
	"strings"
)

// So hai phiên bản của một tệp luật theo dòng (LLD 09 mục 3.10). Tự viết vì tệp nhỏ và thư viện chuẩn không có; cách
// làm là "dãy con chung dài nhất": dòng thuộc dãy đó là dòng giữ nguyên, còn lại là bị bỏ hay được thêm.

// maxDiffCells là trần số ô của bảng quy hoạch động. Tệp luật tối đa 64 KiB nhưng có thể gồm hàng chục nghìn dòng ngắn,
// mà bảng lớn theo tích số dòng hai bản: quá trần thì phần khác nhau được hiện là bỏ cả rồi thêm cả.
const maxDiffCells = 4_000_000

// diffLine là một dòng của phép so.
type diffLine struct {
	Mark  string // "-" chỉ có ở bản cũ, "+" chỉ có ở bản mới, " " giữ nguyên
	Class string // lớp CSS: "del", "add" hay "same"
	Text  string
}

// kept dựng dòng giữ nguyên ở cả hai bản.
func kept(text string) diffLine { return diffLine{Mark: " ", Class: "same", Text: text} }

// removed dựng dòng chỉ có ở bản cũ.
func removed(text string) diffLine { return diffLine{Mark: "-", Class: "del", Text: text} }

// added dựng dòng chỉ có ở bản mới.
func added(text string) diffLine { return diffLine{Mark: "+", Class: "add", Text: text} }

// splitLines cắt một tệp thành dòng. Xuống dòng kiểu Windows và dòng trống cuối tệp không tính là khác nhau.
func splitLines(s string) []string {
	s = strings.TrimSuffix(lf(s), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// diffLines trả các dòng của old và cur ghép lại: giữ đúng thứ tự của cả hai bản, chỗ khác nhau thì dòng bỏ đứng trước
// dòng thêm.
//
// Phần đầu và phần cuối giống nhau được cắt trước, vì một lần sửa luật thường chỉ đổi vài dòng: bảng quy hoạch động khi
// đó chỉ lớn theo chỗ đã đổi.
func diffLines(old, cur []string) []diffLine {
	head := 0
	for head < len(old) && head < len(cur) && old[head] == cur[head] {
		head++
	}
	tail := 0
	for tail < len(old)-head && tail < len(cur)-head && old[len(old)-1-tail] == cur[len(cur)-1-tail] {
		tail++
	}
	out := make([]diffLine, 0, len(old)+len(cur)-head-tail)
	for _, line := range old[:head] {
		out = append(out, kept(line))
	}
	out = append(out, diffMiddle(old[head:len(old)-tail], cur[head:len(cur)-tail])...)
	for _, line := range old[len(old)-tail:] {
		out = append(out, kept(line))
	}
	return out
}

// diffMiddle so hai đoạn không còn phần đầu hay cuối chung.
func diffMiddle(a, b []string) []diffLine {
	n, m := len(a), len(b)
	var out []diffLine
	if (n+1)*(m+1) > maxDiffCells {
		for _, line := range a {
			out = append(out, removed(line))
		}
		for _, line := range b {
			out = append(out, added(line))
		}
		return out
	}
	// common[i*(m+1)+j] là độ dài dãy con chung dài nhất của a[i:] và b[j:]. Tính từ cuối lên để vòng dựng kết quả đi
	// xuôi. Độ dài không quá min(n, m), mà tích đã dưới 4 triệu, nên vừa uint16.
	common := make([]uint16, (n+1)*(m+1))
	at := func(i, j int) uint16 { return common[i*(m+1)+j] }
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				common[i*(m+1)+j] = at(i+1, j+1) + 1
			} else {
				common[i*(m+1)+j] = max(at(i+1, j), at(i, j+1))
			}
		}
	}
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			out = append(out, kept(a[i]))
			i, j = i+1, j+1
		case at(i+1, j) >= at(i, j+1):
			out = append(out, removed(a[i]))
			i++
		default:
			out = append(out, added(b[j]))
			j++
		}
	}
	for _, line := range a[i:] {
		out = append(out, removed(line))
	}
	for _, line := range b[j:] {
		out = append(out, added(line))
	}
	return slices.Clip(out)
}
