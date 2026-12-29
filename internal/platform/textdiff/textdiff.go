// Package textdiff so hai văn bản theo dòng. Trang luật dùng nó để hiện hai phiên bản cạnh nhau, "siemctl rule diff"
// dùng nó để in chỗ tệp trong Git khác bảng luật.
//
// Tự viết vì thư viện chuẩn không có và tệp cần so đều nhỏ; cách làm là "dãy con chung dài nhất": dòng thuộc dãy đó là
// dòng giữ nguyên, còn lại là bị bỏ hay được thêm.
package textdiff

import (
	"slices"
	"strings"
)

// maxCells là trần số ô của bảng quy hoạch động. Tệp luật tối đa 64 KiB nhưng có thể gồm hàng chục nghìn dòng ngắn, mà
// bảng lớn theo tích số dòng hai bản: quá trần thì phần khác nhau được trả là bỏ cả rồi thêm cả.
const maxCells = 4_000_000

// Ba giá trị của Line.Mark.
const (
	Same    = " " // có ở cả hai bản
	Removed = "-" // chỉ có ở bản cũ
	Added   = "+" // chỉ có ở bản mới
)

// Line là một dòng của phép so.
type Line struct {
	Mark string // Same, Removed hay Added
	Text string // không có ký tự xuống dòng
}

// Split cắt một văn bản thành dòng. Xuống dòng kiểu Windows và dòng trống cuối tệp không tính là khác nhau, vì ô soạn
// của trình duyệt gửi CRLF còn tệp trên đĩa thì LF. Văn bản rỗng cho danh sách rỗng.
func Split(s string) []string {
	s = strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Lines trả các dòng của old và cur ghép lại: giữ đúng thứ tự của cả hai bản, chỗ khác nhau thì dòng bỏ đứng trước dòng
// thêm. Không đổi hai đối số; dùng đồng thời được.
//
// Phần đầu và phần cuối giống nhau được cắt trước, vì một lần sửa luật thường chỉ đổi vài dòng: bảng quy hoạch động khi
// đó chỉ lớn theo chỗ đã đổi.
func Lines(old, cur []string) []Line {
	head := 0
	for head < len(old) && head < len(cur) && old[head] == cur[head] {
		head++
	}
	tail := 0
	for tail < len(old)-head && tail < len(cur)-head && old[len(old)-1-tail] == cur[len(cur)-1-tail] {
		tail++
	}
	out := make([]Line, 0, len(old)+len(cur)-head-tail)
	for _, line := range old[:head] {
		out = append(out, Line{Same, line})
	}
	out = append(out, middle(old[head:len(old)-tail], cur[head:len(cur)-tail])...)
	for _, line := range old[len(old)-tail:] {
		out = append(out, Line{Same, line})
	}
	return out
}

// middle so hai đoạn không còn phần đầu hay cuối chung.
func middle(a, b []string) []Line {
	n, m := len(a), len(b)
	var out []Line
	if (n+1)*(m+1) > maxCells {
		for _, line := range a {
			out = append(out, Line{Removed, line})
		}
		for _, line := range b {
			out = append(out, Line{Added, line})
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
			out = append(out, Line{Same, a[i]})
			i, j = i+1, j+1
		case at(i+1, j) >= at(i, j+1):
			out = append(out, Line{Removed, a[i]})
			i++
		default:
			out = append(out, Line{Added, b[j]})
			j++
		}
	}
	for _, line := range a[i:] {
		out = append(out, Line{Removed, line})
	}
	for _, line := range b[j:] {
		out = append(out, Line{Added, line})
	}
	return slices.Clip(out)
}
