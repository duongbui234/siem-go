package web

import "github.com/duongbui234/siem-go/internal/platform/textdiff"

// So hai phiên bản của một tệp luật theo dòng (LLD 09 mục 3.10). Phép so ở internal/platform/textdiff, chung với
// "siemctl rule diff"; ở đây chỉ gắn lớp CSS cho từng dòng.

// diffLine là một dòng của phép so, như mẫu HTML đọc.
type diffLine struct {
	Mark  string // "-" chỉ có ở bản cũ, "+" chỉ có ở bản mới, " " giữ nguyên
	Class string // lớp CSS: "del", "add" hay "same"
	Text  string
}

// diffClasses là lớp CSS của mỗi dấu.
var diffClasses = map[string]string{textdiff.Same: "same", textdiff.Removed: "del", textdiff.Added: "add"}

// splitLines cắt một tệp thành dòng như phép so đọc nó.
func splitLines(s string) []string { return textdiff.Split(s) }

// diffLines trả các dòng của old và cur ghép lại, mỗi dòng kèm lớp CSS.
func diffLines(old, cur []string) []diffLine {
	lines := textdiff.Lines(old, cur)
	out := make([]diffLine, len(lines))
	for i, l := range lines {
		out[i] = diffLine{Mark: l.Mark, Class: diffClasses[l.Mark], Text: l.Text}
	}
	return out
}
