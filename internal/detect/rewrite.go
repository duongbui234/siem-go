package detect

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Đổi chế độ là một phiên bản mới, mà phiên bản là nguyên văn YAML (LLD 09 mục 3.1). Máy chủ sửa đúng hai giá trị
// version và mode tại chỗ chúng đứng, thay vì đọc ra rồi in lại cả tài liệu: in lại mất chú thích và cách viết của
// người soạn, và so hai phiên bản thì dòng nào cũng khác.

// errRewrite là tệp viết hai giá trị theo cách không sửa tại chỗ được (bí danh, thẻ kiểu, chuỗi nhiều dòng).
var errRewrite = errors.New("cannot change the mode of this file: write version and mode as plain values on one line each")

// scalar là một giá trị cần thay: node cho biết nó đứng đâu và viết kiểu gì, to là chữ mới.
type scalar struct {
	node *yaml.Node
	to   string
}

// rewrite trả source với version và mode mới, mọi byte khác giữ nguyên. Trả errRewrite khi không chắc sửa đúng được;
// kết quả được đọc lại để chắc hai giá trị đúng là giá trị mới. Không đòi câu của luật biên dịch được, để luật hỏng
// vẫn tạm dừng được.
func rewrite(source string, version int32, mode Mode) (string, error) {
	nodes, err := modeNodes(source)
	if err != nil {
		return "", err
	}
	edits := []scalar{{nodes[0], strconv.Itoa(int(version))}, {nodes[1], string(mode)}}
	// Hai giá trị cùng dòng (tài liệu dạng {…}) thì thay cái đứng sau trước, để cột của cái đứng trước còn đúng.
	slices.SortFunc(edits, func(a, b scalar) int { return b.node.Column - a.node.Column })
	lines := strings.SplitAfter(source, "\n")
	for _, e := range edits {
		if e.node.Line > len(lines) {
			return "", errRewrite
		}
		line := &lines[e.node.Line-1]
		if *line, err = replaceScalar(*line, e); err != nil {
			return "", err
		}
	}
	out := strings.Join(lines, "")
	got, err := modeNodes(out)
	if err != nil || got[0].Value != strconv.Itoa(int(version)) || got[1].Value != string(mode) {
		return "", errRewrite
	}
	return out, nil
}

// NextVersion trả source với version là version, mode giữ nguyên, cho ô sửa của trang luật điền sẵn. Không sửa tại chỗ
// được thì trả source như cũ: người sửa tự tăng số, và phép kiểm lúc lưu nhắc nếu họ quên.
func NextVersion(source string, version int32) string {
	nodes, err := modeNodes(source)
	if err != nil {
		return source
	}
	out, err := rewrite(source, version, Mode(nodes[1].Value))
	if err != nil {
		return source
	}
	return out
}

// modeNodes trả node giá trị của khoá version và khoá mode trong source, theo thứ tự đó.
func modeNodes(source string) ([2]*yaml.Node, error) {
	var out [2]*yaml.Node
	root, err := document([]byte(source))
	if err != nil {
		return out, errRewrite
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		switch root.Content[i].Value {
		case "version":
			out[0] = root.Content[i+1]
		case "mode":
			out[1] = root.Content[i+1]
		}
	}
	for _, n := range out {
		if n == nil || n.Kind != yaml.ScalarNode {
			return out, errRewrite
		}
	}
	return out, nil
}

// replaceScalar thay giá trị e trong dòng line, giữ kiểu dấu nháy. Cột của yaml đếm theo ký tự, không theo byte, nên
// đi từng rune tới đúng chỗ.
func replaceScalar(line string, e scalar) (string, error) {
	start := 0
	for column := 1; column < e.node.Column && start < len(line); column++ {
		_, size := utf8.DecodeRuneInString(line[start:])
		start += size
	}
	quote := ""
	switch e.node.Style {
	case 0:
	case yaml.DoubleQuotedStyle:
		quote = `"`
	case yaml.SingleQuotedStyle:
		quote = "'"
	case yaml.TaggedStyle, yaml.LiteralStyle, yaml.FoldedStyle, yaml.FlowStyle:
		return "", errRewrite
	default: // Style là cờ bit: hai kiểu cộng lại, như thẻ kèm dấu nháy
		return "", errRewrite
	}
	old := quote + e.node.Value + quote
	if !strings.HasPrefix(line[start:], old) {
		return "", errRewrite
	}
	return line[:start] + quote + e.to + quote + line[start+len(old):], nil
}
