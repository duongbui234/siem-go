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

// errRewrite là tệp viết giá trị cần thay theo cách không sửa tại chỗ được (bí danh, thẻ kiểu, chuỗi nhiều dòng).
var errRewrite = errors.New("cannot rewrite this file in place: write id, name, version and mode as plain values on one line each")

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
	out, err := replaceValues(source, []scalar{{nodes[0], strconv.Itoa(int(version))}, {nodes[1], string(mode)}})
	if err != nil {
		return "", err
	}
	got, err := modeNodes(out)
	if err != nil || got[0].Value != strconv.Itoa(int(version)) || got[1].Value != string(mode) {
		return "", errRewrite
	}
	return out, nil
}

// replaceValues thay từng giá trị của edits tại chỗ nó đứng trong source, mọi byte khác giữ nguyên.
func replaceValues(source string, edits []scalar) (string, error) {
	// Hai giá trị cùng dòng (tài liệu dạng {…}) thì thay cái đứng sau trước, để cột của cái đứng trước còn đúng.
	slices.SortFunc(edits, func(a, b scalar) int { return b.node.Column - a.node.Column })
	lines := strings.SplitAfter(source, "\n")
	for _, e := range edits {
		if e.node.Line > len(lines) {
			return "", errRewrite
		}
		line := &lines[e.node.Line-1]
		var err error
		if *line, err = replaceScalar(*line, e); err != nil {
			return "", err
		}
	}
	return strings.Join(lines, ""), nil
}

// copySuffix và copyName là phần thêm vào mã và tên của bản sao.
const (
	copySuffix = "-ban-sao"
	copyName   = " (bản sao)"
)

// CopyOf đổi source, tệp người dùng vừa sửa từ luật original, thành tệp của một luật mới: version 1, chế độ mode, tên
// thêm "(bản sao)", và mã thêm "-ban-sao" khi người viết còn để mã của luật gốc (mã họ tự đặt thì giữ). Mọi dòng khác,
// kể cả chú thích, giữ nguyên, nên lỗi của tệp mới vẫn chỉ đúng dòng trên ô soạn. Trả *InvalidError khi tệp không sửa
// tại chỗ được.
func CopyOf(source, original string, mode Mode) (string, error) {
	root, err := document([]byte(source))
	if err != nil {
		return "", &InvalidError{Err: errRewrite}
	}
	want := map[string]bool{"id": true, "name": true, "version": true, "mode": true}
	edits := make([]scalar, 0, len(want))
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, node := root.Content[i].Value, root.Content[i+1]
		if !want[key] || node.Kind != yaml.ScalarNode {
			continue
		}
		delete(want, key)
		to := node.Value
		switch key {
		case "id":
			if to == original {
				to = to[:min(len(to), 64-len(copySuffix))] + copySuffix // mã dài tối đa 64 ký tự ASCII
			}
		case "name":
			if !strings.HasSuffix(to, copyName) {
				to += copyName
			}
		case "version":
			to = "1"
		case "mode":
			to = string(mode)
		}
		edits = append(edits, scalar{node, to})
	}
	if len(want) > 0 {
		return "", &InvalidError{Err: errRewrite}
	}
	out, err := replaceValues(source, edits)
	if err != nil {
		return "", &InvalidError{Err: err}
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
