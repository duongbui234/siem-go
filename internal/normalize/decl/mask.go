package decl

import (
	"fmt"
	"regexp"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// Bước mask của ADR-0032 (LLD 11 mục 3.8): tệp parser khai các regex, và nhóm thứ nhất của mỗi chỗ khớp được thay bằng
// "***" trên dòng thô, trước khi parser đọc. Che trên dòng chứ không che từng trường, vì che một trường mà raw_data còn
// nguyên thì không che gì cả.

const (
	// maxMasks là số regex che nhiều nhất của một tệp. Cỡ của chúng còn tính vào maxRegexSize.
	maxMasks = 20
	// maxMaskMatches là số chỗ khớp nhiều nhất một regex che từng chỗ trên một dòng. Mỗi chỗ có thể quét tới hết dòng, nên
	// không có trần thì một regex viết ẩu thành thời gian bình phương. Quá trần thì che hết phần còn lại của dòng: thà mất
	// chữ còn hơn để lọt.
	maxMaskMatches = 64
	// maskText là chữ đứng thay phần bị che; trùng với chữ của việc che mật khẩu.
	maskText = "***"
)

var _ parsers.Masker = (*Program)(nil)

// maskStep là một regex che cùng tên nhánh của nó cho cổng kiểm.
type maskStep struct {
	branch string
	re     *regexp.Regexp
}

// masks biên dịch khoá mask: một danh sách regex, mỗi cái có ít nhất một nhóm là phần bị che. n nil là không che gì.
func (c *compiler) masks(n *yaml.Node) ([]maskStep, error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, at(n, "mask must be a non-empty list of regular expressions")
	}
	if len(n.Content) > maxMasks {
		return nil, at(n, "at most %d mask expressions", maxMasks)
	}
	out := make([]maskStep, 0, len(n.Content))
	for _, item := range n.Content {
		expr, err := text(item)
		if err != nil {
			return nil, err
		}
		if err := c.addRegexSize(expr); err != nil {
			return nil, at(item, "%v", err)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, at(item, "bad regular expression: %v", err)
		}
		if re.NumSubexp() < 1 {
			return nil, at(item, "a mask expression needs a group: the text it matches is replaced, the rest stays")
		}
		c.maskCount++ // đếm chung cả tệp được include, để hai nhánh không trùng tên
		branch := fmt.Sprintf("mask %d", c.maskCount)
		c.branches = append(c.branches, branch)
		out = append(out, maskStep{branch: branch, re: re})
	}
	return out, nil
}

// Mask cài parsers.Masker: trả line đã che theo bước mask của tệp, và báo có che gì không. Không che gì thì trả chính
// line; ngược lại trả slice mới, line không bị sửa. Dùng được từ nhiều goroutine.
func (p *Program) Mask(line []byte) ([]byte, bool) { return p.mask(line, nil) }

// TraceMask như Mask, thêm: gọi visit với tên nhánh (như Branches) của từng regex che được gì. Dùng lúc kiểm parser.
func (p *Program) TraceMask(line []byte, visit func(branch string)) ([]byte, bool) {
	return p.mask(line, visit)
}

// mask là thân chung của Mask và TraceMask. Các regex chạy lần lượt, cái sau thấy kết quả của cái trước.
func (p *Program) mask(line []byte, visit func(string)) ([]byte, bool) {
	changed := false
	for _, m := range p.maskSteps {
		out, ok := maskGroup(m.re, line)
		if !ok {
			continue
		}
		line, changed = out, true
		if visit != nil {
			visit(m.branch)
		}
	}
	return line, changed
}

// maskGroup thay nhóm thứ nhất của từng chỗ re khớp trên line bằng maskText.
func maskGroup(re *regexp.Regexp, line []byte) ([]byte, bool) {
	var out []byte
	last := 0
	for n, loc := range re.FindAllSubmatchIndex(line, maxMaskMatches+1) {
		if n == maxMaskMatches {
			out = append(append(out, line[last:max(last, loc[0])]...), maskText...)
			return out, true
		}
		from, to := loc[2], loc[3]
		if from < 0 || from == to || from < last { // nhóm tuỳ chọn không khớp, hay khớp rỗng
			continue
		}
		out = append(append(out, line[last:from]...), maskText...)
		last = to
	}
	if out == nil {
		return line, false
	}
	return append(out, line[last:]...), true
}
