package query

import (
	"errors"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// Tệp này đọc tám lệnh trên từng dòng của LLD 08 mục 3.7: table, fields, rename, rex, sort, head, tail, dedup. Mỗi lệnh
// đổi hai thứ: cây câu (một Stage) và điều bộ phân tích biết về các cột còn thấy được, nên nhắc tới một trường đã bị bỏ
// là lỗi lúc biên dịch chứ không thành một cột rỗng.

const (
	// maxSortRows là số dòng tối đa sort, head và tail giữ: bằng số dòng của một kết quả.
	maxSortRows = 10_000
	// defaultHead là N của head và tail khi câu không nêu.
	defaultHead = 10
)

// otherCommands là lệnh của Splunk hay nano mà ở đây viết khác, hay chưa có: tên → câu chỉ đường (ADR-0033).
var otherCommands = map[string]string{
	"regex":       `write where field =~ "pattern"`,
	"search":      "put the words before the first |, or use where",
	"uniq":        "use dedup",
	"limit":       "use head N",
	"order":       "use sort",
	"eventstats":  "eventstats is not available yet (planned for phase 6)",
	"streamstats": "streamstats is not available yet (planned for phase 6)",
	"sequence":    "sequence is not available yet (planned for phase 6)",
	"transaction": "sequence replaces transaction and is planned for phase 6",
	"join":        "join is not available yet (planned for phase 6)",
	"mvexpand":    "mvexpand is not available yet (planned for phase 6)",
}

// word đọc một chữ trần làm tham số của lệnh cmd; what nói đang chờ gì.
func (p *parser) word(cmd, what string) (token, error) {
	t := p.next()
	if t.kind != tokWord {
		return t, errorf(t.pos, "expected %s after %s", what, cmd)
	}
	return t, nil
}

// readField đọc một tên trường hay cột còn thấy được.
func (p *parser) readField(cmd string) (token, Field, error) {
	t, err := p.word(cmd, "a field")
	if err != nil {
		return t, 0, err
	}
	f, err := p.lookup(t)
	return t, f, err
}

// more ăn dấu phẩy và báo danh sách còn phần tử nữa.
func (p *parser) more() bool {
	if p.peek().kind != tokComma {
		return false
	}
	p.next()
	return true
}

// fieldList đọc "f {, f}": nhiều nhất limit tên khác nhau, tên nào cũng còn thấy được.
func (p *parser) fieldList(cmd, what string, limit int) ([]column, error) {
	var out []column
	for {
		t, f, err := p.readField(cmd)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(c column) bool { return c.name == t.text }) {
			return nil, errorf(t.pos, "%s is listed twice", t.text)
		}
		if len(out) == limit {
			return nil, errorf(t.pos, "more than %d %s", limit, what)
		}
		out = append(out, column{name: t.text, f: f})
		if !p.more() {
			return out, nil
		}
	}
}

// keep đặt bảng còn đúng các cột cols: table, "fields" giữ và lệnh gom. Sau nó mọi tên khác là không thấy được, kể cả
// cột chưa gọi của các bảng tra đã đọc trước đó.
func (p *parser) keep(cmd string, cols []column) {
	p.cols, p.closedBy, p.removed = cols, cmd, nil
	p.openFrom = len(p.lookups)
}

// tableCommand đọc "table f, …".
func (p *parser) tableCommand() (*Project, error) {
	cols, err := p.fieldList("table", "columns", maxColumns)
	if err != nil {
		return nil, err
	}
	p.keep("table", cols)
	return &Project{Table: true, Names: names(cols)}, nil
}

// fieldsCommand đọc "fields f, …" (giữ) hay "fields - f, …" (bỏ). Dấu "-" viết rời hay dính vào tên đều được.
func (p *parser) fieldsCommand() (*Project, error) {
	drop := false
	if t := p.peek(); t.kind == tokWord && (t.text == "-" || t.text == "+") {
		p.next()
		drop = t.text == "-"
	} else if t.kind == tokWord && strings.HasPrefix(t.text, "-") {
		drop = true
	}
	if !drop {
		cols, err := p.fieldList("fields", "columns", maxColumns)
		if err != nil {
			return nil, err
		}
		p.keep("fields", cols)
		return &Project{Names: names(cols)}, nil
	}
	s := &Project{Drop: true}
	for {
		t, err := p.word("fields", "a field")
		if err != nil {
			return nil, err
		}
		pos := t.pos
		if rest, ok := strings.CutPrefix(t.text, "-"); ok {
			t.text, t.pos = rest, t.pos+1
		}
		if _, err := p.lookup(t); err != nil {
			return nil, err
		}
		s.Names = append(s.Names, t.text)
		p.remove(t.text, "fields")
		// Ở inputlookup chưa cắt bảng, các cột chưa gọi vẫn còn đó: Bind thêm chúng.
		if len(p.cols) == 0 && (p.input == nil || p.closedBy != "") {
			return nil, errorf(pos, "fields would leave no column")
		}
		if !p.more() {
			return s, nil
		}
	}
}

// remove bỏ tên name khỏi bảng và nhớ lệnh đã bỏ nó, để câu lỗi về sau gọi đúng tên lệnh.
func (p *parser) remove(name, by string) {
	if i := p.columnIndex(name); i >= 0 {
		p.cols = slices.Delete(slices.Clone(p.cols), i, i+1)
	}
	if p.removed == nil {
		p.removed = make(map[string]string)
	}
	p.removed[name] = by
}

// names trả tên của các cột.
func names(cols []column) []string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = c.name
	}
	return out
}

// renameCommand đọc "rename a as b {, c as d}". Cột giữ chỗ đứng; trường chưa có trong bảng thì thêm cuối.
func (p *parser) renameCommand() (*Rename, error) {
	s := &Rename{}
	for {
		from, f, err := p.readField("rename")
		if err != nil {
			return nil, err
		}
		if as := p.next(); !isWord(as, "as") {
			return nil, errorf(as.pos, "expected as").withHint("rename old as new")
		}
		to, err := p.word("as", "a column name")
		if err != nil {
			return nil, err
		}
		if err := assignable(to.text, to.pos); err != nil {
			return nil, err
		}
		if p.columnIndex(to.text) >= 0 {
			return nil, errorf(to.pos, "%s is already a column", to.text)
		}
		i := p.columnIndex(from.text)
		p.cols = slices.Clone(p.cols)
		if i >= 0 {
			p.cols[i] = column{name: to.text, f: f}
		} else {
			p.cols = append(p.cols, column{name: to.text, f: f})
		}
		p.remove(from.text, "rename")
		delete(p.removed, to.text)
		s.Pairs = append(s.Pairs, RenamePair{From: from.text, To: to.text, Field: f})
		if !p.more() {
			return s, nil
		}
	}
}

// rexCommand đọc `rex [field=f] "mẫu (?P<tên>…)"`. Mỗi nhóm có tên thành một cột mới. Mẫu gập A–Z như "=~".
func (p *parser) rexCommand() (*Rex, error) {
	s := &Rex{Source: FieldRawData}
	if op := p.at(1); isWord(p.peek(), "field") && op.kind == tokOp && op.text == "=" {
		p.next()
		p.next()
		_, f, err := p.readField("field=")
		if err != nil {
			return nil, err
		}
		s.Source = f
	}
	if p.input != nil && s.Source == FieldRawData {
		return nil, errorf(p.peek().pos, "a lookup table has no raw text").withHint(`name a column: rex field=column "…"`)
	}
	vt := p.next()
	switch {
	case vt.kind == tokWord:
		return nil, errorf(vt.pos, "quote the regular expression").withHint(`rex "` + vt.text + `"`)
	case vt.kind != tokString:
		return nil, errorf(vt.pos, "expected a regular expression after rex").withHint(`rex "port (?P<port>\d+)"`)
	case len(vt.raw) > maxPattern:
		return nil, errorf(vt.pos, "the pattern is longer than %d bytes", maxPattern)
	}
	x, err := newRegex(s.Source, vt.raw)
	if err != nil {
		if se, ok := errors.AsType[*syntax.Error](err); ok {
			return nil, errorf(vt.pos, "invalid regular expression: %s", se.Code)
		}
		return nil, errorf(vt.pos, "%s", err.Error())
	}
	s.Pattern, s.re = vt.raw, x.re
	for group, name := range x.re.SubexpNames() {
		if name == "" {
			continue
		}
		if err := assignable(name, vt.pos); err != nil {
			return nil, err
		}
		if p.columnIndex(name) >= 0 {
			return nil, errorf(vt.pos, "%s is already a column", name)
		}
		f, err := p.defineColumn(name, vt.pos)
		if err != nil {
			return nil, err
		}
		s.Columns = append(s.Columns, RexColumn{Name: name, Group: group, Field: f})
	}
	if len(s.Columns) == 0 {
		return nil, errorf(vt.pos, "rex needs a named group").withHint(`name what to extract: (?P<port>\d+)`)
	}
	return s, nil
}

// count đọc N đứng ngay sau lệnh cmd, khi chữ kế toàn là chữ số. explicit = false thì câu không nêu N.
func (p *parser) count(cmd string, fallback int) (n int, explicit bool, err error) {
	t := p.peek()
	if t.kind != tokWord || !allDigits(t.text) {
		return fallback, false, nil
	}
	p.next()
	n, err = strconv.Atoi(t.text)
	if err != nil || n < 1 || n > maxSortRows {
		return 0, false, errorf(t.pos, "%s takes a number from 1 to %d", cmd, maxSortRows)
	}
	return n, true, nil
}

// limitCommand đọc phần sau "head" hay "tail": một số tuỳ chọn, không gì khác.
func (p *parser) limitCommand(cmd string) (int, error) {
	n, explicit, err := p.count(cmd, defaultHead)
	if err != nil {
		return 0, err
	}
	if t := p.peek(); !explicit && t.kind != tokPipe && t.kind != tokEOF {
		return 0, errorf(t.pos, "%s takes a number", cmd).withHint(cmd + " 20")
	}
	return n, nil
}

// sortCommand đọc "sort [N] [+|-]f {, [+|-]f}".
func (p *parser) sortCommand() (*Sort, error) {
	n, explicit, err := p.count("sort", maxSortRows)
	if err != nil {
		return nil, err
	}
	s := &Sort{N: n, Explicit: explicit}
	for {
		t, err := p.word("sort", "a field")
		if err != nil {
			return nil, err
		}
		desc := false
		switch {
		case t.text == "-" || t.text == "+":
			desc = t.text == "-"
			if t, err = p.word("sort", "a field"); err != nil {
				return nil, err
			}
		case strings.HasPrefix(t.text, "-") || strings.HasPrefix(t.text, "+"):
			desc = t.text[0] == '-'
			t.text, t.pos = t.text[1:], t.pos+1
		}
		f, err := p.lookup(t)
		if err != nil {
			return nil, err
		}
		if len(s.Keys) == maxBy {
			return nil, errorf(t.pos, "more than %d sort keys", maxBy)
		}
		s.Keys = append(s.Keys, SortKey{Field: f, Desc: desc})
		if !p.more() {
			return s, nil
		}
	}
}

// dedupCommand đọc "dedup f {, f}".
func (p *parser) dedupCommand() (*Dedup, error) {
	cols, err := p.fieldList("dedup", "dedup fields", maxBy)
	if err != nil {
		return nil, err
	}
	s := &Dedup{}
	for _, c := range cols {
		s.By = append(s.By, c.f)
	}
	return s, nil
}
