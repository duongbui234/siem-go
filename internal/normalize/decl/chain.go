package decl

// Chuỗi bộ đọc (LLD 13 mục 3.1, ADR-0057): khoá read nối tối đa ba bộ, mọi trường vào chung một parsers.Fields. Tệp này
// giữ cả hai nửa của chuỗi: biên dịch khoá read, và chạy chuỗi trên một dòng (kể cả tách một mảng JSON thành nhiều sự
// kiện). Đường nóng của parser chỉ có [syslog] và parser windows_event không đi qua đây.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/cef"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/csvrec"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/jsonrec"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/kv"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/leef"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
)

// Tên các bộ đọc trong khoá read.
const (
	readSyslog  = "syslog"
	readWindows = "windows_event"
	readJSON    = "json"
	readKV      = "kv"
	readCSV     = "csv"
	readCEF     = "cef"
	readLEEF    = "leef"
)

// readerKeys là các khoá tham số mà dạng {tên: {...}} của mỗi bộ đọc nhận. Bộ không có mặt ở đây chỉ viết được bằng tên.
var readerKeys = map[string][]string{
	readJSON: {"from"},
	readKV:   {"from", "sep"},
	readCSV:  {"from", "columns"},
	readCEF:  {"from"},
	readLEEF: {"from"},
}

// maxOuterFields là số byte nhiều nhất của tên và giá trị các trường ngoài mảng được tách: chúng được chép vào từng sự
// kiện con, nên không có trần thì một dòng 256 KiB nở thành hàng trăm MB (ADR-0057, T-86).
const maxOuterFields = 4 << 10

// mode là ba đường chạy của một parser.
type mode int

const (
	modeSyslog  mode = iota + 1 // chỉ [syslog]: ô cố định host, app, msg, không cần bảng trường
	modeWindows                 // [windows_event]
	modeChain                   // mọi chuỗi khác
)

// reader là một mắt của chuỗi bộ đọc.
type reader struct {
	kind    string
	from    string   // trường làm đầu vào; rỗng ở bộ đầu, và ở cef, leef đứng sau syslog khi chúng đọc cả dòng
	sep     byte     // chỉ kv
	columns []string // chỉ csv
}

// same báo hai mắt đọc y như nhau, để include chỉ lấy ca từ parser có cùng chuỗi.
func (r reader) same(o reader) bool {
	return r.kind == o.kind && r.from == o.from && r.sep == o.sep && slices.Equal(r.columns, o.columns)
}

// wholeLine báo bộ đọc tự tìm header của nó trong cả dòng: cef và leef không có from. Header RFC 3164 của thiết bị làm
// bộ đọc syslog nuốt chữ "CEF" làm tên ứng dụng, nên hai bộ này không đọc msg.
func (r reader) wholeLine() bool { return (r.kind == readCEF || r.kind == readLEEF) && r.from == "" }

// skipsPrefix báo bộ đọc đứng sau syslog vẫn đọc đúng khi được đưa cả dòng, header hỏng lẫn trong đó: cef và leef tìm
// header riêng, kv bỏ qua mẩu không phải cặp khoá=giá-trị. kv đọc một trường khác msg thì không: trường đó không có khi
// header hỏng.
func (r reader) skipsPrefix() bool { return r.wholeLine() || (r.kind == readKV && r.from == "msg") }

// chainMode trả đường chạy của một chuỗi đã biên dịch.
func chainMode(chain []reader) mode {
	switch {
	case chain[0].kind == readWindows:
		return modeWindows
	case len(chain) == 1 && chain[0].kind == readSyslog:
		return modeSyslog
	}
	return modeChain
}

// readersOf biên dịch khoá read: danh sách một tới maxReaders mục, mỗi mục là tên bộ đọc hay {tên: {tham số}}. Chỗ đứng
// của từng bộ được xét ở đây, nên lúc chạy không còn chuỗi nào vô nghĩa: windows_event đứng một mình, syslog chỉ đứng
// đầu, bộ đứng sau phải biết đọc trường nào (sau syslog thì mặc định msg).
func readersOf(root, n *yaml.Node) ([]reader, error) {
	if n == nil {
		return nil, at(root, "missing key %q", "read")
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, at(n, "read must be a list of readers")
	}
	if len(n.Content) > maxReaders {
		return nil, at(n, "at most %d readers", maxReaders)
	}
	out := make([]reader, 0, len(n.Content))
	for i, item := range n.Content {
		r, err := readerSpec(item)
		if err != nil {
			return nil, err
		}
		switch {
		case r.kind == readWindows && len(n.Content) > 1:
			return nil, at(item, "windows_event is the only reader of a file that uses it")
		case r.kind == readSyslog && i > 0:
			return nil, at(item, "syslog can only be the first reader")
		case i == 0 && r.from != "":
			return nil, at(item, "the first reader reads the line, so it takes no from")
		case i > 0 && r.from == "" && out[i-1].kind != readSyslog:
			return nil, at(item, "reader %d needs from: the field of an earlier reader it reads", i+1)
		case i > 0 && r.from == "" && r.kind != readCEF && r.kind != readLEEF:
			r.from = "msg"
		}
		out = append(out, r)
	}
	return out, nil
}

// readerSpec đọc một mục của read, chưa xét chỗ đứng.
func readerSpec(n *yaml.Node) (reader, error) {
	r := reader{sep: ' '}
	var params *yaml.Node
	switch {
	case n.Kind == yaml.ScalarNode:
		r.kind = n.Value
	case n.Kind == yaml.MappingNode && len(n.Content) == 2:
		r.kind, params = n.Content[0].Value, n.Content[1]
	default:
		return r, at(n, "a reader is a name, or {name: {options}}")
	}
	switch r.kind {
	case readSyslog, readWindows, readJSON, readKV, readCSV, readCEF, readLEEF:
	default:
		return r, at(n, "unknown reader %q; readers: syslog, windows_event, json, kv, csv, cef, leef", r.kind)
	}
	if params == nil {
		return r, nil
	}
	allowed, ok := readerKeys[r.kind]
	if !ok {
		return r, at(n, "reader %s takes no options", r.kind)
	}
	m, err := fields(params, allowed...)
	if err != nil {
		return r, err
	}
	if v := m["from"]; v != nil {
		if r.from, err = text(v); err != nil {
			return r, err
		}
		if !parsers.ValidName(r.from) {
			return r, at(v, "%q is not a field name", r.from)
		}
	}
	if v := m["sep"]; v != nil {
		if v.Kind != yaml.ScalarNode || len(v.Value) != 1 || v.Value[0] >= 0x80 || strings.ContainsAny(v.Value, "=\"'\\\r\n") {
			return r, at(v, "sep must be one ASCII character other than =, a quote or a backslash")
		}
		r.sep = v.Value[0]
	}
	if v := m["columns"]; v != nil {
		if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > parsers.MaxFields {
			return r, at(v, "columns must be a list of 1 to %d names", parsers.MaxFields)
		}
		for _, item := range v.Content {
			if !parsers.ValidName(item.Value) || slices.Contains(r.columns, item.Value) {
				return r, at(item, "a column name is letters, digits, _ or ., and used once")
			}
			r.columns = append(r.columns, item.Value)
		}
	}
	return r, nil
}

// splitKey đọc khoá split_array. Chỉ tách được mảng mà json đọc thẳng từ dòng (một mình, hay sau syslog từ msg): sự
// kiện con giữ đúng byte của phần tử trong dòng (ADR-0057), mà một giá trị đã giải mã từ bộ đọc khác thì không còn là
// đoạn của dòng.
func splitKey(n *yaml.Node, chain []reader) (string, error) {
	if n == nil {
		return "", nil
	}
	name, err := text(n)
	if err != nil {
		return "", err
	}
	if !parsers.ValidName(name) {
		return "", at(n, "%q is not a field name", name)
	}
	last := chain[len(chain)-1]
	onTheLine := len(chain) == 1 || (len(chain) == 2 && chain[0].kind == readSyslog && last.from == "msg")
	if last.kind != readJSON || !onTheLine {
		return "", at(n, "split_array needs read: [json] or [syslog, json]")
	}
	return name, nil
}

// line là phần header đã đọc của một dòng ở đường chuỗi: giờ, máy, ứng dụng nếu dòng có header syslog; Msg là đoạn của
// dòng mà json đọc.
type line struct{ header syslog.Message }

// readHeader chạy bộ đọc syslog đứng đầu chuỗi, nếu có. Dòng không có header thì Msg là cả dòng, như parser [syslog].
// Header hỏng là lỗi, trừ khi bộ kế chịu được chữ lạ ở đầu dòng (cef, leef, kv): khi đó bỏ header và đi tiếp với cả
// dòng. Với kv đây là FortiGate đi qua một bộ chuyển log: dòng thành "Jan  2 03:04:05 10.0.0.1 date=…", không đúng
// RFC 3164 vì "date=…" không phải TAG, mà kv thì bỏ qua mẩu không có "=".
func (p *Program) readHeader(in parsers.Input) (line, error) {
	l := line{syslog.Message{Msg: in.Payload}}
	if p.readers[0].kind != readSyslog || syslog.Detect(in.Payload) == 0 {
		return l, nil
	}
	m, err := syslog.Parse(in.Payload, in.Location, in.ReceivedAt)
	switch {
	case err != nil && len(p.readers) > 1 && p.readers[1].skipsPrefix():
		return l, nil
	case err != nil:
		return line{}, err
	}
	// Thiết bị gửi CEF sau giờ RFC 3164 mà không kèm tên máy: bộ đọc syslog lấy đầu header CEF làm tên máy. Tên máy và
	// tên ứng dụng không bao giờ có "|", nên thấy nó thì bỏ cả hai.
	if strings.ContainsRune(m.Hostname, '|') || strings.ContainsRune(m.AppName, '|') {
		m.Hostname, m.AppName = "", ""
	}
	return line{m}, nil
}

// addHeader đặt những trường header có giá trị vào dst và ẩn chúng khỏi unmapped: ca đọc được, sự kiện thì đã mang máy
// ở device, còn ứng dụng nằm trong dòng gốc.
func addHeader(dst *parsers.Fields, header ...parsers.Field) error {
	for _, f := range header {
		if f.Value == "" {
			continue
		}
		if err := dst.Add(f.Name, f.Value); err != nil {
			return err
		}
		dst.Hide(f.Name)
	}
	return nil
}

// readChain chạy cả chuỗi trên một dòng. Bộ đứng sau mà trường của nó vắng hay rỗng thì bỏ qua (auditd không phải dòng
// nào cũng có msg='…'); trường có mà không đọc được thì cả dòng là lỗi, và người gọi chỉ giữ phần header.
func (p *Program) readChain(in parsers.Input, dst *parsers.Fields) (line, error) {
	l, err := p.readHeader(in)
	if err != nil {
		return line{}, err
	}
	if p.readers[0].kind == readSyslog {
		if err := addHeader(dst, parsers.Field{Name: "host", Value: l.header.Hostname},
			parsers.Field{Name: "app", Value: l.header.AppName}, parsers.Field{Name: "msg", Value: string(l.header.Msg)}); err != nil {
			return line{}, err
		}
	}
	for i, r := range p.readers {
		if r.kind == readSyslog {
			continue
		}
		data := []byte(in.Payload)
		switch {
		case i == 0:
		case r.wholeLine():
			dst.Consume("msg")
		default:
			value, ok := dst.Get(r.from)
			if !ok || value == "" {
				continue
			}
			dst.Consume(r.from)
			data = []byte(value)
		}
		var err error
		switch r.kind {
		case readJSON:
			err = jsonrec.Read(data, dst)
		case readKV:
			err = kv.Read(data, r.sep, dst)
		case readCSV:
			err = csvrec.Read(data, r.columns, dst)
		case readCEF:
			err = cef.Read(data, dst)
		case readLEEF:
			err = leef.Read(data, dst)
		}
		if err != nil {
			return l, err
		}
	}
	return l, nil
}

// parseChain là parse của parser có chuỗi bộ đọc.
func (p *Program) parseChain(in parsers.Input, visit func(string)) (ocsf.Event, error) {
	f, err := p.frame(in, visit)
	if err != nil {
		return ocsf.Event{}, err
	}
	defer p.release(f)
	l, err := p.readChain(in, &f.fields)
	if err != nil {
		return syslog.BaseEvent(l.header), err
	}
	return p.finish(f, in, l)
}

// finish chọn ca cho các trường đã đọc và dựng sự kiện; dùng cho một dòng và cho từng phần tử được tách. Trường nào ca
// không đọc thì vào unmapped đúng tên của nó; ca lớp 0 hay không ca nào khớp thì mọi trường vào unmapped của Base Event.
// Ca lớp 0 đặt time (ADR-0065) thì Base Event mang giờ đó, còn trường giờ vẫn nằm ở unmapped.
func (p *Program) finish(f *frame, in parsers.Input, l line) (ocsf.Event, error) {
	f.time = l.header.Time
	f.fields.Each(func(field parsers.Field) {
		if i, ok := p.slotOf[field.Name]; ok {
			f.slots[i] = field.Value
		}
	})
	c, ev, err := p.apply(f, in)
	switch {
	case c == nil:
		return chainBase(l, &f.fields), fmt.Errorf("%w: no case of parser %s matches", parsers.ErrSyntax, p.name)
	case errors.Is(err, parsers.ErrDropped), errors.Is(err, parsers.ErrSampled):
		return ocsf.Event{}, err
	case err != nil:
		return chainBase(l, &f.fields), err
	case c.class == ocsf.ClassBase:
		return withDeviceTime(chainBase(l, &f.fields), ev.Time), nil
	}
	for _, field := range f.fields.All() {
		if !c.consumed[field.Name] {
			keepField(&ev, field)
		}
	}
	return ev, nil
}

// chainBase là phần đọc được của một dòng không ca nào nhận: giờ, máy, ứng dụng của header và mọi trường.
func chainBase(l line, fields *parsers.Fields) ocsf.Event {
	ev := syslog.BaseEvent(l.header)
	for _, field := range fields.All() {
		keepField(&ev, field)
	}
	return ev
}

// keepField chép một trường vào unmapped. Trường rỗng thì bỏ. Khoá đã có người ghi (set viết unmapped.<tên> từ trường
// khác, hay app_name của header) thì thêm hậu tố, để không giá trị nào đè giá trị nào.
func keepField(ev *ocsf.Event, field parsers.Field) {
	if field.Value == "" {
		return
	}
	if ev.Unmapped == nil {
		ev.Unmapped = map[string]string{}
	}
	key := field.Name
	for n := 2; ; n++ {
		old, taken := ev.Unmapped[key]
		if !taken || old == field.Value {
			break
		}
		key = field.Name + "_" + strconv.Itoa(n)
	}
	ev.Unmapped[key] = field.Value
}

var _ parsers.Splitter = (*Program)(nil)

// Split cài parsers.Splitter: tách mảng khai ở split_array thành một sự kiện mỗi phần tử. ok = false khi parser không
// khai, header hỏng, dòng không đọc được, hay trường khai vắng mặt hoặc không phải mảng: Parse nói những điều đó. Dùng
// được từ nhiều goroutine.
func (p *Program) Split(_ context.Context, in parsers.Input, sample func(int) uint32) ([]parsers.Part, bool) {
	return p.splitLine(in, sample, nil)
}

// TraceSplit như Split, thêm: gọi visit với từng nhánh mà các phần tử đi qua. Dùng lúc kiểm parser.
func (p *Program) TraceSplit(_ context.Context, in parsers.Input, sample func(int) uint32, visit func(string)) ([]parsers.Part, bool) {
	return p.splitLine(in, sample, visit)
}

// splitLine là thân chung của Split và TraceSplit. Quá trần (hơn jsonrec.MaxElements phần tử, trường ngoài mảng quá
// maxOuterFields byte, hay mảng rỗng) thì trả đúng một phần mang cả dòng và parsers.ErrSplitLimit: tách một nửa rồi bỏ
// phần còn lại là mất dữ liệu mà không ai thấy.
func (p *Program) splitLine(in parsers.Input, sample func(int) uint32, visit func(string)) ([]parsers.Part, bool) {
	if p.split == "" {
		return nil, false
	}
	var outer parsers.Fields
	l, err := p.readHeader(in)
	if err != nil {
		return nil, false
	}
	elements, found, err := jsonrec.ReadSplit(l.header.Msg, p.split, &outer)
	limit := func() ([]parsers.Part, bool) {
		return []parsers.Part{{Raw: in.Payload, Event: syslog.BaseEvent(l.header), Err: parsers.ErrSplitLimit}}, true
	}
	switch {
	case errors.Is(err, parsers.ErrSplitLimit):
		return limit()
	case err != nil || !found:
		return nil, false
	}
	shared := outer.All()
	size := 0
	for _, field := range shared {
		size += len(field.Name) + len(field.Value)
	}
	if len(elements) == 0 || size > maxOuterFields {
		return limit()
	}
	out := make([]parsers.Part, len(elements))
	for i, element := range elements {
		child := in
		if sample != nil {
			child.Sample = sample(i)
		}
		out[i] = p.splitOne(child, l, element, shared, visit)
	}
	return out, true
}

// splitOne dựng sự kiện của một phần tử: máy và ứng dụng của header, rồi trường của phần tử (giữ đúng tên, vì ca đọc
// chúng), rồi trường ngoài mảng. in.Payload vẫn là cả dòng; phần tử chỉ là Raw. msg không có ở sự kiện con: chép cả dòng
// vào từng con là cấp phát theo tích số phần tử nhân độ dài dòng.
func (p *Program) splitOne(in parsers.Input, l line, element []byte, shared []parsers.Field, visit func(string)) parsers.Part {
	part := parsers.Part{Raw: element}
	f, err := p.frame(in, visit)
	if err != nil {
		part.Err = err
		return part
	}
	defer p.release(f)
	err = addHeader(&f.fields, parsers.Field{Name: "host", Value: l.header.Hostname},
		parsers.Field{Name: "app", Value: l.header.AppName})
	if err == nil {
		err = jsonrec.Element(element, p.split, &f.fields)
	}
	for i := 0; err == nil && i < len(shared); i++ {
		err = f.fields.Add(shared[i].Name, shared[i].Value)
	}
	if err != nil {
		part.Event, part.Err = syslog.BaseEvent(l.header), err
		return part
	}
	part.Event, part.Err = p.finish(f, in, l)
	return part
}
