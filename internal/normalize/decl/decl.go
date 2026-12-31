// Package decl chạy parser khai báo bằng YAML (LLD 11 mục 3.2, ADR-0032). Compile đọc tệp một lần ra một Program gồm các
// closure đã gắn sẵn chỉ số ô; lúc chạy chỉ gọi hàm, không đọc lại cấu hình. Tập thao tác đóng: không biến, vòng lặp,
// biểu thức hay gọi hàm (G3B-5), nên tệp của người lạ không treo được normalizer và mọi parser kiểm được bằng máy.
package decl

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/winevent"
)

// Các ô bộ đọc syslog điền, luôn đứng đầu bảng ô nên bộ đọc ghi thẳng theo chỉ số. Giờ không phải ô: nó đi riêng ở
// frame.time để khỏi đổi qua chữ. Bộ đọc windows_event có tên trường theo sự kiện nên tra ô theo tên (Program.slotOf).
const (
	slotHost = iota
	slotApp
	slotMsg
	fixedSlots
)

// Program là một parser đã biên dịch. Bất biến sau Compile nên nhiều goroutine dùng chung được.
type Program struct {
	name, version string
	maskSteps     []maskStep
	cases         []caseProgram
	core          []string
	fields        []string
	branches      []string
	readers       []reader       // chuỗi bộ đọc của khoá read
	mode          mode           // suy từ readers
	split         string         // trường mảng của split_array, rỗng khi không tách
	slotOf        map[string]int // tên trường → ô, cho windows_event và chuỗi bộ đọc; chỉ đọc sau Compile
	pool          sync.Pool      // *frame cỡ đúng cho chương trình này
}

var _ parsers.Parser = (*Program)(nil)

// condition là một điều kiện của when: một ô, và hoặc một regex (kèm các nhóm chép ra ô) hoặc một phép so.
type condition struct {
	field    int
	re       *regexp.Regexp // nil khi điều kiện không phải regex
	match    func(string) bool
	captures []capture
}

// caseProgram là một ca: các điều kiện (mọi cái phải đúng), lớp và các bước ghi.
type caseProgram struct {
	name     string
	branch   string // tên nhánh của ca, như Branches trả
	conds    []condition
	writes   []string // tên các trường mà set ghi
	keeps    []string // tên trường nguồn mà tệp khai là để ở unmapped
	class    uint32
	activity uint32
	byMethod bool // activity lấy từ phương thức HTTP ở ô method
	method   int
	steps    []step
	drop     bool            // bước drop: dòng khớp không ra sự kiện nào
	oneIn    uint32          // bước sample: giữ một trong chừng này dòng; 0 là giữ hết
	consumed map[string]bool // windows_event và chuỗi bộ đọc: trường mà set đã đọc, nên không chép thêm vào unmapped
}

// capture chép nhóm thứ group của regex vào ô slot.
type capture struct{ group, slot int }

// step ghi một trường của sự kiện từ các ô. Lỗi là giá trị trong log không đổi được sang kiểu của trường: cả dòng thành
// Base Event, vì một sự kiện thiếu địa chỉ nguồn trông như đúng mà luật thì bỏ sót.
type step func(f *frame, ev *ocsf.Event) error

// frame là chỗ làm việc của một lần Parse, lấy lại từ pool để đường nóng không cấp phát bảng ô mỗi dòng.
type frame struct {
	slots  []string
	fields parsers.Fields // chỉ chuỗi bộ đọc dùng
	time   time.Time
	loc    *time.Location // múi giờ của nguồn, cho as: time với giờ không ghi múi
	visit  func(string)   // khác nil chỉ trong Trace: được gọi với từng nhánh đi qua
}

// Name trả id của tệp parser, khớp giá trị parser trong cấu hình nguồn.
func (p *Program) Name() string { return p.name }

// Version trả phiên bản đầu ra ghi trong tệp.
func (p *Program) Version() string { return p.version }

// Format là parsers.JSON khi và chỉ khi bộ đọc đầu tiên là json: parser đó được đưa cả đối tượng, còn các parser khác
// được Normalizer bóc vỏ của bộ chuyển log trước (ADR-0040).
func (p *Program) Format() parsers.Format {
	if p.readers[0].kind == readJSON {
		return parsers.JSON
	}
	return parsers.Text
}

// Fields trả mọi trường mà parser có thể ghi qua set của các ca, xếp theo tên, kể cả unmapped.<tên>. Đây là danh sách
// trường parser khai (kế hoạch 3B mục 3B.2): suy từ tệp nên không lệch được với tệp, và CI đòi mỗi trường có ít nhất một
// mẫu cho ra nó. Người gọi không được sửa.
func (p *Program) Fields() []string { return p.fields }

// Core trả các trường mà tệp khai là cốt lõi: mất chúng thì nguồn đã đổi định dạng (mục 3.2, ticket 36). Người gọi
// không được sửa.
func (p *Program) Core() []string { return p.core }

// Branches trả mọi nhánh của tệp theo thứ tự trong tệp: mỗi ca, và mỗi giá trị của mỗi bảng map. Cổng kiểm đòi mẫu đi
// qua hết, vì nhánh không mẫu nào chạm là chỗ ánh xạ sai nằm yên. Mỗi regex của bước mask cũng là một nhánh, đứng
// trước các ca: một regex che không bao giờ khớp mẫu là bí mật lọt mà không ai biết. Người gọi không được sửa.
func (p *Program) Branches() []string { return p.branches }

// ReadsStructure báo bộ đọc cuối của tệp đọc một định dạng có cấu trúc (json, cef, leef, XML của windows_event), tức
// dòng hỏng định dạng do chính bộ đọc báo lỗi. Chỉ parser như vậy được có ca lớp 0 nhận hết (ADR-0050), và cổng 4 hỏi
// điều này. kv và csv không tính: bộ đọc của chúng nhận gần như mọi dòng chữ.
func (p *Program) ReadsStructure() bool {
	switch p.readers[len(p.readers)-1].kind {
	case readJSON, readCEF, readLEEF, readWindows:
		return true
	}
	return false
}

// CaseSchema là hình của một ca: lớp OCSF và mọi trường mà sự kiện của nó được khai là mang.
type CaseSchema struct {
	Case   string
	Class  uint32
	Fields []string // trường mà set ghi và unmapped.<tên> của keeps, xếp theo tên
}

// Schema trả hình của từng ca (trừ ca drop) theo thứ tự trong tệp. Bộ dịch Sigma và kho nội dung dùng nó để biết parser
// nào cho ra trường nào (ADR-0057). Trả bản mới mỗi lần gọi.
func (p *Program) Schema() []CaseSchema {
	out := make([]CaseSchema, 0, len(p.cases))
	for i := range p.cases {
		c := &p.cases[i]
		if c.drop {
			continue
		}
		list := slices.Clone(c.writes)
		for _, name := range c.keeps {
			list = append(list, unmappedPrefix+name)
		}
		slices.Sort(list)
		out = append(out, CaseSchema{Case: c.name, Class: c.class, Fields: slices.Compact(list)})
	}
	return out
}

// Trace như Parse, thêm: gọi visit với từng nhánh (tên như Branches) mà dòng này đi qua. Dùng lúc kiểm parser, không
// dùng ở đường nóng; Parse không trả giá gì cho nó ngoài một phép so nil.
func (p *Program) Trace(_ context.Context, in parsers.Input, visit func(branch string)) (ocsf.Event, error) {
	return p.parse(in, visit)
}

// Parse đọc header syslog rồi thử các ca theo thứ tự trong tệp; ca đầu khớp thì dừng. Dòng không có header nào được coi
// là MSG trần, vì bộ chuyển log đọc journald chỉ gửi phần thông điệp. Ca khớp là lớp 0 thì trả phần header làm Base Event
// và không có lỗi; ca đó đặt time thì giờ của dòng thay giờ header (ADR-0065). Không ca nào khớp, hay một giá trị không đổi được, thì trả parsers.ErrSyntax kèm phần header đã đọc để
// Base Event còn máy và giờ.
func (p *Program) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	return p.parse(in, nil)
}

// parse là thân chung của Parse và Trace.
func (p *Program) parse(in parsers.Input, visit func(string)) (ocsf.Event, error) {
	switch p.mode {
	case modeWindows:
		return p.parseWindows(in, visit)
	case modeChain:
		return p.parseChain(in, visit)
	case modeSyslog:
	}
	m, err := syslogLine(in)
	if err != nil {
		return ocsf.Event{}, err
	}
	f, err := p.frame(in, visit)
	if err != nil {
		return ocsf.Event{}, err
	}
	defer p.release(f)
	f.time = m.Time
	f.slots[slotHost], f.slots[slotApp], f.slots[slotMsg] = m.Hostname, m.AppName, string(m.Msg)

	c, ev, err := p.apply(f, in)
	switch {
	case c == nil:
		// Dựng phần header chỉ khi cần: đường khớp không phải trả giá cho nó.
		return syslog.BaseEvent(m), fmt.Errorf("%w: no case of parser %s matches", parsers.ErrSyntax, p.name)
	case errors.Is(err, parsers.ErrDropped), errors.Is(err, parsers.ErrSampled):
		return ocsf.Event{}, err
	case err != nil:
		return syslog.BaseEvent(m), err
	case c.class == ocsf.ClassBase:
		return withDeviceTime(syslog.BaseEvent(m), ev.Time), nil
	}
	return ev, nil
}

// syslogLine tách header của một dòng cho parser chỉ đọc syslog. Dòng không có header thì Msg là cả dòng.
//
// Header hỏng là lỗi khi dòng mở đầu bằng "<PRI>": đó chắc chắn là syslog, và đoán phần còn lại là đoán sai máy, sai giờ.
// Không có <PRI> thì "header" chỉ là đoán từ chữ đầu dòng (một giờ ISO, tên tháng), và đoán không ra nghĩa là dòng không
// có header: log ứng dụng như error log của MySQL cũng mở đầu bằng giờ. Ca nào khớp cả dòng thì đọc được, không ca nào
// khớp thì vẫn là lỗi như trước.
func syslogLine(in parsers.Input) (syslog.Message, error) {
	whole := syslog.Message{Msg: in.Payload}
	if syslog.Detect(in.Payload) == 0 {
		return whole, nil
	}
	m, err := syslog.Parse(in.Payload, in.Location, in.ReceivedAt)
	switch {
	case err == nil:
		return m, nil
	case in.Payload[0] == '<':
		return syslog.Message{}, err
	}
	return whole, nil
}

// parseWindows đọc XML rồi thử các ca. Trường của sự kiện mà ca khớp không chép đi đâu thì vào unmapped với đúng tên của
// Windows; ca lớp 0 khớp, hay không ca nào khớp, thì mọi trường vào unmapped của Base Event, nên loại sự kiện chưa có lớp
// vẫn tìm được theo EventID hay theo trường (mục 3.10). Hai trường hợp chỉ khác nhau ở lỗi: ca lớp 0 nói "đọc được",
// không ca nào khớp là parsers.ErrSyntax (ADR-0050). "-" là cách Windows ghi "không có", nên được coi là rỗng.
func (p *Program) parseWindows(in parsers.Input, visit func(string)) (ocsf.Event, error) {
	w, err := winevent.Parse(in.Payload)
	if err != nil {
		return ocsf.Event{}, err
	}
	f, err := p.frame(in, visit)
	if err != nil {
		return ocsf.Event{}, err
	}
	defer p.release(f)
	f.time = w.Time
	if i, ok := p.slotOf[winevent.KeyField]; ok {
		f.slots[i] = w.Key
	}
	for _, field := range w.Fields {
		if i, ok := p.slotOf[field.Name]; ok && field.Value != "-" {
			f.slots[i] = field.Value
		}
	}

	c, ev, err := p.apply(f, in)
	switch {
	case c == nil:
		return windowsBase(w), fmt.Errorf("%w: no case of parser %s matches", parsers.ErrSyntax, p.name)
	case errors.Is(err, parsers.ErrDropped), errors.Is(err, parsers.ErrSampled):
		return ocsf.Event{}, err
	case err != nil:
		return windowsBase(w), err
	case c.class == ocsf.ClassBase:
		return withDeviceTime(windowsBase(w), ev.Time), nil
	}
	for _, field := range w.Fields {
		if !c.consumed[field.Name] {
			keep(&ev, field)
		}
	}
	return ev, nil
}

// windowsBase là phần đọc được của một sự kiện không ca nào nhận: giờ, máy và mọi trường.
func windowsBase(w winevent.Event) ocsf.Event {
	ev := ocsf.Event{Time: parsers.UnixMilli(w.Time)}
	if w.Computer != "" {
		ev.Device = &ocsf.Device{Hostname: w.Computer}
	}
	for _, field := range w.Fields {
		if field.Name != winevent.FieldComputer {
			keep(&ev, field)
		}
	}
	return ev
}

// keep chép một trường của sự kiện Windows vào unmapped, trừ trường rỗng hay "-".
func keep(ev *ocsf.Event, field parsers.Field) {
	if field.Value == "" || field.Value == "-" {
		return
	}
	if ev.Unmapped == nil {
		ev.Unmapped = map[string]string{}
	}
	ev.Unmapped[field.Name] = field.Value
}

// frame lấy một khung làm việc từ pool cho một dòng của in. Người gọi đặt time sau khi bộ đọc biết giờ của dòng.
func (p *Program) frame(in parsers.Input, visit func(string)) (*frame, error) {
	f, ok := p.pool.Get().(*frame)
	if !ok {
		return nil, fmt.Errorf("parser %s: not compiled with Compile", p.name)
	}
	f.time, f.loc, f.visit = time.Time{}, in.Location, visit
	return f, nil
}

// release xoá ô rồi trả khung về pool: ô giữ chữ của dòng log, pool mà còn trỏ tới thì cả dòng không được thu hồi. Đây
// cũng là thứ giữ cho bộ đọc windows_event đúng: trường mà sự kiện này không có phải đọc ra rỗng, không phải giá trị của
// sự kiện trước.
func (p *Program) release(f *frame) {
	clear(f.slots)
	f.fields.Reset()
	f.visit = nil
	p.pool.Put(f)
}

// apply thử các ca theo thứ tự trong tệp và dựng sự kiện của ca đầu khớp. c là nil khi không ca nào khớp. Lỗi là
// ErrDropped, ErrSampled, hay một giá trị không đổi được sang kiểu của trường. Ca lớp 0 khớp thì ev chỉ mang time khi ca
// đặt nó (ADR-0065), còn lại rỗng: người gọi dựng Base Event từ phần bộ đọc đã đọc rồi đặt giờ đó bằng withDeviceTime.
func (p *Program) apply(f *frame, in parsers.Input) (c *caseProgram, ev ocsf.Event, err error) {
	for i := range p.cases {
		c = &p.cases[i]
		if !c.matches(f) {
			continue
		}
		if f.visit != nil {
			f.visit(c.branch)
		}
		if c.drop {
			return c, ev, parsers.ErrDropped
		}
		if c.oneIn > 0 && in.Sample%c.oneIn != 0 {
			return c, ev, parsers.ErrSampled
		}
		if c.class == ocsf.ClassBase {
			// Bước duy nhất mà ca lớp 0 có thể mang là time; không có thì ev.Time là 0, tức giữ giờ header.
			return c, ev, c.run(f, &ev)
		}
		activity := c.activity
		if c.byMethod {
			if activity = httpMethods[f.slots[c.method]]; activity == 0 {
				activity = ocsf.ActivityOther
			}
		}
		ev = ocsf.Event{
			ClassUID: c.class,
			// Lớp của phần mở rộng OCSF mang mã phần mở rộng ở hàng trăm nghìn: 201002 thuộc nhóm 1.
			CategoryUID: c.class % 100_000 / 1000,
			ActivityID:  activity,
			TypeUID:     ocsf.TypeUID(c.class, activity),
			Time:        parsers.UnixMilli(f.time),
		}
		return c, ev, c.run(f, &ev)
	}
	return nil, ev, nil
}

// run chạy các bước ghi của ca lên ev theo thứ tự trong tệp và dừng ở lỗi đổi kiểu đầu tiên: khi đó ev dở dang và
// người gọi bỏ nó, lấy Base Event.
func (c *caseProgram) run(f *frame, ev *ocsf.Event) error {
	for _, s := range c.steps {
		if err := s(f, ev); err != nil {
			return err
		}
	}
	return nil
}

// withDeviceTime đặt giờ thiết bị at (mili giây epoch) lên Base Event của một ca lớp 0 (ADR-0065); at bằng 0 nghĩa là
// ca không đặt time, hay trường của nó vắng hay rỗng, nên giờ header được giữ. Giờ này vẫn đi qua hàng rào T-28 của
// Normalizer như mọi giờ khác trong log.
func withDeviceTime(base ocsf.Event, at int64) ocsf.Event {
	if at != 0 {
		base.Time = at
	}
	return base
}

// CaseOf cho cổng kiểm biết branch (tên như Branches) có phải nhánh của một ca không, và ca đó có phải ca lớp 0 đặt
// time không (ADR-0065): cổng đòi mẫu của ca như vậy nêu time, vì đó là thứ duy nhất ca ghi. Nhánh của bảng map hay của
// mask trả ok là false. Thuần, dùng được từ nhiều goroutine.
func (p *Program) CaseOf(branch string) (deviceTime, ok bool) {
	for i := range p.cases {
		if c := &p.cases[i]; c.branch == branch {
			return c.class == ocsf.ClassBase && len(c.steps) > 0, true
		}
	}
	return false, false
}

// matches xét mọi điều kiện của ca; tất cả đúng thì mới chép các nhóm regex ra ô, để một ca khớp nửa chừng không đổi gì
// mà ca sau nhìn thấy. Mỗi regex chỉ chạy một lần cho một dòng.
func (c *caseProgram) matches(f *frame) bool {
	var (
		values [maxConditions]string
		locs   [maxConditions][]int
	)
	for i := range c.conds {
		cond := &c.conds[i]
		value := f.slots[cond.field]
		if cond.re == nil {
			if !cond.match(value) {
				return false
			}
			continue
		}
		loc := cond.re.FindStringSubmatchIndex(value)
		if loc == nil {
			return false
		}
		values[i], locs[i] = value, loc
	}
	for i := range c.conds {
		for _, cp := range c.conds[i].captures {
			from, to := locs[i][2*cp.group], locs[i][2*cp.group+1]
			if from < 0 {
				f.slots[cp.slot] = "" // nhóm tuỳ chọn không khớp
				continue
			}
			f.slots[cp.slot] = values[i][from:to]
		}
	}
	return true
}
