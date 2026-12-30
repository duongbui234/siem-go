// Package decl chạy parser khai báo bằng YAML (LLD 11 mục 3.2, ADR-0032). Compile đọc tệp một lần ra một Program gồm các
// closure đã gắn sẵn chỉ số ô; lúc chạy chỉ gọi hàm, không đọc lại cấu hình. Tập thao tác đóng: không biến, vòng lặp,
// biểu thức hay gọi hàm (G3B-5), nên tệp của người lạ không treo được normalizer và mọi parser kiểm được bằng máy.
package decl

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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
	windows       bool           // đọc bằng windows_event thay vì syslog
	slotOf        map[string]int // tên trường → ô, chỉ cho windows_event; chỉ đọc sau Compile
	pool          sync.Pool      // *frame cỡ đúng cho chương trình này
}

var _ parsers.Parser = (*Program)(nil)

// caseProgram là một ca: điều kiện trên một ô, các nhóm regex chép ra ô, lớp và các bước ghi.
type caseProgram struct {
	name     string
	branch   string // tên nhánh của ca, như Branches trả
	field    int
	re       *regexp.Regexp // nil khi điều kiện không phải regex
	match    func(string) bool
	captures []capture
	class    uint32
	activity uint32
	byMethod bool // activity lấy từ phương thức HTTP ở ô method
	method   int
	steps    []step
	drop     bool            // bước drop: dòng khớp không ra sự kiện nào
	oneIn    uint32          // bước sample: giữ một trong chừng này dòng; 0 là giữ hết
	consumed map[string]bool // chỉ windows_event: trường mà set đã đọc, nên không chép thêm vào unmapped
}

// capture chép nhóm thứ group của regex vào ô slot.
type capture struct{ group, slot int }

// step ghi một trường của sự kiện từ các ô. Lỗi là giá trị trong log không đổi được sang kiểu của trường: cả dòng thành
// Base Event, vì một sự kiện thiếu địa chỉ nguồn trông như đúng mà luật thì bỏ sót.
type step func(f *frame, ev *ocsf.Event) error

// frame là chỗ làm việc của một lần Parse, lấy lại từ pool để đường nóng không cấp phát bảng ô mỗi dòng.
type frame struct {
	slots []string
	time  time.Time
	visit func(string) // khác nil chỉ trong Trace: được gọi với từng nhánh đi qua
}

// Name trả id của tệp parser, khớp giá trị parser trong cấu hình nguồn.
func (p *Program) Name() string { return p.name }

// Version trả phiên bản đầu ra ghi trong tệp.
func (p *Program) Version() string { return p.version }

// Format báo parser đọc chữ. Bộ đọc duy nhất hiện có là syslog; bộ đọc JSON (ticket 39) sẽ trả parsers.JSON.
func (p *Program) Format() parsers.Format { return parsers.Text }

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

// ReadsStructure báo bộ đọc của tệp đọc một định dạng có cấu trúc (hôm nay là XML của windows_event), tức dòng hỏng
// định dạng do chính bộ đọc báo lỗi. Chỉ parser như vậy được có ca lớp 0 nhận hết (ADR-0050), và cổng 4 hỏi điều này.
func (p *Program) ReadsStructure() bool { return p.windows }

// Trace như Parse, thêm: gọi visit với từng nhánh (tên như Branches) mà dòng này đi qua. Dùng lúc kiểm parser, không
// dùng ở đường nóng; Parse không trả giá gì cho nó ngoài một phép so nil.
func (p *Program) Trace(_ context.Context, in parsers.Input, visit func(branch string)) (ocsf.Event, error) {
	return p.parse(in, visit)
}

// Parse đọc header syslog rồi thử các ca theo thứ tự trong tệp; ca đầu khớp thì dừng. Dòng không có header nào được coi
// là MSG trần, vì bộ chuyển log đọc journald chỉ gửi phần thông điệp. Ca khớp là lớp 0 thì trả phần header làm Base Event
// và không có lỗi. Không ca nào khớp, hay một giá trị không đổi được, thì trả parsers.ErrSyntax kèm phần header đã đọc để
// Base Event còn máy và giờ.
func (p *Program) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	return p.parse(in, nil)
}

// parse là thân chung của Parse và Trace.
func (p *Program) parse(in parsers.Input, visit func(string)) (ocsf.Event, error) {
	if p.windows {
		return p.parseWindows(in, visit)
	}
	m := syslog.Message{Msg: in.Payload}
	if syslog.Detect(in.Payload) != 0 {
		var err error
		if m, err = syslog.Parse(in.Payload, in.Location, in.ReceivedAt); err != nil {
			return ocsf.Event{}, err // có header mà hỏng: không đoán phần còn lại
		}
	}
	f, err := p.frame(m.Time, visit)
	if err != nil {
		return ocsf.Event{}, err
	}
	defer p.release(f)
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
		return syslog.BaseEvent(m), nil
	}
	return ev, nil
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
	f, err := p.frame(w.Time, visit)
	if err != nil {
		return ocsf.Event{}, err
	}
	defer p.release(f)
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
		return windowsBase(w), nil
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
func keep(ev *ocsf.Event, field winevent.Field) {
	if field.Value == "" || field.Value == "-" {
		return
	}
	if ev.Unmapped == nil {
		ev.Unmapped = map[string]string{}
	}
	ev.Unmapped[field.Name] = field.Value
}

// frame lấy một khung làm việc từ pool.
func (p *Program) frame(at time.Time, visit func(string)) (*frame, error) {
	f, ok := p.pool.Get().(*frame)
	if !ok {
		return nil, fmt.Errorf("parser %s: not compiled with Compile", p.name)
	}
	f.time, f.visit = at, visit
	return f, nil
}

// release xoá ô rồi trả khung về pool: ô giữ chữ của dòng log, pool mà còn trỏ tới thì cả dòng không được thu hồi. Đây
// cũng là thứ giữ cho bộ đọc windows_event đúng: trường mà sự kiện này không có phải đọc ra rỗng, không phải giá trị của
// sự kiện trước.
func (p *Program) release(f *frame) {
	clear(f.slots)
	f.visit = nil
	p.pool.Put(f)
}

// apply thử các ca theo thứ tự trong tệp và dựng sự kiện của ca đầu khớp. c là nil khi không ca nào khớp. Lỗi là
// ErrDropped, ErrSampled, hay một giá trị không đổi được sang kiểu của trường. Ca lớp 0 khớp thì ev rỗng: người gọi dựng
// Base Event từ phần bộ đọc đã đọc.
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
			return c, ev, nil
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
		for _, s := range c.steps {
			if err := s(f, &ev); err != nil {
				return c, ev, err
			}
		}
		return c, ev, nil
	}
	return nil, ev, nil
}

// matches xét điều kiện của ca; regex khớp thì chép các nhóm có tên ra ô ngay, để mỗi dòng chỉ chạy regex một lần.
func (c *caseProgram) matches(f *frame) bool {
	value := f.slots[c.field]
	if c.re == nil {
		return c.match(value)
	}
	loc := c.re.FindStringSubmatchIndex(value)
	if loc == nil {
		return false
	}
	for _, cp := range c.captures {
		from, to := loc[2*cp.group], loc[2*cp.group+1]
		if from < 0 {
			f.slots[cp.slot] = "" // nhóm tuỳ chọn không khớp
			continue
		}
		f.slots[cp.slot] = value[from:to]
	}
	return true
}
