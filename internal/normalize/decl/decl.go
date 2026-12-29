// Package decl chạy parser khai báo bằng YAML (LLD 11 mục 3.2, ADR-0032). Compile đọc tệp một lần ra một Program gồm các
// closure đã gắn sẵn chỉ số ô; lúc chạy chỉ gọi hàm, không đọc lại cấu hình. Tập thao tác đóng: không biến, vòng lặp,
// biểu thức hay gọi hàm (G3B-5), nên tệp của người lạ không treo được normalizer và mọi parser kiểm được bằng máy.
package decl

import (
	"context"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
)

// Các ô bộ đọc syslog điền, luôn đứng đầu bảng ô nên bộ đọc ghi thẳng theo chỉ số. Giờ không phải ô: nó đi riêng ở
// frame.time để khỏi đổi qua chữ.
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
	pool          sync.Pool // *frame cỡ đúng cho chương trình này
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
	drop     bool   // bước drop: dòng khớp không ra sự kiện nào
	oneIn    uint32 // bước sample: giữ một trong chừng này dòng; 0 là giữ hết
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

// Trace như Parse, thêm: gọi visit với từng nhánh (tên như Branches) mà dòng này đi qua. Dùng lúc kiểm parser, không
// dùng ở đường nóng; Parse không trả giá gì cho nó ngoài một phép so nil.
func (p *Program) Trace(_ context.Context, in parsers.Input, visit func(branch string)) (ocsf.Event, error) {
	return p.parse(in, visit)
}

// Parse đọc header syslog rồi thử các ca theo thứ tự trong tệp; ca đầu khớp thì dừng. Dòng không có header nào được coi
// là MSG trần, vì bộ chuyển log đọc journald chỉ gửi phần thông điệp. Không ca nào khớp, hay một giá trị không đổi được,
// thì trả parsers.ErrSyntax kèm phần header đã đọc để Base Event còn máy và giờ.
func (p *Program) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	return p.parse(in, nil)
}

// parse là thân chung của Parse và Trace.
func (p *Program) parse(in parsers.Input, visit func(string)) (ocsf.Event, error) {
	m := syslog.Message{Msg: in.Payload}
	if syslog.Detect(in.Payload) != 0 {
		var err error
		if m, err = syslog.Parse(in.Payload, in.Location, in.ReceivedAt); err != nil {
			return ocsf.Event{}, err // có header mà hỏng: không đoán phần còn lại
		}
	}
	f, ok := p.pool.Get().(*frame)
	if !ok {
		return ocsf.Event{}, fmt.Errorf("parser %s: not compiled with Compile", p.name)
	}
	// Xoá ô trước khi trả về pool: ô giữ chữ của dòng log, pool mà còn trỏ tới thì cả dòng không được thu hồi. Ca khớp
	// luôn ghi đủ mọi ô nó đọc, nên đây không phải thứ giữ cho kết quả đúng.
	defer func() {
		clear(f.slots)
		f.visit = nil
		p.pool.Put(f)
	}()
	f.time, f.visit = m.Time, visit
	f.slots[slotHost], f.slots[slotApp], f.slots[slotMsg] = m.Hostname, m.AppName, string(m.Msg)

	for i := range p.cases {
		c := &p.cases[i]
		if !c.matches(f) {
			continue
		}
		if visit != nil {
			visit(c.branch)
		}
		if c.drop {
			return ocsf.Event{}, parsers.ErrDropped
		}
		if c.oneIn > 0 && in.Sample%c.oneIn != 0 {
			return ocsf.Event{}, parsers.ErrSampled
		}
		activity := c.activity
		if c.byMethod {
			if activity = httpMethods[f.slots[c.method]]; activity == 0 {
				activity = ocsf.ActivityOther
			}
		}
		ev := ocsf.Event{
			ClassUID:    c.class,
			CategoryUID: c.class / 1000,
			ActivityID:  activity,
			TypeUID:     ocsf.TypeUID(c.class, activity),
			Time:        parsers.UnixMilli(f.time),
		}
		for _, s := range c.steps {
			if err := s(f, &ev); err != nil {
				return syslog.BaseEvent(m), err
			}
		}
		return ev, nil
	}
	// Dựng phần header chỉ khi cần: đường khớp không phải trả giá cho nó.
	return syslog.BaseEvent(m), fmt.Errorf("%w: no case of parser %s matches", parsers.ErrSyntax, p.name)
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
