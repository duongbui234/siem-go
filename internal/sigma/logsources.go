package sigma

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này đọc bảng nguồn log (logsources.yaml) và trả lời một câu hỏi cho bộ dịch: với loại log này, trường Sigma tên
// thế này tìm ở đâu trong siem-go.

//go:embed logsources.yaml
var builtinSources []byte

// builtin đọc bảng nhúng một lần cho cả tiến trình: bảng không đổi khi đang chạy.
var builtin = sync.OnceValues(func() (Sources, error) { return ParseSources(builtinSources) })

// Builtin trả bảng nguồn log đi kèm binary. Lỗi chỉ xảy ra khi bảng nhúng sai, là điều test của gói chặn. Dùng đồng thời
// được.
func Builtin() (Sources, error) { return builtin() }

// Sources là bảng nguồn log đã đọc và kiểm. Giá trị zero là bảng rỗng: mọi luật đều "không biết loại log". Không đổi sau
// khi đọc, nên dùng đồng thời được.
type Sources struct{ byKey map[logSource]*source }

// logSource là khoá logsource của một luật Sigma; khoá không viết là chuỗi rỗng.
type logSource struct {
	Product  string `yaml:"product"`
	Category string `yaml:"category"`
	Service  string `yaml:"service"`
}

// String viết logsource cho câu lỗi.
func (l logSource) String() string {
	var parts []string
	for _, p := range []struct{ k, v string }{{"product", l.Product}, {"category", l.Category}, {"service", l.Service}} {
		if p.v != "" {
			parts = append(parts, p.k+"="+p.v)
		}
	}
	return strings.Join(parts, " ")
}

// source là một mục của bảng; nghĩa từng khoá ở đầu logsources.yaml.
type source struct {
	LogSource    logSource            `yaml:"logsource"`
	Filter       []string             `yaml:"filter"`
	Entity       []string             `yaml:"entity"`
	XML          bool                 `yaml:"xml"`
	Passthrough  bool                 `yaml:"passthrough"`
	Unmapped     []string             `yaml:"unmapped"`
	Fields       map[string]fieldSpec `yaml:"fields"`
	Moved        []moved              `yaml:"moved"`
	Unsearchable map[string]string    `yaml:"unsearchable"`
	Records      *records             `yaml:"records"`

	unmapped map[string]bool // Unmapped dạng tập
}

// records nói một loại log ghi một việc thành nhiều dòng, mỗi dòng một loại bản ghi chỉ mang một phần trường (auditd).
// siem-go không ghép các dòng đó (ADR-0036 mục 7), nên bộ dịch dùng bảng này để nhận ra luật đòi trường của hai loại bản
// ghi: luật như vậy không bao giờ kêu. Mọi tên đều là tên trường trong danh sách unmapped của mục.
type records struct {
	Field  string              `yaml:"field"`  // trường nói loại của dòng
	Common []string            `yaml:"common"` // trường mà loại nào cũng có, gồm Field
	Kinds  map[string][]string `yaml:"kinds"`  // loại bản ghi → trường riêng của nó
	Only   []string            `yaml:"only"`   // trường mà loại không nêu ở kinds không bao giờ mang
}

// fieldSpec là chỗ tìm của một trường Sigma không nằm ở unmapped.<tên>.
type fieldSpec struct {
	To   []string `yaml:"to"`
	Stem bool     `yaml:"stem"`
}

// moved là một trường mà parser chuyển khỏi unmapped ở một số mã sự kiện của kênh.
type moved struct {
	Field  string `yaml:"field"`
	To     string `yaml:"to"` // rỗng: cột đó câu tìm không đọc được
	Events []int  `yaml:"events"`
}

// windowsName là dạng tên trường mà bộ đọc XML sinh ra (winevent.fieldName). Tên khác không bao giờ có trong unmapped, và
// chữ đó đi vào câu truy vấn, nên phải kiểm trước.
var windowsName = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)

// jsonName là dạng tên trường mà bộ đọc json sinh ra: đối tượng lồng nhau nối bằng "." (userIdentity.type). Chặt hơn
// parsers.ValidName một chút (không chấm đầu, chấm cuối hay hai chấm liền) vì chữ này đi thẳng vào câu truy vấn.
var jsonName = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$`)

// passes báo nguồn này nhận thẳng tên trường Sigma name thành unmapped.<name> hay không. Mục không qua thẳng thì không
// bao giờ. Mục qua thẳng nhận đúng dạng tên mà bộ đọc của nó sinh ra: XML của Windows không có dấu chấm, JSON thì có.
// Tên ngoài dạng đó không thể nằm trong unmapped, nên nhận nó là dịch ra một luật không bao giờ kêu.
func (s *source) passes(name string) bool {
	switch {
	case !s.Passthrough:
		return false
	case s.XML:
		return windowsName.MatchString(name)
	}
	return len(name) <= 128 && jsonName.MatchString(name)
}

// ParseSources đọc và kiểm một bảng nguồn log. Lỗi nêu mục nào sai gì: khoá lạ, hai mục cùng logsource, điều kiện không
// biên dịch được, hay trường siem-go không tồn tại.
func ParseSources(data []byte) (Sources, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var file struct {
		Sources []*source `yaml:"sources"`
	}
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return Sources{}, fmt.Errorf("read log sources: %w", err)
	}
	out := Sources{byKey: map[logSource]*source{}}
	for _, s := range file.Sources {
		if err := s.check(); err != nil {
			return Sources{}, fmt.Errorf("log source %q: %w", s.LogSource, err)
		}
		if _, dup := out.byKey[s.LogSource]; dup {
			return Sources{}, fmt.Errorf("log source %q: listed twice", s.LogSource)
		}
		out.byKey[s.LogSource] = s
	}
	return out, nil
}

// groups chia sự kiện của một mục có records thành từng loại bản ghi, để hỏi query.Plan.CanMatch từng loại một. Loại nêu ở
// kinds biết giá trị của trường loại và chỉ mang trường chung cùng trường riêng của nó; nhóm cuối gom mọi loại còn lại: mang
// mọi trường trừ Only, và giá trị loại của nó không biết, chỉ biết không phải loại nào ở kinds. Trường ngoài unmapped thì nhóm nào cũng "có thể có": bảng không nói về
// chúng, và nói "không" sai thì bỏ mất một luật chạy được. Thứ tự nhóm không đổi giữa hai lần gọi.
func (s *source) groups() []query.Group {
	r := s.Records
	set := func(lists ...[]string) map[string]bool {
		out := map[string]bool{}
		for _, list := range lists {
			for _, name := range list {
				out[name] = true
			}
		}
		return out
	}
	has := func(carries func(string) bool) func(string) bool {
		return func(name string) bool {
			field, ok := strings.CutPrefix(name, "unmapped.")
			return !ok || carries(field)
		}
	}
	kinds := slices.Sorted(maps.Keys(r.Kinds))
	out := make([]query.Group, 0, len(kinds)+1)
	for _, kind := range kinds {
		own := set(r.Common, r.Kinds[kind])
		out = append(out, query.Group{
			Has:   has(func(field string) bool { return own[field] }),
			Value: func(name string) (string, bool) { return kind, name == "unmapped."+r.Field },
		})
	}
	only := set(r.Only)
	return append(out, query.Group{
		Has: has(func(field string) bool { return !only[field] }),
		Excluded: func(name string) []string {
			if name == "unmapped."+r.Field {
				return kinds
			}
			return nil
		},
	})
}

// check kiểm một mục và dựng tập tra của nó.
func (s *source) check() error {
	if s.LogSource == (logSource{}) {
		return errors.New("logsource is empty")
	}
	if len(s.Filter) == 0 {
		return errors.New("filter is empty: a rule would match events of every kind")
	}
	for _, f := range s.Filter {
		if _, err := query.Compile(f); err != nil {
			return fmt.Errorf("filter %q: %w", f, err)
		}
	}
	if len(s.Entity) < 1 || len(s.Entity) > 2 {
		return errors.New("entity must name one or two fields")
	}
	for _, name := range s.Entity {
		if _, ok := query.FieldByName(name); !ok {
			return fmt.Errorf("entity: unknown field %q", name)
		}
	}
	if s.Passthrough && len(s.Unmapped) > 0 {
		return errors.New("passthrough and a closed unmapped list cannot both be set")
	}
	s.unmapped = make(map[string]bool, len(s.Unmapped))
	for _, name := range s.Unmapped {
		if !windowsName.MatchString(name) {
			return fmt.Errorf("unmapped: %q is not a field name", name)
		}
		s.unmapped[name] = true
	}
	for name, spec := range s.Fields {
		if len(spec.To) == 0 {
			return fmt.Errorf("field %s: no target", name)
		}
		for _, to := range spec.To {
			if !query.KnownField(to) {
				return fmt.Errorf("field %s: unknown field %q", name, to)
			}
		}
	}
	for _, m := range s.Moved {
		if !s.Passthrough {
			return errors.New("moved is only for a passthrough source")
		}
		if !windowsName.MatchString(m.Field) || len(m.Events) == 0 || m.To != "" && !query.KnownField(m.To) {
			return fmt.Errorf("moved %s: needs a field name, events and a known target or none", m.Field)
		}
	}
	return s.checkRecords()
}

// checkRecords kiểm khoá records của một mục, nếu có. Gọi sau khi check đã dựng s.unmapped và kiểm bộ lọc. Đòi mọi tên
// nằm trong unmapped, và bộ lọc của mục phải cho mọi nhóm đi qua: bộ lọc loại cả một loại bản ghi thì câu trả lời
// "không dòng nào khớp" là do bảng sai, không do luật.
func (s *source) checkRecords() error {
	r := s.Records
	if r == nil {
		return nil
	}
	if len(r.Kinds) == 0 || !slices.Contains(r.Common, r.Field) {
		return errors.New("records: needs kinds, and field must be one of the common fields")
	}
	names := slices.Concat(r.Common, r.Only)
	for _, list := range r.Kinds {
		names = append(names, list...)
	}
	for _, name := range names {
		if !s.unmapped[name] {
			return fmt.Errorf("records: %q is not in the unmapped list", name)
		}
	}
	for _, f := range s.Filter {
		plan, err := query.Compile(f)
		if err != nil {
			return fmt.Errorf("filter %q: %w", f, err)
		}
		for _, g := range s.groups() {
			if !plan.CanMatch(g) {
				return fmt.Errorf("records: filter %q excludes a kind of record", f)
			}
		}
	}
	return nil
}

// find trả mục của bảng có đúng logsource l.
func (s Sources) find(l logSource) (*source, bool) {
	src, ok := s.byKey[l]
	return src, ok
}

// target là một chỗ tìm của một trường Sigma: một trường của siem-go, chỉ đúng khi guard đúng (guard rỗng là luôn đúng).
type target struct {
	field string
	guard snippet
	stem  bool // chỉ so phần đứng trước "?" của giá trị
}

// targets trả các chỗ tìm của trường Sigma name; khớp một chỗ là khớp. notes là những điều người đọc luật cần biết về
// chỗ không tìm được. Lỗi là *Skip: trường không có ở loại log này, hay có mà câu tìm không đọc được.
func (s *source) targets(name string) (out []target, notes []string, err error) {
	if why, ok := s.Unsearchable[name]; ok {
		return nil, nil, skipf(ReasonUnsearchableField, "%s: %s", name, why)
	}
	spec, mapped := s.Fields[name]
	switch {
	case mapped:
		for _, to := range spec.To {
			out = append(out, target{field: to, stem: spec.Stem})
		}
	case s.unmapped[name], s.passes(name):
		out = []target{{field: "unmapped." + name}}
	default:
		return nil, nil, skipf(ReasonUnknownField, "%s is not a field of %s", name, s.LogSource)
	}
	for _, m := range s.Moved {
		if m.Field != name {
			continue
		}
		events := make([]string, len(m.Events))
		for i, id := range m.Events {
			events[i] = strconv.Itoa(id)
		}
		list := strings.Join(events, ", ")
		if m.To == "" {
			notes = append(notes, fmt.Sprintf("trường %s không tìm được ở sự kiện %s của kênh này, nên điều kiện trên nó không khớp những sự kiện đó", name, list))
			continue
		}
		out = append(out, target{field: m.To, guard: snippet("unmapped.EventID IN (" + list + ")")})
	}
	return out, notes, nil
}
