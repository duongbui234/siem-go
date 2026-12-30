package sigma

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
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

	unmapped map[string]bool // Unmapped dạng tập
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
	case s.unmapped[name], s.Passthrough && windowsName.MatchString(name):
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
