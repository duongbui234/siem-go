package parsers

// Phần chung của các bộ đọc có cấu trúc (LLD 13 mục 3.1): một trường là cặp tên, giá trị; một dòng là một danh sách
// trường. Luật đặt tên nằm hết ở đây, nên json, kv, csv, cef, leef và chuỗi bộ đọc nối nhau không thể đặt tên mỗi nơi
// một kiểu.

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Trần của một dòng ở bộ đọc có cấu trúc (LLD 13 mục 5). Chạm trần là lỗi của cả dòng, và dòng thành Base Event có
// parse_error: cắt bớt trong im lặng thì sự kiện trông đủ mà luật bỏ sót.
const (
	// MaxFields là số trường nhiều nhất của một dòng.
	MaxFields = 256
	// MaxName là số byte nhiều nhất của một tên trường, trước hậu tố "_2" khi trùng.
	MaxName = 128
	// MaxDepth là độ sâu lồng nhiều nhất của một đối tượng JSON.
	MaxDepth = 16
)

// Field là một cặp tên, giá trị mà một bộ đọc cho ra. Value đã giải mã theo định dạng của bộ đọc.
type Field struct{ Name, Value string }

// errTooMany và errLongName là hai cách một dòng vượt trần. Chúng không chép chữ nào của dòng (T-17).
var (
	errTooMany  = fmt.Errorf("%w: more than %d fields", ErrSyntax, MaxFields)
	errLongName = fmt.Errorf("%w: a field name is longer than %d bytes", ErrSyntax, MaxName)
)

// Trạng thái của một trường trong Fields.
const (
	stateOwn      uint8 = iota // trường của sự kiện: ca đọc được, và vào unmapped nếu ca không dùng
	stateHidden                // trường của header: ca đọc được, không vào unmapped, tên đã bị chiếm
	stateConsumed              // đã làm đầu vào cho bộ đọc sau: như hidden, nhưng tên dùng lại được
)

// Fields là danh sách trường của một dòng theo đúng thứ tự đọc, tên không trùng. Một chuỗi bộ đọc dùng chung một Fields,
// nên mọi trường của mọi bộ nằm trong một không gian tên. Giá trị zero dùng được. Không dùng chung giữa nhiều goroutine.
type Fields struct {
	list  []Field
	state []uint8        // state[i] là trạng thái của list[i]
	at    map[string]int // tên → vị trí trong list
}

// Add thêm một trường. Tên được thu về chữ ASCII, số, "_" và "."; tên rỗng thành "_"; tên bắt đầu bằng "siem" thêm
// "x_" để không đụng khoá hệ thống (T-19). Tên đã có thì trường sau mang "_2", "_3"; riêng tên của một trường đã Consume
// thì trường mới chiếm chỗ của nó. Lỗi bọc ErrSyntax khi tên quá MaxName hay đã đủ MaxFields trường.
func (f *Fields) Add(name, value string) error {
	name = fieldName(name)
	if len(name) > MaxName {
		return errLongName
	}
	base := name
	for n := 2; ; n++ {
		i, taken := f.at[name]
		if !taken {
			break
		}
		if f.state[i] == stateConsumed {
			f.list[i], f.state[i] = Field{name, value}, stateOwn
			return nil
		}
		// Vòng lặp có chặn: nhiều nhất MaxFields tên đã bị chiếm, vì quá thế thì Add đã từ chối.
		name = base + "_" + strconv.Itoa(n)
	}
	if len(f.list) >= MaxFields {
		return errTooMany
	}
	if f.at == nil {
		f.at = map[string]int{}
	}
	f.at[name] = len(f.list)
	f.list, f.state = append(f.list, Field{name, value}), append(f.state, stateOwn)
	return nil
}

// Get trả giá trị của trường name, kể cả trường đã Hide hay Consume.
func (f *Fields) Get(name string) (string, bool) {
	i, ok := f.at[name]
	if !ok {
		return "", false
	}
	return f.list[i].Value, true
}

// Hide đánh dấu trường name là của header (máy, ứng dụng, thông điệp của syslog): ca đọc được, nhưng All bỏ nó. Tên vẫn
// bị chiếm, nên khoá cùng tên mà bộ đọc sau gặp mang "_2".
func (f *Fields) Hide(name string) {
	if i, ok := f.at[name]; ok {
		f.state[i] = stateHidden
	}
}

// Consume đánh dấu trường name đã làm đầu vào cho một bộ đọc khác (như msg của syslog đi vào bộ đọc cef). Trường đó vẫn
// đọc được bằng Get, nhưng không còn là trường của sự kiện: All bỏ nó, và bộ đọc sau được đặt một trường cùng tên mà
// không thành "_2". Không có việc này thì cả ruột dòng log nằm thêm một lần nữa trong unmapped.
func (f *Fields) Consume(name string) {
	if i, ok := f.at[name]; ok {
		f.state[i] = stateConsumed
	}
}

// All trả các trường của sự kiện (chưa Hide, chưa Consume) theo thứ tự đọc, trong một slice mới của người gọi.
func (f *Fields) All() []Field {
	out := make([]Field, 0, len(f.list))
	for i, field := range f.list {
		if f.state[i] == stateOwn {
			out = append(out, field)
		}
	}
	return out
}

// Each gọi visit với mọi trường theo thứ tự đọc, kể cả trường đã Hide hay Consume. Không cấp phát.
func (f *Fields) Each(visit func(Field)) {
	for _, field := range f.list {
		visit(field)
	}
}

// Reset bỏ mọi trường và giữ chỗ đã cấp, để dùng lại cho dòng sau. Phần tử cũ được xoá: chúng giữ chữ của dòng log.
func (f *Fields) Reset() {
	clear(f.list)
	f.list, f.state = f.list[:0], f.state[:0]
	clear(f.at)
}

// fieldName thu một tên lấy từ log thành tên trường hợp lệ. Ký tự ngoài tập thành "_", kể cả chữ có dấu: tên đi vào khoá
// unmapped.<tên> mà ô tìm phải gõ được. Tên đã hợp lệ thì trả chính nó, không cấp phát.
func fieldName(name string) string {
	name = strings.Map(func(c rune) rune {
		if c == '_' || c == '.' || (c < utf8.RuneSelf && (c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9')) {
			return c
		}
		return '_'
	}, name)
	switch {
	case name == "":
		return "_"
	case strings.HasPrefix(name, "siem"):
		return "x_" + name
	}
	return name
}

// ValidName báo name đúng là một tên mà Add có thể đặt: dùng để kiểm tên viết trong tệp parser.
func ValidName(name string) bool {
	return name != "" && len(name) <= MaxName && fieldName(name) == name
}
