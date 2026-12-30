// Package winevent đọc một sự kiện Windows dạng XML (EvtRenderEventXml; Fluent Bit bật render_event_as_xml) thành danh
// sách cặp tên, giá trị cho parser khai báo của gói decl (LLD 11 mục 3.10).
//
// XML này chứa chữ do người ngoài đặt (tên đăng nhập, dòng lệnh, đường dẫn), nên gói đọc theo luồng bằng
// xml.Decoder.Token, không dùng Unmarshal: trần về độ sâu và số trường được xét ngay trong lúc đọc, và không có cấu trúc
// nào lớn lên theo ý người gửi.
package winevent

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// Trần của một sự kiện lấy chung của các bộ đọc (parsers.MaxDepth, MaxFields, MaxName). Sự kiện Security nhiều trường
// nhất có khoảng 30 trường và sâu 4 tầng.

// Tên của bốn trường lấy từ phần System, đặt theo tên mà luật Sigma dùng. EventData trùng một trong các tên này (hay
// trùng KeyField) bị đổi thành "Data_<tên>", để chữ của bên phát sự kiện không đè được phần do Windows ghi.
const (
	FieldEventID  = "EventID"
	FieldChannel  = "Channel"
	FieldProvider = "Provider_Name"
	FieldComputer = "Computer"
	// KeyField là tên mà parser dùng để đọc Event.Key.
	KeyField = "event_key"
)

// errBad là lỗi duy nhất của gói. Nó không mang chữ nào của dòng và không bọc lỗi của encoding/xml, vì lỗi đó chép tên
// phần tử lấy từ dòng (T-17).
var errBad = fmt.Errorf("%w: not a well-formed windows event", parsers.ErrSyntax)

// Event là một sự kiện đã đọc.
type Event struct {
	// Key là "<kênh>/<bên phát>/<mã>", để một ca chọn đúng một loại sự kiện bằng một phép so. Phải có kênh: tài khoản
	// thường ghi được vào kênh Application với tên bên phát và mã bất kỳ, nên chỉ so bên phát và mã thì giả được một lần
	// đăng nhập; còn kênh do dịch vụ nhật ký của Windows ghi.
	Key      string
	Computer string
	Time     time.Time // zero khi sự kiện không ghi giờ
	// Fields là bốn trường của System (nếu có) rồi tới EventData hay UserData, theo thứ tự trong XML. Mỗi tên một lần.
	Fields []parsers.Field
}

// Parse đọc đúng một phần tử <Event> trong line. Lỗi bọc parsers.ErrSyntax khi không phải XML đúng cú pháp, không có mã
// sự kiện, còn chữ sau phần tử, hay vượt trần. Không sửa và không giữ line; dùng được từ nhiều goroutine.
func Parse(line []byte) (Event, error) {
	r := reader{dec: xml.NewDecoder(bytes.NewReader(clean(line))), index: map[string]int{}}
	root, err := r.root()
	if err != nil {
		return Event{}, err
	}
	if root.Name.Local != "Event" {
		return Event{}, errBad
	}
	var system struct{ id, channel, provider, computer string }
	err = r.children(1, func(section xml.StartElement) error {
		switch section.Name.Local {
		case "System":
			return r.children(2, func(e xml.StartElement) error {
				value, err := r.text(3)
				if err != nil {
					return err
				}
				switch e.Name.Local {
				case "Provider":
					system.provider = attr(e, "Name")
				case "EventID":
					system.id = strings.TrimSpace(value)
				case "Channel":
					system.channel = value
				case "Computer":
					system.computer = value
				case "TimeCreated":
					// Giờ hỏng thì để zero: sự kiện vẫn đọc được, chỉ lấy giờ nhận.
					if at, err := time.Parse(time.RFC3339Nano, attr(e, "SystemTime")); err == nil {
						r.event.Time = at
					}
				}
				return nil
			})
		case "EventData":
			return r.children(2, func(e xml.StartElement) error {
				value, err := r.text(3)
				if err != nil || e.Name.Local != "Data" {
					return err
				}
				return r.add(attr(e, "Name"), value)
			})
		case "UserData":
			// UserData bọc các trường trong một phần tử mang tên riêng của loại sự kiện, như LogFileCleared của 1102.
			return r.children(2, func(xml.StartElement) error {
				return r.children(3, func(e xml.StartElement) error {
					value, err := r.text(4)
					if err != nil {
						return err
					}
					return r.add(e.Name.Local, value)
				})
			})
		}
		_, err := r.text(2) // phần khác (RenderingInfo…): đọc qua, vẫn giữ trần độ sâu
		return err
	})
	if err != nil {
		return Event{}, err
	}
	if err := r.end(); err != nil {
		return Event{}, err
	}
	for i, more := range r.repeated {
		r.event.Fields[i].Value = strings.Join(append([]string{r.event.Fields[i].Value}, more...), "\n")
	}
	if system.id == "" {
		return Event{}, errBad
	}
	r.event.Key = system.channel + "/" + system.provider + "/" + system.id
	r.event.Computer = system.computer
	head := make([]parsers.Field, 0, 4+len(r.event.Fields))
	for _, f := range []parsers.Field{
		{Name: FieldEventID, Value: system.id},
		{Name: FieldChannel, Value: system.channel},
		{Name: FieldProvider, Value: system.provider},
		{Name: FieldComputer, Value: system.computer},
	} {
		if f.Value != "" {
			head = append(head, f)
		}
	}
	r.event.Fields = append(head, r.event.Fields...)
	return r.event, nil
}

// reader là trạng thái của một lần đọc.
type reader struct {
	dec   *xml.Decoder
	event Event
	index map[string]int // tên trường → vị trí trong event.Fields
	// repeated giữ giá trị của những tên lặp lại, nối một lần ở cuối. Nối ngay mỗi lần gặp là chép lại cả chuỗi mỗi lần:
	// một dòng 256 KiB đầy <Data/> sẽ tốn hàng GB chép (T-09).
	repeated map[int][]string
}

// root trả phần tử gốc, bỏ qua khai báo XML, chú thích và khoảng trắng đứng trước.
func (r *reader) root() (xml.StartElement, error) {
	for {
		tok, err := r.dec.Token()
		if err != nil {
			return xml.StartElement{}, errBad
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return xml.StartElement{}, errBad
			}
		}
	}
}

// end đòi sau phần tử gốc không còn gì ngoài khoảng trắng: hai sự kiện dính trên một dòng mà chỉ đọc cái đầu là làm mất
// cái sau trong im lặng.
func (r *reader) end() error {
	for {
		tok, err := r.dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errBad
		}
		if data, ok := tok.(xml.CharData); !ok || len(bytes.TrimSpace(data)) != 0 {
			return errBad
		}
	}
}

// children gọi f với từng phần tử con của phần tử đang mở ở độ sâu depth, rồi đọc hết thẻ đóng của nó. f phải đọc trọn
// phần tử con, bằng children hay text.
func (r *reader) children(depth int, f func(xml.StartElement) error) error {
	for {
		tok, err := r.dec.Token()
		if err != nil {
			return errBad
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth+1 > parsers.MaxDepth {
				return errBad
			}
			if err := f(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

// text đọc hết phần tử vừa mở ở độ sâu depth và trả mọi chữ bên trong, kể cả trong phần tử con. Dùng vòng lặp chứ không
// đệ quy, nên XML lồng sâu không làm lớn ngăn xếp.
func (r *reader) text(depth int) (string, error) {
	var b strings.Builder
	for level := 1; level > 0; {
		tok, err := r.dec.Token()
		if err != nil {
			return "", errBad
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if level++; depth+level-1 > parsers.MaxDepth {
				return "", errBad
			}
		case xml.EndElement:
			level--
		case xml.CharData:
			b.Write(t)
		}
	}
	return b.String(), nil
}

// attr trả giá trị thuộc tính name của e, rỗng khi không có.
func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// add ghi một trường dữ liệu. Tên được thu về chữ, số và "_" vì nó thành khoá unmapped.<tên>; Data không tên (sự kiện
// kiểu cũ) mang tên "Data". Tên lặp thì nối giá trị bằng xuống dòng, để không giá trị nào mất.
func (r *reader) add(name, value string) error {
	name = fieldName(name)
	if i, ok := r.index[name]; ok {
		if r.repeated == nil {
			r.repeated = map[int][]string{}
		}
		r.repeated[i] = append(r.repeated[i], value)
		return nil
	}
	if len(r.event.Fields) >= parsers.MaxFields {
		return errBad
	}
	r.index[name] = len(r.event.Fields)
	r.event.Fields = append(r.event.Fields, parsers.Field{Name: name, Value: value})
	return nil
}

// fieldName đổi tên trong XML thành tên trường hợp lệ và không đụng tên dành riêng.
func fieldName(name string) string {
	name = strings.Map(func(c rune) rune {
		if c == '_' || (c < utf8.RuneSelf && (c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9')) {
			return c
		}
		return '_'
	}, name)
	if len(name) > parsers.MaxName {
		name = name[:parsers.MaxName]
	}
	switch name {
	case "":
		return "Data"
	case FieldEventID, FieldChannel, FieldProvider, FieldComputer, KeyField:
		return "Data_" + name
	}
	return name
}

// allowed báo c là ký tự được phép trong XML 1.0.
func allowed(c rune) bool {
	return c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD) || (c >= 0x10000 && c <= utf8.MaxRune)
}

// clean thay mọi byte không phải UTF-8 và mọi ký tự XML cấm, kể cả khi viết dạng &#…;, bằng U+FFFD. Không có bước này thì
// một byte điều khiển trong dòng lệnh (người chạy lệnh đặt được) làm cả sự kiện không đọc được, và luật về tiến trình bỏ
// sót nó. Dòng sạch thì trả chính nó, không cấp phát. Byte đúng nguyên văn vẫn nằm ở raw_data.
func clean(line []byte) []byte {
	var out []byte
	last := 0
	replace := func(from, to int) {
		out = append(append(out, line[last:from]...), "\uFFFD"...)
		last = to
	}
	for i := 0; i < len(line); {
		if line[i] == '&' {
			if code, n, ok := charRef(line[i:]); ok && !allowed(code) {
				replace(i, i+n)
				i += n
				continue
			}
		}
		c, n := utf8.DecodeRune(line[i:])
		if (c == utf8.RuneError && n == 1) || !allowed(c) {
			replace(i, i+n)
		}
		i += n
	}
	if out == nil {
		return line
	}
	return append(out, line[last:]...)
}

// charRef đọc một tham chiếu ký tự "&#1234;" hay "&#x1F;" ở đầu b, trả mã và số byte. Mã quá lớn để là ký tự vẫn trả ok,
// để bị thay.
func charRef(b []byte) (code rune, n int, ok bool) {
	// "&#x10FFFF;" dài 10 byte; chừa chỗ cho vài số 0 đứng đầu.
	end := bytes.IndexByte(b[:min(len(b), 16)], ';')
	if end < 3 || b[1] != '#' {
		return 0, 0, false
	}
	digits, base := string(b[2:end]), 10
	if digits[0] == 'x' {
		digits, base = digits[1:], 16
	}
	v, err := strconv.ParseUint(digits, base, 32)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, 0, false
	}
	if err != nil || v > utf8.MaxRune {
		return utf8.MaxRune + 1, end + 1, true
	}
	return rune(v), end + 1, true //nolint:gosec // G115: vừa chặn ở utf8.MaxRune
}
