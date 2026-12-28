package chquery

import (
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Params là giá trị của các tham số {name:Type} trong một câu. Chỉ đặt được qua các phương thức
// dưới, nên mọi chuỗi đều đã thoát theo cú pháp TabSeparated mà máy chủ đọc: không có đường gửi
// chuỗi thô (LLD 04 mục 3.2). Giá trị zero dùng được. Không an toàn khi ghi đồng thời.
type Params struct{ values map[string]string }

// stringEscaper đổi những byte mà máy chủ đọc theo nghĩa khác trong giá trị tham số. Gửi thô thì
// "a\b" đổi nghĩa mà không lỗi, còn tab và xuống dòng làm câu lỗi 457. Đúng năm byte mà
// clickhouse-go thoát khi tự gắn tham số; ta truyền thẳng map nên phải tự làm.
var stringEscaper = strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`, "\x00", `\0`)

// set ghi một giá trị đã ở dạng văn bản của máy chủ.
func (p *Params) set(name, value string) {
	if p.values == nil {
		p.values = make(map[string]string)
	}
	p.values[name] = value
}

// String đặt tham số kiểu String (hay FixedString). Mọi byte của value đến máy chủ nguyên vẹn.
func (p *Params) String(name, value string) { p.set(name, stringEscaper.Replace(value)) }

// Uint đặt tham số kiểu số nguyên không âm.
func (p *Params) Uint(name string, v uint64) { p.set(name, strconv.FormatUint(v, 10)) }

// Float đặt tham số kiểu Float64, viết đủ chữ số để đọc lại đúng giá trị.
func (p *Params) Float(name string, v float64) { p.set(name, strconv.FormatFloat(v, 'f', -1, 64)) }

// Time đặt tham số kiểu DateTime64(3, 'UTC'). Phần lẻ dưới mili giây bị cắt, nên người gọi phải
// làm tròn mốc trước (query.Run làm vậy).
func (p *Params) Time(name string, t time.Time) {
	p.set(name, t.UTC().Format("2006-01-02 15:04:05.000"))
}

// Uints đặt tham số kiểu Array(UInt64), hay mảng số nguyên nhỏ hơn. Hàng chục nghìn phần tử vẫn được: giá
// trị đi riêng khỏi câu SQL nên không chạm trần độ dài câu.
func (p *Params) Uints(name string, vs []uint64) {
	b := []byte{'['}
	for i, v := range vs {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendUint(b, v, 10)
	}
	p.set(name, string(append(b, ']')))
}

// Ints đặt tham số kiểu Array(Int64). Như Uints, hàng chục nghìn phần tử vẫn được.
func (p *Params) Ints(name string, vs []int64) {
	b := []byte{'['}
	for i, v := range vs {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendInt(b, v, 10)
	}
	p.set(name, string(append(b, ']')))
}

// arrayEscaper thoát một phần tử chuỗi trong dấu nháy của một mảng: như stringEscaper, thêm dấu nháy đơn.
var arrayEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\t", `\t`, "\n", `\n`, "\r", `\r`, "\x00", `\0`)

// Strings đặt tham số kiểu Array(String). Mọi byte của từng phần tử đến máy chủ nguyên vẹn; mảng rỗng là "[]".
func (p *Params) Strings(name string, vs []string) {
	var b strings.Builder
	b.WriteByte('[')
	for i, v := range vs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('\'')
		b.WriteString(arrayEscaper.Replace(v))
		b.WriteByte('\'')
	}
	b.WriteByte(']')
	p.set(name, b.String())
}

// UUID đặt tham số kiểu UUID từ 16 byte theo thứ tự chuẩn.
func (p *Params) UUID(name string, id [16]byte) { p.set(name, uuid.UUID(id).String()) }
