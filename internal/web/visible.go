package web

import (
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// Ký tự giấu mặt (LLD 07 mục 3.7). html/template giữ cho chuỗi không thành thẻ hay thuộc tính, nhưng để nguyên U+202E
// và ESC (đã thử): U+202E viết ngược phần chữ đứng sau nó, nên tên "nvmd\u202Etxt.exe" trông như một tệp chữ. Lọc ở
// đầu ra của CẢ trang chứ không ở từng giá trị, để không giá trị nào bị quên; mẫu của ta không dùng ký tự nào trong số
// đó, và phần chữ tiếng Việt cũng không.

// hidden cho biết r không hiện ra màn hình hay đổi cách hiện của chữ quanh nó. Xuống dòng và tab thì mẫu trang cần.
// \r không cần: HTML đã đổi "\r\n" thành "\n" trước khi đọc, nên chỉ một \r lẻ mới có ý nghĩa, và nó đáng ngờ.
//
// Ngoài ký tự điều khiển (Cc) và định dạng (Cf, gồm mọi ký tự đảo chiều và phần lớn ký tự độ rộng bằng không), còn:
// ngắt dòng U+2028 và U+2029; những ký tự Unicode khai là "bỏ qua được", gồm chữ độn Hangul nhìn như khoảng trắng; và
// bộ chọn biến thể, thứ giấu được cả một đoạn dữ liệu sau một chữ cái. Cái mất: emoji có bộ chọn biến thể hiện thêm
// dấu ⟨U+FE0F⟩.
func hidden(r rune) bool {
	switch r {
	case '\n', '\t':
		return false
	}
	return unicode.IsControl(r) ||
		unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// visibleWriter là io.Writer chuyển byte sang w, đổi ký tự giấu mặt thành dấu ⟨U+XXXX⟩ và byte UTF-8 hỏng thành
// U+FFFD. Người gọi phải Close sau lần ghi cuối để phần đuôi còn giữ lại được viết ra. Không dùng chung giữa nhiều
// goroutine.
type visibleWriter struct {
	w    io.Writer
	tail []byte // đầu của một ký tự nhiều byte mà lần Write trước chưa đưa hết
	out  []byte // bộ đệm dựng đầu ra, dùng lại giữa các lần Write
}

// Write cài io.Writer. Giá trị trả về đếm byte của p đã nhận, không phải byte đã ghi sang w: đầu ra dài hơn đầu vào
// khi có ký tự bị đổi, mà bên gọi coi n nhỏ hơn len(p) là lỗi ghi thiếu.
func (v *visibleWriter) Write(p []byte) (int, error) {
	data := p
	if len(v.tail) > 0 {
		v.tail = append(v.tail, p...)
		data = v.tail
	}
	v.out = v.out[:0]
	// Ký tự chưa đủ byte thì chờ lần Write sau, không kết luận là hỏng.
	for utf8.FullRune(data) {
		r, size := utf8.DecodeRune(data) // byte hỏng: (U+FFFD, 1)
		if hidden(r) {
			v.out = fmt.Appendf(v.out, "⟨U+%04X⟩", r)
		} else {
			v.out = utf8.AppendRune(v.out, r)
		}
		data = data[size:]
	}
	// data có thể nằm trong chính mảng của tail; append chép đúng cả khi hai vùng chồng nhau.
	v.tail = append(v.tail[:0], data...)
	if _, err := v.w.Write(v.out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close ghi ra phần đuôi còn giữ: một ký tự bị cụt ở cuối luồng là byte hỏng.
func (v *visibleWriter) Close() error {
	if len(v.tail) == 0 {
		return nil
	}
	v.tail = v.tail[:0]
	_, err := v.w.Write([]byte("\uFFFD"))
	return err
}
