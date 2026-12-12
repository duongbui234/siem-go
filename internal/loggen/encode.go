package loggen

import (
	"fmt"
	"strconv"
)

// Encoder biến một Record thành bytes để ghi ra file hay gửi qua mạng.
//
// INTERFACE TRONG GO KHÁC TS Ở MỘT ĐIỂM QUAN TRỌNG: không có từ khoá
// `implements`. Kiểu nào có đủ các method mà interface yêu cầu thì TỰ ĐỘNG
// thoả mãn interface đó ("implicit interface", "duck typing lúc biên dịch").
// RFC5424, RFC3164 và Raw bên dưới không hề nhắc tới Encoder, nhưng vẫn dùng
// được ở chỗ cần Encoder vì chúng có method Encode đúng chữ ký.
//
// Vì sao chữ ký là `Encode(dst []byte, r Record) []byte` (kiểu "append") thay
// vì `Encode(r Record) string`:
//   - Ở 50–100k dòng/giây, mỗi lần cấp phát một string mới là áp lực lên GC.
//   - Kiểu append cho phép người gọi TÁI SỬ DỤNG một buffer: `buf = enc.Encode(buf[:0], r)`.
//     `buf[:0]` giữ nguyên vùng nhớ phía sau nhưng đặt độ dài về 0.
//   - Thư viện chuẩn dùng đúng mẫu này: strconv.AppendInt, time.AppendFormat.
//
// Đây là chi tiết hay bị hỏi khi phỏng vấn vị trí pipeline log: "làm sao giảm
// cấp phát bộ nhớ ở đường nóng (hot path)?"
type Encoder interface {
	Encode(dst []byte, r Record) []byte
}

// NewEncoder chọn encoder theo tên, dùng cho cờ dòng lệnh -format.
//
// Go không có exception. Hàm có thể lỗi trả về THÊM một giá trị `error` ở cuối;
// người gọi bắt buộc tự kiểm tra `if err != nil`. Giống như mọi hàm trong TS
// đều trả `[value, error]` thay vì `throw`.
func NewEncoder(name string) (Encoder, error) {
	switch name { // name = "rfc5424" ⇒ chạy case đầu rồi trả về
	case "rfc5424":
		return RFC5424{}, nil // encoder RFC5424, err = nil
	case "rfc3164":
		return RFC3164{}, nil
	case "raw":
		return Raw{}, nil
	}
	// name = "json" ⇒ không khớp case nào, trả về encoder nil và lỗi có "json".
	// %q in chuỗi kèm dấu nháy, tiện để thấy cả khoảng trắng thừa.
	return nil, fmt.Errorf("loggen: unknown encoder %q (choose rfc5424|rfc3164|raw)", name)
}

// RFC5424 là định dạng syslog "mới" (2009):
//
//	<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
//	<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 tenant="acme"] Failed password ...
//
// Ưu điểm so với RFC 3164: có năm và múi giờ, độ chính xác tới micro giây, có
// STRUCTURED-DATA để gắn metadata dạng key=value. Ta dùng SD để mang tenant.
//
// Tenant trong SD là nợ TD-02, trái ADR-0003: Ingest Gateway KHÔNG đọc giá trị này mà
// lấy tenant từ vân tay chứng chỉ client đã xác minh (T-01). Nó chỉ còn để người đọc
// log và ground truth nhận ra bản ghi của ai; bỏ ở việc 2.8.
//
// `struct{}` rỗng: kiểu không có field nào, chiếm 0 byte. Dùng khi chỉ cần
// gắn method (không cần trạng thái).
type RFC5424 struct{}

// Độ dài tối đa của các trường header theo RFC 5424 §6.
const (
	maxHostname = 255
	maxAppName  = 48
	maxProcID   = 128
	maxMsgID    = 32
)

// sdID là SD-ID tự đặt. Theo RFC 5424 §7.2.2, SD-ID không đăng ký với IANA
// phải có dạng name@<số doanh nghiệp>. 32473 là số dành riêng cho tài liệu và
// ví dụ (RFC 5612), nên dùng ở đây không giẫm lên doanh nghiệp thật nào.
const sdID = "siem@32473"

// Encode ghi bản ghi theo RFC 5424.
// Ví dụ dst rỗng, PRI = 86, Time = 2026-11-25T09:15:02.123456789+07:00,
// Host = "srv", App = "sshd", PID = 42, Kind = "sshd", Tenant = "a]b", Message = "ok".
// Chú thích có “đuôi” chỉ phần cuối của dst. Phần đầu vẫn nằm trong buffer.
func (RFC5424) Encode(dst []byte, r Record) []byte {
	// `...` trải một string thành từng byte, như spread `...` trong TS.
	dst = append(dst, '<')                                // "<"
	dst = strconv.AppendInt(dst, int64(r.Priority()), 10) // "<86"
	dst = append(dst, ">1 "...)                           // "<86>1 "

	// Layout thời gian của Go là "ngày tham chiếu" Mon Jan 2 15:04:05 MST 2006
	// (1-2-3-4-5-6-7), không dùng YYYY-MM-DD như moment/dayjs. Dễ nhầm lúc đầu!
	dst = r.Time.AppendFormat(dst, "2006-01-02T15:04:05.000000Z07:00") // "<86>1 2026-11-25T09:15:02.123456+07:00"

	dst = append(dst, ' ')                            // đuôi "+07:00 "
	dst = appendHeaderField(dst, r.Host, maxHostname) // đuôi "+07:00 srv"
	dst = append(dst, ' ')                            // đuôi "srv "
	dst = appendHeaderField(dst, r.App, maxAppName)   // đuôi "srv sshd"
	dst = append(dst, ' ')                            // đuôi "srv sshd "
	if r.PID > 0 {                                    // 42 > 0 ⇒ chạy nhánh này
		dst = strconv.AppendInt(dst, int64(r.PID), 10) // đuôi "srv sshd 42"
	} else {
		dst = append(dst, '-') // nếu PID = 0 ⇒ đuôi "srv sshd -" (NILVALUE)
	}
	dst = append(dst, ' ')                                 // đuôi "sshd 42 "
	dst = appendHeaderField(dst, string(r.Kind), maxMsgID) // đuôi "sshd 42 sshd"
	dst = append(dst, ' ')                                 // đuôi "42 sshd "

	if r.Tenant == "" { // "a]b" không rỗng ⇒ bỏ qua nhánh này
		dst = append(dst, '-') // nếu Tenant = "" ⇒ đuôi "42 sshd -"
	} else {
		dst = append(dst, '[')     // đuôi `[`
		dst = append(dst, sdID...) // đuôi `[siem@32473`
		// Chuỗi trong dấu backtick là raw string, không cần escape ".
		dst = append(dst, ` tenant="`...)  // đuôi `[siem@32473 tenant="`
		dst = appendSDValue(dst, r.Tenant) // đuôi `[siem@32473 tenant="a\]b`
		dst = append(dst, `"]`...)         // đuôi `[siem@32473 tenant="a\]b"]`
	}

	if r.Message != "" { // "ok" ⇒ chạy nhánh này. Message rỗng ⇒ giữ nguyên dst.
		dst = append(dst, ' ')          // đuôi `a\]b"] `
		dst = append(dst, r.Message...) // đuôi `a\]b"] ok`
	}
	return dst // `<86>1 2026-11-25T09:15:02.123456+07:00 srv sshd 42 sshd [siem@32473 tenant="a\]b"] ok`
}

// appendHeaderField ghi một trường header của RFC 5424: chỉ được chứa ký tự
// ASCII in được, không khoảng trắng (mã 33..126), có độ dài tối đa. Trường rỗng
// ghi "-". Ký tự không hợp lệ thay bằng '_' thay vì báo lỗi: bộ sinh log không
// nên chết chỉ vì một hostname lạ. Collector thật cũng hay "nắn" như vậy.
func appendHeaderField(dst []byte, s string, maxLen int) []byte {
	// Ví dụ dst = "> ", s = "a b!", maxLen = 3.
	if s == "" { // "a b!" không rỗng ⇒ bỏ qua nhánh này
		return append(dst, '-') // nếu s = "" ⇒ "> -"
	}
	if len(s) > maxLen { // 4 > 3 ⇒ cắt
		s = s[:maxLen] // "a b". Cắt theo byte vì các byte ngoài khoảng in được sẽ bị thay bên dưới.
	}
	// Duyệt từng BYTE (s[i]), không phải từng ký tự Unicode. Với chuỗi ASCII
	// hai cách như nhau; ở đây ta cố tình thay mọi byte ngoài 33..126.
	for i := 0; i < len(s); i++ {
		c := s[i]              // i = 0: 'a'. i = 1: ' '. i = 2: 'b'.
		if c < 33 || c > 126 { // chỉ ' ' (32) vào nhánh này
			c = '_' // i = 1: ' ' thành '_'
		}
		dst = append(dst, c) // i = 0: "> a". i = 1: "> a_". i = 2: "> a_b".
	}
	return dst // "> a_b"
}

// appendSDValue escape giá trị PARAM-VALUE theo RFC 5424 §6.3.3: ba ký tự
// '"', '\' và ']' phải có '\' đứng trước.
// Dấu ']' đã escape sẽ không kết thúc khối SD.
func appendSDValue(dst []byte, s string) []byte {
	// Ví dụ dst = `tenant="`, s = "a]b".
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c { // i = 0: 'a'. i = 1: ']'. i = 2: 'b'.
		case '"', '\\', ']':
			dst = append(dst, '\\', c) // i = 1: `tenant="a\]` ``...
		default:
			dst = append(dst, c) // i = 0: `tenant="a`. i = 2: `tenant="a\]b`.
		}
	}
	return dst // `tenant="a\]b`. Encode sẽ thêm dấu nháy và dấu ']' đóng khối.
}

// RFC3164 là định dạng syslog "BSD" cũ, vẫn RẤT phổ biến ngoài đời (thiết bị
// mạng, rsyslog cấu hình mặc định):
//
//	<PRI>Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG
//	<86>Nov 25 09:15:02 acme-bastion-01 sshd[2211]: Failed password ...
//
// Nhược điểm mà SIEM phải gánh: KHÔNG có năm, KHÔNG có múi giờ, chỉ chính xác
// tới giây. Collector phải đoán năm (log ngày 31/12 nhận lúc 00:00:01 ngày 1/1
// thuộc năm nào?) và đoán múi giờ theo cấu hình nguồn. Đây là câu hỏi phỏng vấn
// quen thuộc.
type RFC3164 struct{}

// Encode ghi bản ghi theo RFC 3164.
// Cùng bản ghi ví dụ của RFC5424.Encode, với dst rỗng.
func (RFC3164) Encode(dst []byte, r Record) []byte {
	dst = append(dst, '<')                                // "<"
	dst = strconv.AppendInt(dst, int64(r.Priority()), 10) // "<86"
	dst = append(dst, '>')                                // "<86>"
	// "_2" trong layout nghĩa là ngày đệm bằng KHOẢNG TRẮNG: "Nov  5", đúng RFC 3164.
	dst = r.Time.AppendFormat(dst, "Jan _2 15:04:05") // "<86>Nov 25 09:15:02"
	dst = append(dst, ' ')                            // "<86>Nov 25 09:15:02 "
	dst = appendHeaderField(dst, r.Host, maxHostname) // "<86>Nov 25 09:15:02 srv"
	dst = append(dst, ' ')                            // "<86>Nov 25 09:15:02 srv "
	dst = appendHeaderField(dst, r.App, maxAppName)   // "<86>Nov 25 09:15:02 srv sshd"
	if r.PID > 0 {                                    // 42 > 0 ⇒ chạy ba dòng sau. PID = 0 ⇒ bỏ qua cả khối.
		dst = append(dst, '[')                         // "<86>Nov 25 09:15:02 srv sshd["
		dst = strconv.AppendInt(dst, int64(r.PID), 10) // "<86>Nov 25 09:15:02 srv sshd[42"
		dst = append(dst, ']')                         // "<86>Nov 25 09:15:02 srv sshd[42]"
	}
	dst = append(dst, ": "...)      // "<86>Nov 25 09:15:02 srv sshd[42]: "
	dst = append(dst, r.Message...) // "<86>Nov 25 09:15:02 srv sshd[42]: ok"
	return dst                      // trả về cả dòng đã ghép
}

// Raw chỉ ghi phần Message, giống nội dung file /var/log/nginx/access.log hay
// file JSON mà một agent đọc rồi đẩy lên. Mất hết metadata (host, tenant, thời
// gian nhận) ⇒ ở pipeline thật, metadata đó phải do agent gắn thêm.
type Raw struct{}

// Encode chỉ ghi phần thông điệp, không header.
func (Raw) Encode(dst []byte, r Record) []byte {
	return append(dst, r.Message...) // dst = "prefix ", Message = "ok" ⇒ "prefix ok"
}
