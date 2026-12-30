# ADR-0050. Dòng đọc được mà chưa có lớp OCSF là Base Event không có `parse_error`

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

## Bối cảnh và vấn đề

Parser viết bằng YAML chỉ có hai đường ra cho một dòng: khớp một ca và thành sự kiện của một lớp OCSF, hoặc thành Base Event có `parse_error = syntax`. Dòng `sshd` "Connection closed by 10.0.1.5 port 51514" đọc được hoàn toàn, chỉ là chưa có ca nào, mà vẫn mang `syntax` như một dòng hỏng (TD-39). Bản cài hằng ngày ngày 26/12/2026 báo 49,9% và 100% dòng hỏng ở hai nguồn sshd mà không dòng nào hỏng. Parser Windows cũng vậy: mọi EventID chưa có ca đều mang `syntax`.

Con số đó phải đúng trước khi làm báo "định dạng đổi" (ticket 36). Kế hoạch 3B.1 ghi "cần một giá trị riêng cho đọc được, chưa có lớp OCSF", và đó là hợp đồng dữ liệu.

Hợp đồng đang có đã có sẵn một cách nói điều này: parser `syslog3164` và `syslog5424` cho ra Base Event (`class_uid = 0`) **không có** `parse_error`. Chỉ parser YAML không nói được, vì lớp 0 bị cấm trong tệp parser.

## Yếu tố quyết định

- Con số "dòng hỏng" chỉ gồm dòng hỏng thật, để báo động dựa vào nó được.
- Một nguồn đổi định dạng vẫn phải lộ. Đây là rủi ro lớn nhất: một chỗ "nhận hết" sẽ nuốt luôn dòng đăng nhập đã đổi dạng, và luật im lặng mà không ai biết.
- Sự kiện cũ trong kho và câu truy vấn người dùng đã viết vẫn chạy.
- Không thêm thứ gì mọi người đọc kho phải học thêm khi đã có cách nói.

## Phương án đã cân nhắc

1. Cho tệp parser khai ca `class: 0`. Dòng khớp ca đó thành Base Event không có `parse_error`.
2. Thêm giá trị `no_class` vào cột `parse_error`.
3. Coi mọi dòng đúng header mà không khớp ca nào là "đọc được, chưa có lớp".

## Quyết định

Chọn **phương án 1**.

- "Đọc được, chưa có lớp" là `class_uid = 0` **và** `parse_error` rỗng **và** có tên parser. Không có cột mới, không có giá trị mới.
- Ca lớp 0 chỉ có `name` và `when`. Nó không nhận `set`, `activity`: sự kiện ra giữ đúng phần bộ đọc đã đọc được (giờ, máy, ứng dụng; với Windows là mọi trường vào `unmapped`), như Base Event hôm nay.
- **Parser đọc chữ liệt kê từng dạng dòng nó hiểu**, không viết ca nhận hết. Dòng lạ vẫn là `syntax`. Nhờ vậy dòng đăng nhập đổi dạng không bị nuốt.
- **Parser đọc cấu trúc** (`windows_event`, sau này `json` thuần) được có một ca cuối nhận hết, vì định dạng hỏng thì chính bộ đọc báo lỗi.
- Trang nguồn và `siemctl source health` đếm hai con số: dòng hỏng (`parse_error != ''`) và dòng chưa có lớp (`class_uid = 0` và `parse_error = ''`).
- **Cái mất:**
  - Danh sách dạng dòng của `sshd` phải bảo trì tay. Dạng nào bỏ sót thì vẫn mang `syntax`, tức con số hỏng không về đúng 0.
  - Kế hoạch ghi "một giá trị riêng"; phương án này nói điều đó bằng tổ hợp hai cột. Ai lọc trong ô tìm phải viết `class_uid:0 AND parse_error:""`.
  - Với parser cấu trúc có ca nhận hết, một loại sự kiện đổi tên trường không lộ qua số dòng hỏng; nó chỉ lộ qua tỉ lệ thiếu `core` của ticket 36.
  - Tệp parser dùng `class: 0` không nạp được ở bản siem-go cũ.

## Ưu nhược của từng phương án

### Ca `class: 0`

- Ưu: không đổi lược đồ; cùng nghĩa với parser syslog đang có; sự kiện cũ không đổi.
- Nhược: đổi định dạng tệp parser; người viết parser có thể viết ca nhận hết ở parser đọc chữ, và cổng không chặn được điều đó.

### Giá trị `no_class`

- Ưu: một cột là đủ để lọc; không cần khai từng dạng trong tệp nếu gộp với phương án 3.
- Nhược: một cột tên là "lỗi phân tích" mang thứ không phải lỗi. Mọi chỗ đang đếm `parse_error != ''` phải nhớ trừ nó ra, và chỗ nào quên thì lại đúng là TD-39.

### Mọi dòng đúng header là đọc được

- Ưu: không phải liệt kê gì; con số hỏng về gần 0 ngay.
- Nhược: nguồn đổi định dạng đăng nhập thì không còn dòng nào hỏng. Đây là đúng thứ ticket 36 phải bắt.

## Thông tin thêm

[LLD 11](../thiet-ke/11-noi-dung-va-cai-dat.md) mục 3.10. Ticket `.scratch/giai-doan-3b/issues/07-*`. TD-39 trong [sổ nợ](../no-ky-thuat.md).
