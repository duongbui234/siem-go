# ADR-0017. Ngôn ngữ truy vấn riêng, một định nghĩa ngữ nghĩa

- **Trạng thái:** Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk

ddevtk chốt ngày 22/12/2026: ngôn ngữ riêng khoảng 16 lệnh, giữ các quy tắc ngữ nghĩa ở mục 2.4 của [báo cáo](../nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md), không hứa tương thích với nano. ADR này chốt phần báo cáo để ngỏ.

## Bối cảnh và vấn đề

Luật và tìm kiếm phải dùng chung một ngôn ngữ, nếu không một luật cho kết quả khác với chính truy vấn đó trên màn hình. Ngôn ngữ đó sẽ chạy trên ít nhất hai kho (ADR-0014) và trong bộ khớp tức thời (ADR-0015).

## Yếu tố quyết định

- INV-08: một định nghĩa ngữ nghĩa cho mọi nơi.
- INV-10: truy vấn có trần độ dài, độ sâu, số dòng, thời gian.
- Viết lexer và parser bằng tay là phần đáng học của bước 2.

## Phương án đã cân nhắc

1. Ngôn ngữ ống `lọc | lệnh | lệnh`, tự viết parser, ngữ nghĩa bằng Go.
2. SQL của ClickHouse.
3. Sigma cho luật, ngôn ngữ riêng cho tìm kiếm.

## Quyết định

Chọn **ngôn ngữ ống tự viết**. Lát cắt đầu có lọc, `stats count() by` và `where`; bước 2 thêm phần còn lại.

Năm quy tắc giữ từ báo cáo, kèm phần siem-go tự chốt:

| Quy tắc | siem-go chốt thêm |
|---|---|
| Trường thiếu bằng chuỗi rỗng | Cổng 0 là thiếu. Tên trường không có trong danh mục là **lỗi biên dịch**, không phải trường thiếu: gõ sai tên trường trong luật phải báo ngay |
| So chữ không phân biệt hoa thường | Chỉ gập `A–Z`. Hàm `lower()` của ClickHouse làm đúng như vậy, còn `strings.EqualFold` của Go gập thêm U+212A và U+017F, nên dùng nó thì kho trả thiếu dòng |
| Hai vế là số thì so theo số | Số là chuỗi thập phân tối đa 15 chữ số. Dài hơn thì so như chữ, để hai mã tài khoản 18 chữ số không bị làm tròn thành bằng nhau |
| Trường danh sách khớp khi một phần tử khớp | Lát cắt đầu chưa có trường danh sách |
| `OR` gắn chặt hơn `AND` ngầm | `AND` viết rõ có cùng độ ưu tiên với `AND` ngầm. Bộ lọc đầu và `where` dùng chung quy tắc này |

So thứ tự (`<`, `<=`, `>`, `>=`) chỉ đúng khi cả hai vế là số; còn lại là sai.

### Hệ quả

- Tốt: luật, tìm kiếm, bộ khớp tức thời dùng chung một hàm lọc.
- Tốt: `regexp` của Go là RE2, nên regex không treo được (T-09).
- Xấu: `a AND b OR c` nghĩa là `a AND (b OR c)`, ngược với SQL. Thông báo lỗi và tài liệu phải nhắc điều này.
- Xấu: `đặng` không khớp `Đặng`.
- Xấu: luật Sigma có sẵn phải dịch mới dùng được.

### Xác nhận

- Bảng test ngữ nghĩa trong `internal/query`, mỗi dòng của bảng trên ít nhất một ca, tên có `_INV08`.
- Fuzz test: parser không panic, và truy vấn quá trần bị từ chối.
- Test tích hợp so kết quả có đẩy điều kiện xuống ClickHouse với kết quả không đẩy.

## Ưu nhược của từng phương án

### Ngôn ngữ ống

- Ưu: đọc từ trái sang phải; dễ thêm lệnh; ngữ nghĩa do mình giữ.
- Nhược: tự viết và tự bảo trì.

### SQL

- Ưu: không phải viết gì.
- Nhược: ngữ nghĩa `NULL` ba giá trị; không mang sang spool được; luật do người dùng viết là SQL chạy thẳng trên kho.

### Sigma cho luật

- Ưu: có sẵn nhiều luật.
- Nhược: hai ngôn ngữ, hai cách hiểu; Sigma không mô tả gộp và ngưỡng tốt. Có thể thêm bộ dịch Sigma sau.
