# ADR-0039. `AND` viết rõ đứng cạnh `OR` thì phải có ngoặc

- **Trạng thái:** Đề xuất. Hướng đã chốt ở câu G1-3 (ddevtk, 24/12/2026), chờ duyệt bản viết
- **Ngày:** 24/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0017: đổi một phần của dòng cuối trong bảng năm quy tắc, giữ nguyên mọi phần khác

## Bối cảnh và vấn đề

ADR-0017 cho `AND` viết rõ cùng độ ưu tiên với `AND` ngầm (dấu cách), và `OR` gắn chặt hơn cả hai. Vậy `a AND b OR c` nghĩa là `a AND (b OR c)`. SQL hiểu ngược lại: `(a AND b) OR c`. Splunk có cả hai cách: `search` tính `OR` trước, `where` tính `AND` trước ([tài liệu Splunk](https://docs.splunk.com/Documentation/Splunk/8.1.2/Search/Booleanexpressions)).

ADR-0017 đã ghi đây là điểm xấu và định nhắc trong tài liệu. Nhắc trong tài liệu không đủ: người viết luật sai nghĩa sẽ không thấy lỗi nào, chỉ thấy luật im.

## Yếu tố quyết định

- INV-08: một câu chỉ có một nghĩa, ở mọi nơi.
- Một luật sai nghĩa mà không ai báo là một điểm mù.
- Nới ra sau này phải không làm đổi nghĩa câu đã lưu.

## Phương án đã cân nhắc

1. Giữ ADR-0017 cho mọi chỗ.
2. `AND` viết rõ đứng cạnh `OR` mà không có ngoặc thì là lỗi biên dịch.
3. Theo SQL.

## Quyết định

Chọn **phương án 2**. Áp cho cả bộ lọc đầu và `where`.

| Câu | Kết quả |
|---|---|
| `a=1 b=2 OR c=3` | Chạy. Dấu cách là AND ngầm: `a=1 (b=2 OR c=3)`, như ADR-0017 |
| `a=1 AND b=2 OR c=3` | Lỗi, chỉ vào chữ `OR`, kèm hai cách viết để chép |
| `a=1 OR b=2 AND c=3` | Lỗi, như trên |
| `a=1 AND (b=2 OR c=3)`, `(a=1 AND b=2) OR c=3` | Chạy |
| `a=1 AND b=2 c=3` | Chạy. Không có `OR` thì không có gì để hiểu nhầm |
| `a=1 AND b=2 (c=3 OR d=4)` | Chạy. `OR` nằm trong ngoặc riêng |

"Đứng cạnh" nghĩa là cùng một mức ngoặc: trong một cặp ngoặc, hoặc ở mức ngoài cùng, có cả chữ `AND` lẫn chữ `OR`.

### Hệ quả

- Tốt: không câu nào bị hiểu ngược ý người viết mà không ai báo.
- Tốt: sau này muốn cho câu đó chạy thì chỉ là bỏ một lỗi. Không câu nào đã lưu bị đổi nghĩa.
- Xấu: câu chép từ Splunk hay SQL có `AND` lẫn `OR` phải thêm ngoặc.
- Xấu: `a b OR c` vẫn ngược với thói quen của người quen SQL. Chấp nhận, vì đó là cách mọi ô tìm log hiểu dấu cách.

### Xác nhận

- `TestSemantics_INV08` ở `internal/query`: mỗi dòng của bảng trên một ca.
- `FuzzRoundTrip`: in cây ra chữ rồi phân tích lại ra đúng cây đó. Bộ in luôn viết ngoặc khi có cả hai, nên câu in ra không bao giờ bị chính bộ phân tích từ chối.

## Ưu nhược của từng phương án

### Giữ ADR-0017

- Ưu: một quy tắc, không có lỗi mới.
- Nhược: người quen SQL viết luật sai nghĩa mà không ai báo.

### Bắt viết ngoặc

- Ưu: rẻ, và không khoá đường nào về sau.
- Nhược: phải gõ thêm.

### Theo SQL

- Ưu: quen với người viết SQL.
- Nhược: `class_uid=3002 user=root OR user=admin` quét cả sự kiện không phải đăng nhập, trừ khi dấu cách và chữ `AND` có hai độ ưu tiên khác nhau, mà như vậy còn khó nhớ hơn.
