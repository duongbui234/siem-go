# ADR-0060. Tệp luật khai được bảng tra dùng cho mẫu

- **Trạng thái:** Đề xuất
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung [ADR-0053](0053-hop-dong-cua-luat-tuc-thoi.md)

## Bối cảnh và vấn đề

Mẫu trong khoá `tests` của một luật là một sự kiện đứng một mình: nó không mang theo nội dung bảng tra nào. Vì vậy luật dùng `lookup` hay `inputlookup` không được khai `tests`, và `siemctl rule validate` không đòi mẫu cho chúng (TD-95). Bộ lọc sai của một luật như thế không bài nào bắt được trên máy người viết.

Ticket 32 đưa luật tra bảng đầu tiên vào bộ đi kèm (`ket-noi-ip-xau`). Mẫu và bảng của nó hiện nằm trong mã test Go (`internal/rulesample/rules_test.go`), nên bộ đi kèm vẫn qua đủ hai phép kiểm F-21, còn người viết luật của mình thì không có đường nào.

## Yếu tố quyết định

- F-21: luật nào cũng có mẫu khớp và không khớp, chạy được không cần máy chủ.
- Tệp luật là một hợp đồng: thêm khoá thì bản siem-go cũ không nạp được tệp.
- Cùng một cách viết bảng như `siemctl lookup load`, để không học hai thứ.
- `detect` không phụ thuộc `lookup` (bảng gói, `.golangci.yml`).

## Phương án đã cân nhắc

1. Khoá mới `test_tables` ở cấp tệp: tên bảng → nội dung CSV; mọi mẫu trong tệp dùng chung.
2. Khoá `lookup` ở từng mẫu.
3. Giữ như nay: mẫu của luật tra bảng đi kèm viết trong mã Go.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| Tệp luật | khoá `test_tables`: mỗi mục là tên một bảng câu có tra, giá trị là CSV đúng dạng `siemctl lookup load` (dòng đầu là tên cột, cột đầu là khoá). Chỉ có nghĩa với `tests`; không bao giờ nạp vào bảng thật |
| `rule validate`, `rule test` | luật tra bảng khai được `tests`; thiếu bảng mà câu tra thì báo lỗi ở dòng của tệp |
| Chiều phụ thuộc | `detect` nhận hàm đọc bảng từ ngoài (như `RunRaw`), không import `lookup`; `rulesample` được import `lookup` để đưa hàm đó |

Kiểu của cột khoá (`ip`, `domain`, `hash`, `text`) lấy từ bảng đi kèm cùng tên; bảng của người dùng thì khai kèm (`kind:`).

**Cái mất:**

- Tệp luật dài hơn, và tệp có `test_tables` không nạp được bằng bản siem-go trước đó.
- Mẫu chỉ chứng rằng bộ lọc đúng với bảng tự viết trong tệp, không chứng gì về bảng thật đang chạy.

### Xác nhận

Luật `ket-noi-ip-xau` chuyển mẫu vào tệp và bỏ `tableSamples` trong test Go; `rule test content/rules` đếm mẫu của nó; một bài thử cho tệp thiếu bảng.

## Ưu nhược của từng phương án

### `test_tables` ở cấp tệp

- Ưu: viết bảng một lần; đọc tệp là thấy mẫu chạy trên gì.
- Nhược: hai mẫu không dùng được hai nội dung bảng khác nhau.

### `lookup` ở từng mẫu

- Ưu: mỗi mẫu tự đủ.
- Nhược: bốn mẫu là bốn lần chép cùng một bảng; mục mẫu hết là "đúng một khoá `match` hay `no_match`".

### Giữ trong Go

- Ưu: không đổi hợp đồng.
- Nhược: người viết luật không kiểm được luật tra bảng; yếu hơn F-21.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 3.11; TD-95 ở [sổ nợ](../no-ky-thuat.md). Khi được chấp nhận thì làm cùng lần sửa bộ luật kế tiếp; chưa chấp nhận thì không đổi dạng tệp luật.
