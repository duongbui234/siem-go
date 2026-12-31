# ADR-0063. Trang người dùng tự tạo: bảng `siem.dashboards`, quyền, chia sẻ, xuất và nhập

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032 mục "Dashboard"

## Bối cảnh và vấn đề

ADR-0032 chốt: người dùng tạo, chép, chia sẻ, sắp thứ tự, xuất và nhập trang. [Kế hoạch 3B](../ke-hoach/giai-doan-3b.md) mục 3B.8 chốt: trang chia sẻ là cho mọi người dùng đã đăng nhập, số liệu tính theo quyền của **người xem**, không liên kết công khai. Còn phải chốt nơi lưu, ai sửa và xoá được, mã trang, và đường REST.

Một trang là **câu truy vấn do một người viết, chạy bằng quyền người khác**. Đó là biên tin cậy mới.

## Yếu tố quyết định

- Không đường đọc riêng: ô vẫn là câu tìm thường, cùng trần, cùng quyền.
- Trang riêng của người khác không lộ cả việc nó tồn tại.
- Một định dạng cho trang đi kèm, trang tự tạo và tệp xuất ra.
- Bề mặt ghi nhỏ.

## Phương án đã cân nhắc

Nơi lưu: (a) một cột chữ YAML trong PostgreSQL; (b) tệp trên đĩa; (c) bảng chuẩn hoá ô, biến.

Quyền: (1) chủ trang sửa, chia sẻ cho mọi người xem; (2) chỉ admin tạo trang chung; (3) chia sẻ theo người hay nhóm.

## Quyết định

Đề xuất **(a)** và **(1)**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| PostgreSQL | Bảng `siem.dashboards (page_key, owner_id, shared, revision, name, source, …)`; `siem_api` đọc, thêm, sửa, xoá |
| Mã trang | `u-` kèm 16 chữ hex ngẫu nhiên do máy chủ đặt; `id` trong YAML chỉ là nội dung. Trang đi kèm không được mang mã `u-…`, `new`, `import` |
| Quyền | Tạo và sửa trang của mình: `events.search`. Chỉ chủ sửa nội dung. Trang chia sẻ: ai có `events.search` cũng xem và chép được. Trang riêng của người khác: 404. Người có `users.write` thấy tên, bỏ chia sẻ và xoá được trang bất kỳ, nhưng không mở nội dung trang riêng |
| REST | `GET /v1/dashboards` liệt kê thêm trang người dùng (trường thêm `owner`, `shared`, `mine`); `GET /v1/dashboards/{id}/source` trả YAML. **Không có đường ghi** |
| Web | Tạo, sửa, chép, chia sẻ, xoá, xuất, nhập; mọi `POST` qua kiểm CSRF sẵn có |
| CLI | `siemctl content import` nhận `dashboards/*.yaml`; trang nhập vào là trang chia sẻ không chủ |
| Kiểm toán | `dashboard.create`, `update`, `delete`, `share`, `unshare`, kèm câu của các ô |

### Hệ quả

- Tốt: tệp xuất ra đúng là thứ đang lưu; một bộ đọc, một bộ kiểm cho cả ba đường.
- Tốt: người xem không được gì quá quyền của mình.
- **Cái mất:** không ghi qua REST; không chia sẻ cho riêng một người hay một nhóm.
- **Cái mất:** sửa trên web hay chép trang làm mất chú thích YAML của tệp nhập vào.
- **Cái mất:** không có lịch sử phiên bản của trang; kiểm toán giữ câu của từng lần sửa.

### Xác nhận

`TestDashboard_ViewerRights`, `TestDashboard_PrivatePageHidden_T90`, `TestDashboard_CSRF`, `TestDashboard_ExportImportRoundTrip`, `TestDashboard_Limits`.

## Ưu nhược của từng phương án

### YAML trong một cột

- Ưu: một định dạng; xuất nhập là chép chữ; sao lưu đi cùng PostgreSQL.
- Nhược: không tìm được "trang nào dùng trường X" bằng SQL.

### Tệp trên đĩa

- Ưu: giống trang đi kèm.
- Nhược: nhiều bản `api` không thấy chung; ngoài bản lưu.

### Bảng chuẩn hoá

- Ưu: hỏi được từng ô.
- Nhược: hai dạng của cùng một thứ; không câu hỏi nào đang cần tới nó.

### Chỉ admin tạo trang chung

- Ưu: ít rủi ro nhất.
- Nhược: trái ADR-0032.

### Chia sẻ theo người, nhóm

- Ưu: đúng nhu cầu tổ chức lớn.
- Nhược: sản phẩm chưa có khái niệm nhóm.
