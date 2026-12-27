# ADR-0046. `api` có tài khoản PostgreSQL riêng, tìm kiếm có tài khoản ClickHouse riêng

- **Trạng thái:** Đề xuất. Phần chọn `siem_api` đã chốt (G3A-14, ddevtk, 27/12/2026); văn bản này chờ duyệt ở G3A-22
- **Ngày:** 27/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0016: từ hai role thành ba, từ hai tài khoản ClickHouse thành ba

## Bối cảnh và vấn đề

ADR-0016 cho mọi tiến trình dùng chung `siem_app`. Role đó cố ý không ghi được bảng nguồn, token và kênh gửi (T-05): ai chiếm được một tiến trình cũng không tự cấp được token. Trang quản trị của 3A.6 thì cần ghi đúng các bảng đó.

Chiều ngược lại cũng hở. Migration đầu tiên khai quyền mặc định: **bảng mới nào** `siem_app` cũng tự có đủ `SELECT`, `INSERT`, `UPDATE`, `DELETE`, trừ khi migration nhớ thu lại. Bảng người dùng mà quên thu thì `ingest`, tiến trình đứng ngoài cùng, tự tạo được quản trị.

Ở ClickHouse, `siem_reader` của luật cho mỗi câu tới 4 GB, còn ClickHouse của bản cài một máy chỉ có 3 GB cho mọi việc ([số đo](../nghien-cuu/2026-12-27-do-truoc-giai-doan-3.md#4-bộ-nhớ-của-kiểu-một-máy)). Người dùng tìm kiếm chung tài khoản đó thì một câu nặng làm luật trễ.

## Yếu tố quyết định

- T-05: chiếm tiến trình nhận log thì không cấp được token, không thành quản trị.
- T-07: không tiến trình nào sửa được dòng kiểm toán.
- NFR-17: tìm kiếm không làm luật trễ.
- Quên một dòng trong migration thì phải hỏng thấy được, không hở lặng lẽ.

## Phương án đã cân nhắc

1. Thêm role `siem_api` cho riêng `api`.
2. Web chỉ xem; người, nguồn, token, kênh đều tạo bằng `siemctl`.
3. Cho `siem_app` ghi hết.

## Quyết định

Chọn **phương án 1**.

### PostgreSQL

| Bảng | `siem_api` (`api`) | `siem_app` (`ingest`, `normalizer`, `event-sink`, `jobs`) |
|---|---|---|
| Người, phiên, khoá API | Đọc, ghi | Không đọc, không ghi |
| Vai trò | Đọc, ghi | Không đọc, không ghi |
| Nguồn, token, kênh gửi, luật, ngoại lệ | Đọc, ghi | Chỉ đọc, thêm vài cột số đếm như hôm nay |
| Cảnh báo | Đọc, đổi trạng thái | Đọc, tạo, cập nhật số đếm |
| Kiểm toán | Đọc, thêm dòng | Chỉ đọc, để đẩy bản sao ra ngoài |
| Tìm kiếm và kết quả | Đọc, ghi | Không |
| `install`, xác nhận bản lưu bị phá, phần mất hẳn | Chỉ đọc | Chỉ đọc |

- Không role nào của tiến trình `UPDATE` hay `DELETE` được bảng kiểm toán, và không role nào đổi được lược đồ.
- `siemctl` vẫn dùng tài khoản quản trị.
- **Quyền mặc định bị bỏ.** Migration đầu của 3A thu lại dòng `ALTER DEFAULT PRIVILEGES` cho `siem_app`. Từ đó mỗi migration tạo bảng phải tự ghi `GRANT` cho từng role. Quên thì tiến trình báo thiếu quyền ngay lần chạy đầu, thay vì có quyền mà không ai biết. Bảng đã có giữ nguyên quyền.

### ClickHouse

Thêm `siem_search`, chỉ `SELECT`, có trần bộ nhớ, thời gian và số câu cùng lúc của riêng nó. `api` dùng tài khoản này, `jobs` giữ `siem_reader`. Thử luật trên dữ liệu cũ (3A.5d) cũng đi bằng `siem_search`, vì người bấm nút chờ được còn luật thì không.

### Hệ quả

- Tốt: khi các tiến trình chạy rời, chiếm `ingest` hay `normalizer` không tạo được người, token hay kênh gửi.
- Tốt: bảng mới bắt đầu từ không có quyền.
- **Xấu: kiểu một máy chưa an toàn hơn.** Nó chạy mọi target trong một tiến trình, nên tiến trình đó cầm cả hai mật khẩu. Bản cài hằng ngày ở đúng ca này cho tới khi `api` chạy riêng.
- **Xấu: ai chiếm được `api` thì cấp được token và tạo được quản trị.** Trang quản trị nào cũng vậy; dấu vết nằm ở kiểm toán, mà `api` không sửa được.
- Xấu: thêm hai mật khẩu phải sinh, cất trong phiếu khôi phục và đặt lại khi khôi phục.
- Xấu: một câu tìm lớn ở kiểu một máy tràn ra đĩa sớm hơn, nên chậm hơn.

### Xác nhận

- `TestRoles_AppCannotWriteUsers_T05`: `siem_app` thử tạo người, phiên, token, kênh; PostgreSQL từ chối cả bốn.
- `TestRoles_NewTableHasNoGrants_T05`: tạo một bảng dưới `siem_migrate`; `siem_app` và `siem_api` đều không đọc được.
- `TestAudit_NoUpdateDelete_T07`: cả hai role bị từ chối `UPDATE`, `DELETE`, `TRUNCATE`.
- `TestSearch_DoesNotStarveRules`: bốn câu nặng cùng lúc, luật vẫn đúng hạn.

## Ưu nhược của từng phương án

### `siem_api` riêng

- Ưu: database giữ ranh giới, không phải một câu `if`.
- Nhược: thêm một mật khẩu; chưa có tác dụng khi mọi thứ chung một tiến trình.

### Web chỉ xem

- Ưu: T-05 giữ nguyên, không thêm role nào ghi được.
- Nhược: thêm một nguồn là phải vào dòng lệnh của máy chủ, kém nano ở việc dùng hằng ngày. Phiên đăng nhập vẫn cần một bảng ghi được.

### `siem_app` ghi hết

- Ưu: không thêm gì.
- Nhược: chiếm `ingest` là thành quản trị.

## Thông tin thêm

- [Kế hoạch 3A mục 3A.1](../ke-hoach/giai-doan-3a.md), T-05, T-07 và T-12 ở [mô hình đe doạ](../mo-hinh-de-doa.md).
- **Xét lại khi:** 3C cho `api` chạy thành tiến trình riêng ở mọi kiểu cài.
