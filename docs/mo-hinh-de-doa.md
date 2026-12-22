# Mô hình đe doạ siem-go

**Trạng thái:** Đề xuất, chờ ddevtk duyệt. Viết ngày 22/12/2026, thay mô hình của sản phẩm đa tenant.

Đây là nguồn duy nhất cho mã `T-xx`. Mã giữ nguyên từ bản trước vì test trong mã đang dùng chúng; mã đã bỏ không dùng lại. Ticket nào chạm một biên dưới đây thì cập nhật tài liệu này trong cùng commit.

## 1. Biên tin cậy

| Mã | Biên | Không tin gì |
|---|---|---|
| B1 | Nguồn log → `ingest` | Mọi byte của thân yêu cầu, độ dài khai báo, header. Chỉ tin nguồn mà token chỉ ra |
| B2 | Người dùng → `api`, sau này là web | Tham số, thân yêu cầu. Chỉ tin danh tính của token |
| B3 | siem-go → ClickHouse, PostgreSQL | Mạng giữa chúng; dữ liệu đọc lên vẫn là nội dung log, tức vẫn không tin |
| B4 | Gói nội dung, tệp luật → siem-go | Tệp luật của lát cắt đầu do người vận hành đặt trên đĩa; gói ký số ở bước 9 |
| B6 | siem-go → API ngoài (connector) | Địa chỉ và phản hồi. Bước 10 |

B5 (collector quản lý từ xa) đã bỏ.

## 2. Danh sách

STRIDE: **S** giả danh, **T** sửa đổi, **R** chối bỏ, **I** lộ thông tin, **D** từ chối dịch vụ, **E** leo quyền.

| Mã | STRIDE | Biên | Mối đe doạ | Biện pháp | Test | Có từ |
|---|---|---|---|---|---|---|
| T-01 | S | B1 | Log tự khai nguồn khác | Nguồn chỉ từ token (ADR-0012) | `_INV03_T01` | Ticket 06 |
| T-03 | D | B1 | Một nguồn gửi lũ log làm nguồn khác nghẽn | Chỗ giữ theo byte có trần cho mỗi nguồn và cho cả cửa nhận | Một nguồn chiếm hết phần của nó, nguồn kia vẫn 200 | Ticket 08 |
| T-04 | T, E | B1 → B2 | Mã độc trong log chạy trên trình duyệt | `html/template`, CSP (ADR-0019); API trả JSON kèm `nosniff` | Bộ chuỗi độc | Bước 6; phần API ticket 11 |
| T-05 | S | B1 | Lộ token của nguồn | 256 bit ngẫu nhiên, lưu băm, hiện một lần, gắn một nguồn, thu hồi có hiệu lực ngay | `_INV09` | Ticket 04, 06 |
| T-07 | T, R | B3 | Sửa hoặc xoá dấu vết kiểm toán | Bảng chỉ thêm, role ứng dụng không có `UPDATE`, `DELETE` | Test quyền | Bước 5 |
| T-08 | D | B2, B4 | Truy vấn hoặc luật làm cạn tài nguyên | Trần độ dài, độ sâu, số dòng, số nhóm, thời gian | Mỗi trần một ca | Ticket 09, 10 |
| T-09 | D | B1 | Dòng log làm treo parser | `regexp` là RE2; trần kích thước dòng; `recover` từng dòng | Fuzz parser; `_T09` | Có sẵn; ticket 06 |
| T-10 | T | Build | Chuỗi cung ứng | Khoá phiên bản, `govulncheck`, action CI ghim SHA, image ghim digest | `make check` | Có sẵn |
| T-11 | I | Vận hành | Lộ bí mật vận hành | Kiểu `logging.Secret`, gitleaks, bí mật chỉ vào qua biến môi trường hoặc tệp | gitleaks; `_T17` | Có sẵn |
| T-12 | I, E | B3 | Truy cập thẳng vào kho | Lab chỉ nghe 127.0.0.1; tài khoản ghi không đọc được, tài khoản đọc không ghi được, role ứng dụng không đổi được lược đồ | Test quyền ở migration | Ticket 03 |
| T-13 | T, E | B4 | Gói nội dung giả hoặc bị sửa | Ký Ed25519, chống quay lui (ADR-0008) | Gói sửa một byte | Bước 9 |
| T-16 | D | Nội bộ | Luật hỏng làm dừng phần khác | Mỗi luật chạy riêng, lỗi của nó chỉ giữ mốc của nó | Một luật lỗi, luật kia vẫn ra cảnh báo | Ticket 13 |
| T-17 | I | Vận hành | Nội dung log lọt ra log hay metric của siem-go | Kiểu `RawLine`, `Secret` tự che; lỗi của kho không mang giá trị dòng | F-11 | Có sẵn; ticket 15 |
| T-19 | S, T | B1 | Log hoặc parser ghi đè trường hệ thống | Trường hệ thống ghi sau parser; khoá `siem.*` trong `unmapped` bị xoá | `TestProcess_SystemFields…_T19` | Có sẵn; ticket 02 |
| T-21 | T, I | B1, B2 | Nghe lén hoặc lấy token trên đường truyền | Chưa có TLS thì chỉ được nghe trên loopback: địa chỉ khác làm tiến trình không khởi động | Cấu hình `0.0.0.0` bị từ chối | Ticket 06, 11 |
| T-22 | D | B1, B2 | Cạn tài nguyên trước khi xác thực: header chậm, thân chậm | Hạn đọc header 5 s, header ≤ 16 KiB, hạn đọc cả yêu cầu; xác thực trước khi đọc thân | Client gửi từng byte bị cắt | Ticket 06 |
| T-23 | D | B1 | Thân quá lớn, quá nhiều dòng, bom nén | Thân ≤ 4 MiB, ≤ 10.000 dòng, không nhận `Content-Encoding` | Mỗi trần một ca | Ticket 06 |
| T-24 | R | B1 | Không truy được sự kiện về yêu cầu đã gửi | `event_id` tính từ (nguồn, `request_id`, số dòng); `request_id` có trong phản hồi và log | Tính lại được `event_id` | Ticket 02, 06 |
| T-25 | S, I | B2 | Lấy được token API tĩnh | ≥ 32 ký tự, so băm trong thời gian không đổi, chỉ loopback. Thay bằng người dùng ở bước 5 (TD-04) | Có sẵn, chuyển theo ticket 11 | Ticket 11 |
| T-26 | T, D | B1 → B3 | Giá trị trong log mà PostgreSQL từ chối (NUL, UTF-8 hỏng) làm cảnh báo về chính kẻ tấn công không lưu được | Thay NUL và byte hỏng bằng U+FFFD trước khi ghi; khoá tính trên giá trị gốc | `_T26` | Ticket 11 |
| T-27 | T, D | B1 → nội bộ | Giá trị chứa ký tự phân cách của khoá làm việc tính khoá cảnh báo lỗi, nên luật bỏ sót đúng kẻ tấn công. Hôm nay `ids` từ chối mọi giá trị có dấu gạch đứng | Ghép thành phần theo tiền tố độ dài, mọi giá trị đều băm được | Tên đăng nhập có dấu gạch đứng vẫn ra cảnh báo | Ticket 02 |
| T-28 | D, T | B1 | Nguồn ghi thời gian sai (đồng hồ hỏng, hoặc cố ý) để sự kiện rơi ra ngoài cửa sổ được xét | Lệch quá +15 phút hoặc −365 ngày thì dùng `received_at`, gắn cờ `time_suspect`; cửa sổ cũ hơn 72 giờ thành khoảng hở nhìn thấy được | `_T28` | Ticket 02, 13 |

Đã bỏ cùng phạm vi cũ: T-02, T-14, T-15, T-18, T-20 (đều về nhiều tenant hoặc collector từ xa), T-06 (xuất dữ liệu; xem lại ở bước 5).

T-27 và T-28 là mới. T-27 là lỗi có thật trong `internal/ids` hiện tại: tên đăng nhập nằm trong log do kẻ tấn công chọn, và `ErrComponent` làm mất cảnh báo.

## 3. Rủi ro chấp nhận ở lát cắt đầu

- Ai đọc được bộ nhớ hay biến môi trường của tiến trình thì có token API và mật khẩu kho.
- Người cầm token của một nguồn có thể bịa log cho nguồn đó. Hệ thống chỉ bảo đảm họ không bịa được cho nguồn khác.
- Cảnh báo đã đóng không tự mở lại khi có thêm log; số đếm vẫn tăng và `updated_at` mới hơn `closed_at`.
