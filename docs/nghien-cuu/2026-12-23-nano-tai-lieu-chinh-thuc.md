# nano theo tài liệu chính thức, và siem-go cần làm gì để dùng được như vậy

**Ngày:** 23/12/2026. **Nguồn:** toàn bộ 239 trang ở [nano.rs/docs](https://nano.rs/docs/) (tệp gộp công khai, 2,1 MB, bản tới v2.7.1). Không mở mã nguồn nano. Ghi chú chi tiết theo phần, viết bằng lời của mình:

| Ghi chú | Nói về |
|---|---|
| [1. Cài đặt](nano-tai-lieu/1-cai-dat.md) | Một máy, ba máy, cỡ máy, sao lưu, nâng cấp, CLI |
| [2. Truy vấn](nano-tai-lieu/2-truy-van.md) | 49 lệnh, mọi hàm, cú pháp lọc, trường OCSF, làm giàu |
| [3. Thu nhận](nano-tai-lieu/3-thu-nhan.md) | Cửa nhận, mã trả lời, connector, pipeline, parser tự sửa, 64 parser |
| [4. Phát hiện](nano-tai-lieu/4-phat-hien.md) | Luật, MITRE, rủi ro, dashboard, vụ việc, hunts, playbook, SOAR |
| [5. Cấu hình, AI](nano-tai-lieu/5-cau-hinh-agent.md) | Quyền, SSO, kiểm toán, lưu giữ, pivt, MCP, detection-as-code |
| [6. Phát hành](nano-tai-lieu/6-phat-hanh.md) | Thứ tự nano đã xây, lỗi nặng đã sửa, chuyển kho, nâng cấp |

Khác với [báo cáo ngày 22/12](2026-12-22-nano-dung-lai-bang-go.md): báo cáo đó dựa trên mã, báo cáo này dựa trên tài liệu. Hai bên lệch nhau ở vài chỗ; mỗi ghi chú có mục riêng cho việc đó. Tài liệu nano cũng tự mâu thuẫn ở nhiều chỗ, vì nó tả lẫn hai đời kho.

## 1. Năm điều cần biết

1. **nano có hai hình.** Hình cũ là Vector, ClickHouse, PostgreSQL và Valkey; trang cài đặt vẫn hướng dẫn hình này. Hình mới (v2.6) gộp phần nhận và kho vào một chương trình tự viết tên `nano/spool`, vẫn cần PostgreSQL và Valkey. siem-go gần với hình cũ, thêm Kafka làm chỗ bền.
2. **Bản mở chạy một máy.** Nó có nhận log, parser, tìm kiếm, luật, cảnh báo, dashboard, độ phủ MITRE. Vụ việc, sổ tay, AI, phần cộng dồn rủi ro, SSO, playbook, HA là bản trả phí. Giới thiệu trên trang đầu gộp cả hai.
3. **Độ bền là chỗ nano sửa nhiều lần nhất.** Sáu bản phát hành sửa cùng một lời hứa "200 là đã bền", mỗi lần thủng ở một chỗ khác. Đây là lý do siem-go giữ Kafka và đối soát.
4. **nano đã bỏ Sigma** (v2.0.13), vì luật dịch ra nhắm tên trường cũ và không bao giờ khớp. siem-go vẫn làm bộ dịch, nhưng luật chỉ được bật khi đã khớp một mẫu thật.
5. **AI không nằm trong lõi.** SIEM chạy đủ khi không có AI. Hai chương trình MCP dùng được cả trên bản mở, và chỉ là vỏ mỏng gọi REST bằng một khoá hẹp. Đó là đường rẻ nhất để có AI.

## 2. Tính năng: nano và siem-go 1.0

Cột cuối trỏ tới khối trong [plan.md](../plan.md). "Sau 1.0" là chưa làm, "Không" là không định làm.

| Nhóm | nano có | Bản | siem-go |
|---|---|---|---|
| Nhận log | HTTP JSON, HEC, OTLP, syslog, Kafka, S3 và SQS | Mở | HTTP 1.3; syslog, HEC, OTLP 3A.7; S3 6.3. Kéo từ Kafka của người dùng: sau 1.0 |
| Token gắn một nguồn | Có, đếm cả lần khai sai | Mở | 1.1 |
| Connector | Google Workspace, Okta, Slack, Netskope, Pub/Sub, Event Hubs, CrowdStrike | Mở | Ba cái ở 6.3 |
| Parser | 64 | Mở | Khoảng 20 ở 3B.2, có pfSense mà nano không có |
| Kiểm parser bằng cổng tự động | Năm cổng | Mở | 3B.1 |
| Tự phát hiện định dạng lạ, tự sinh parser không cần AI | Có, tự bật parser mới | Mở | Báo lệch 3B.1; sinh nháp 6.10, **người duyệt mới chạy** |
| Pipeline: lọc bỏ, che, tách, lấy mẫu | 15 loại bước | Mở | Bốn bước trong YAML của parser, 3B.1 |
| GeoIP, nhà mạng, IP xấu | Có | Mở | 3B.3, 3B.5, 3B.6 |
| Độ hiếm (đếm số máy từng thấy) | Có | Mở | "Lần đầu thấy", 3B.6; mạng dưới ba máy thì đếm máy vô nghĩa |
| Ngôn ngữ truy vấn | 49 lệnh, khoảng 150 hàm | Mở | 25 lệnh, khoảng 45 hàm ([ADR-0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md)) |
| Luật theo lịch và tức thời, bốn chế độ | Có | Mở | 1.8, 3A.5, 3B.4 ([ADR-0034](../adr/0034-hanh-vi-va-tep-luat.md)) |
| Ngoại lệ có hạn | Không có đối tượng riêng | | 3A.5 |
| Độ phủ MITRE theo luật và dữ liệu | Có | Mở | 3B.8 |
| Luật trong Git, có CLI | Có | Mở | 3B.7 |
| Dashboard có biến, xuất nhập JSON | Có | Mở | 3B.8 |
| Báo cáo theo lịch | CSV, HTML | Không rõ | 6.5, thêm PDF |
| Quyền theo nguồn, MFA, khoá API hẹp, kiểm toán | Có; tự nhận chưa có chuỗi băm | Mở | 3A.1–3A.3, có chuỗi băm |
| SSO | Có | Trả phí | OIDC ở 3A.2; SCIM: không |
| Vụ việc | Có | Trả phí | 6.1 |
| Điểm rủi ro cộng dồn | Có | Trả phí | 6.2 |
| MCP cho agent | 91 và 26 công cụ | Mở | Khoảng 12 công cụ, 6.11 ([ADR-0035](../adr/0035-ai-qua-mcp.md)) |
| Trợ lý AI trong web, AI săn tìm | Có | Trả phí | Sau 1.0, chạy được với mô hình cục bộ |
| Sổ tay, hunts, playbook, SOAR | Có | Trả phí | Sau 1.0, bản nhỏ |
| Trace, metric ứng dụng | Có | Mở | Không: đó là theo dõi ứng dụng |
| HA | Ba máy; máy app chết thì cửa nhận dừng | Trả phí | Thiết kế sẵn, thử ba máy ở giai đoạn 7 |

## 3. Cỡ máy

nano ghi tối thiểu 2 vCPU, 8 GB RAM; 16 GB nếu bật làm giàu; khoảng 8 vCPU và 32 GB cho 10–15 GB log mỗi ngày. Máy của ddevtk (20 luồng, 38 GB RAM, đĩa trống 35 GB) đủ CPU và RAM cho mức đó. **Đĩa là chỗ thiếu:** nano ước 500 GB cho 90 ngày ở 10–15 GB mỗi ngày. Với 35 GB thì chỉ giữ được vài ngày ở mức đó, hoặc lâu hơn với ít log hơn. Con số của siem-go phải tự đo ở khối 5.3.

## 4. Ca thử lấy từ lỗi của nano

Mỗi dòng là một lỗi nano đã gặp thật và sửa. Ticket của khối ghi ở cột cuối phải có ca thử này.

| # | Ca thử | Vì sao | Khối |
|---|---|---|---|
| 1 | Đổi mật khẩu ClickHouse khi đang ghi: giữ offset, không vứt lô | Lỗi quyền là lỗi hạ tầng (INV-07) | 1.6 |
| 2 | Đổi parser liên tục khi có tải, đếm đủ | Nạp lại cấu hình từng làm rơi log đã nhận | 3B.1 |
| 3 | Sự kiện có cả khoá `"a.b"` và `a: {b}`: chỉ dòng đó bị xử lý riêng, cả lô vẫn vào | Một dòng từng làm rớt lô của nguồn khác | 1.3, 3B.1 |
| 4 | Mọi lỗi phía mình trả 503 kèm `Retry-After`; không 500, không 401 khi chưa tra được token | Bộ gửi OpenTelemetry bỏ lô khi gặp 500 | 1.3, 3A.7 |
| 5 | Ổ dữ liệu chưa gắn: từ chối khởi động vì mã bản cài lệch | Từng chạy trên thư mục rỗng và báo khoẻ | 3B.10 |
| 6 | Rút ngắn hạn lưu phải xác nhận; mỗi ngày so hạn đang áp với hạn đã khai | Từng xoá nhầm dữ liệu không cứu được | 2.3 |
| 7 | Mỗi việc nền ghi lần chạy gần nhất, quá hạn thì báo | Có việc chưa từng chạy mà không ai biết | 2.6 |
| 8 | Báo động theo **tuổi** của bản ghi chưa vào kho, đo từ ngoài ClickHouse | Ghi vào kho từng đứng hẳn mà vẫn báo khoẻ | 2.6 |
| 9 | Giá trị có U+0000: vẫn ra cảnh báo; luật hỏng liên tiếp thì sức khoẻ đỏ (T-26) | Kẻ tấn công tắt được luật bằng một byte | 1.7 |
| 10 | `sort \| head` đúng trên cả khoảng; `dc` không đếm giá trị thiếu; so được boolean và mảng trong `unmapped` (INV-08) | Bốn lỗi tìm kiếm sai mà không báo | 3A.4 |
| 11 | Tên trường lạ, hoặc luật theo lịch thiếu lịch: từ chối khi lưu | Luật từng không bao giờ khớp, hoặc không bao giờ chạy | 3A.5, 3B.7 |
| 12 | Kho lỗi thì tìm kiếm trả lỗi, không trả bảng rỗng (INV-06) | Rỗng bị hiểu là an toàn | 1.6 |
| 13 | Danh sách một triệu IP không ghép vào câu SQL | Câu quá dài làm luật hỏng | 3B.5 |
| 14 | Luật làm sập `jobs`: lần sau lùi dần, luật khác vẫn chạy (T-16) | Sập, bật lại, sập tiếp | 1.8 |
| 15 | Thời gian nguội với thực thể dài 32 KB | Khoá quá dài làm hỏng chống trùng | 3A.5 |
| 16 | Cảnh báo gộp từ nhiều nguồn: phải xem được **mọi** nguồn mới thấy | Lộ log của nguồn bị cấm | 3A.1 |
| 17 | Không xoá hay khoá được quản trị viên cuối; huỷ truy vấn phải đúng chủ; 404 thay cho 403 | Tự khoá mình ngoài cửa; lộ là vật có tồn tại | 3A.1, 3A.4 |
| 18 | Đổi địa chỉ webhook thì phải nhập lại bí mật | Lấy trộm bí mật bằng cách đổi đích | 2.8 |
| 19 | `LISTEN` dùng kết nối riêng ngoài pool | Hết kết nối PostgreSQL sau nâng cấp | 1.2 |
| 20 | Cài xong đọc lại phiên bản đang chạy và gửi một sự kiện thử tới khi tìm thấy | Từng cài lại bản cũ mà báo thành công | 3B.10 |
| 21 | Còn dữ liệu cũ mà mất tệp khoá: dừng, không sinh khoá mới | Mất đường đọc dữ liệu cũ | 3B.10 |
| 22 | `/livez` không hỏi hệ khác | Kho chớp tắt làm mọi thứ bị khởi động lại | 0, trả TD-19 |
| 23 | Giờ thiết bị không có múi: đặt múi theo nguồn, lệch từ 30 phút thì báo | Sự kiện rơi ra ngoài cửa sổ của luật | 3B.1 |
| 24 | Bể xử lý chỉ có một worker vẫn chạy xong | Khoá chết khi việc chờ việc trong cùng bể | 1.6 |

## 5. Chỗ siem-go cố ý làm khác

- **Parser mới phải có người bấm duyệt.** nano tự đưa parser vào chạy sau khi qua các cổng.
- **Ngoại lệ là một đối tượng** có lý do và hạn dùng. nano sửa thẳng truy vấn.
- **Một bộ quy tắc truy vấn cho mọi nơi.** nano có hai bộ tính; sau `lookup` chỉ còn 18 lệnh dùng được.
- **Tham số lạ là lỗi.** nano nhận rồi bỏ qua một số tham số, và một câu có `@d` từng mất gần hết kết quả mà không báo.
- **Kết quả bị cắt thì luôn nói ra.**
- **Cửa nhận không cần PostgreSQL** (INV-15).
