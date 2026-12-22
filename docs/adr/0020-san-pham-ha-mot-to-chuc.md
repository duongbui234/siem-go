# ADR-0020. siem-go là một sản phẩm SIEM hoàn chỉnh, chịu được mất một máy, mỗi bản cài phục vụ một tổ chức

- **Trạng thái:** Đề xuất. Hướng đi ddevtk chốt ngày 22/12/2026; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0011

**Đã chốt:** đích là sản phẩm hoàn chỉnh có HA và cân bằng tải; mỗi bản cài một tổ chức. **Người viết chọn, cần xem:** danh sách "có ở 1.0, để sau, không làm" bên dưới.

## Bối cảnh và vấn đề

ADR-0011 đọc mục đích "học Go" thành "một máy, càng gọn càng tốt", rồi bỏ Kafka, bỏ nhân bản và bỏ quản lý vụ việc. ddevtk bác cách đọc đó: học Go là lý do dự án tồn tại, không phải lý do để kiến trúc kém hơn một SIEM thật.

HA (high availability) ở đây có nghĩa cụ thể: mất một máy bất kỳ thì log đã báo nhận không mất, và hệ thống tự chạy tiếp mà không cần người bấm. Cân bằng tải nghĩa là có nhiều bản của mỗi phần cùng làm việc, chết một bản thì bản khác nhận phần của nó.

Câu hỏi còn lại: "hoàn chỉnh" gồm những gì. Không trả lời rõ thì phạm vi sẽ phình ra mãi, hoặc lại bị thu hẹp âm thầm như lần trước.

## Yếu tố quyết định

- Người trực phải làm trọn một vòng trong một chỗ: log vào, tìm, phát hiện, cảnh báo, xử lý, báo cáo, lưu giữ.
- Có một thước đo bên ngoài, không tự khen. TCVN 14733:2026 là tiêu chuẩn quốc gia về sản phẩm SIEM, công bố ngày 14/10/2026. Nó cho nhà cung cấp tự công bố EPS, độ trễ, thời gian chuyển máy rồi kiểm theo số đó, nên sản phẩm nhỏ mà nói thật vẫn đạt được.
- Một người đọc và duyệt; mỗi ticket vẫn phải dạy được điều gì đó về Go.
- Giấy phép: nano là AGPL-3.0, siem-go là MIT.

## Phương án đã cân nhắc

1. Sản phẩm hoàn chỉnh có HA, một tổ chức mỗi bản cài.
2. Giữ ADR-0011: một máy, phạm vi thu gọn.
3. Sản phẩm HA, nhiều tổ chức trong một bản cài.

## Quyết định

Chọn **phương án 1**.

**Phải có ở bản 1.0.** Số điều là của TCVN 14733; danh sách này là thứ quyết định khi nào được gọi là 1.0.

| Nhóm | Có gì | Điều |
|---|---|---|
| Thu nhận | Syslog UDP, TCP, TLS; HTTP; mẫu cấu hình cho Fluent Bit, Vector, OpenTelemetry Collector | 5.1.2.1 |
| Hàng đợi | Bền, có trần, báo khi gần đầy, đầy thì từ chối chứ không xoá phần chưa đọc | 4.10.6.2 |
| Dữ liệu | Giữ log gốc; chuẩn hoá về OCSF; parser cho 6 nhóm nguồn; chuẩn hoá lại log cũ bằng parser mới | 5.1.3.1, 5.1.5, 5.2.1 |
| Tìm kiếm | Ngôn ngữ riêng (ADR-0017), chạy nền, xem tiến độ, huỷ được, lưu lại được | 5.4.1.2, 5.4.1.3 |
| Phát hiện | Luật tức thời, theo ngưỡng, theo chuỗi; nhập luật Sigma; thử trên dữ liệu cũ; chế độ chỉ ghi nhận; ngoại lệ có hạn | 5.3.1, 5.3.2 |
| Cảnh báo | Gộp trùng, phân công, kết luận, vụ việc cơ bản; gửi email và webhook | 5.3.4, 5.4.2.2 |
| Sức khoẻ | Báo nguồn im lặng; đếm log nhận, hỏng, bỏ theo nguồn và lý do; chuông canh ở ngoài hệ thống | 4.6.3, 5.1.3.2 |
| Con người | Vai trò tự định nghĩa, đăng nhập tập trung qua OIDC, MFA bắt buộc cho quản trị | 4.2.3 |
| Kiểm toán | Chỉ thêm, không ai sửa được, ghi cả câu tìm kiếm, đẩy bản sao ra ngoài | 4.4.4, 4.10.7 |
| Lưu trữ | Ít nhất hai tầng, có băm kiểm toàn vẹn, thời hạn theo nguồn | 5.2.6.3, 4.10.5.1 |
| Sẵn sàng | Cụm tự chuyển khi mất máy, dữ liệu đã xác nhận không mất, công bố thời gian chuyển | 4.5.1, 4.5.2, 4.10.6.3 |
| Vận hành | Sao lưu và khôi phục, nâng cấp có đường lùi, cài không cần mạng, bản phát hành có chữ ký | 4.5.3, 4.8 |
| Báo cáo | PDF và một định dạng có cấu trúc | 5.4.3.2 |

**Để sau 1.0:** tin tình báo qua STIX/TAXII và săn lại dữ liệu cũ; điểm rủi ro theo thực thể; 3–5 connector kéo log từ dịch vụ đám mây; luật so với mức nền thống kê; che trường nhạy cảm; gói nội dung có chữ ký (ADR-0008 vẫn hiệu lực, chỉ lùi thời điểm); trợ lý AI chỉ đọc; nối nhiều bản cài để tìm chung.

**Không làm:** agent riêng và quản lý collector từ xa; bộ chạy kịch bản phản ứng (SOAR), chỉ gửi webhook cho công cụ khác; phát hiện bất thường bằng học máy; bắt gói mạng; nhiều tổ chức trong một bản cài. Phục vụ nhiều tổ chức thì cài nhiều bản.

**Về học Go.** Claude viết mã, mỗi ticket có một bài học, ddevtk đọc và duyệt. Hai điều này không đổi. "Để học Go" **không** được dùng làm lý do bỏ HA, cân bằng tải, độ bền hay một phần thường có của SIEM. Chỗ nào chọn cách yếu hơn thì phải nói rõ cái mất và hỏi, không gộp vào một lần duyệt chung.

**Về nano.** Không mở, không chép mã nguồn nano; chỉ dùng [báo cáo](../nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md). Báo cáo thiếu thì tự thiết kế và ghi lý do. nano bản mở chạy một máy, nên phần HA dưới đây là thiết kế riêng của siem-go.

### Hệ quả

- Tốt: có một định nghĩa "xong" kiểm được từng dòng.
- Tốt: mã đường ống Kafka đã viết và test (khoảng 11.000 dòng Go cả repo) dùng tiếp được.
- Tốt: khái niệm Go được học ở chỗ khó thật: huỷ, tắt êm, lặp lại an toàn, tranh chấp giữa nhiều tiến trình.
- Xấu: phạm vi lớn hơn nhiều so với ADR-0011. Không có số liệu đáng tin về công sức, nên kế hoạch không ghi số tuần.
- Xấu: nhiều hệ phải vận hành: Kafka, ClickHouse và Keeper, PostgreSQL, cân bằng tải, kho đối tượng. Đây là cái giá lớn nhất với một người.
- Xấu: phục vụ hai khách nghĩa là cài và nâng cấp hai lần.
- **Chưa được nói "đạt TCVN 14733".** Điều 5.1.2.3 bắt buộc thêm SNMP, NetFlow, truy vấn database trực tiếp, thu không cần agent; điều 5.3.1 đòi cả luật mức nền ở thời gian thực. siem-go công bố bảng "đạt, chưa đạt" thay vì nhận là đạt.

### Xác nhận

- Bảng "phải có" ở trên là danh sách kiểm của giai đoạn 6 ([plan.md](../plan.md)); mỗi dòng trỏ tới test hoặc biên bản diễn tập.
- Tài liệu và README chỉ được dùng câu nằm trong bảng "được phép nói gì" của ADR-0030.
- "Không chép mã nano" không kiểm bằng máy được; giữ bằng quy tắc trong `CLAUDE.md`.

## Ưu nhược của từng phương án

### Sản phẩm HA, một tổ chức

- Ưu: đúng thứ ddevtk muốn; cách ly giữa các khách là cách ly giữa các bản cài, không phải một điều kiện `WHERE` có thể quên.
- Nhược: nhiều hệ phải vận hành.

### Giữ ADR-0011

- Ưu: ít việc nhất, một tiến trình.
- Nhược: 200 gắn với một cái máy. Thêm WAL tự viết ở bước sau vẫn gắn với một cái máy, nên không có đường nào tới HA mà không làm lại.

### Nhiều tổ chức trong một bản cài

- Ưu: một cụm phục vụ nhiều khách.
- Nhược: mọi bảng, khoá, hạn mức, quyền và test đều nhân thêm một chiều; một lỗi lọc là lộ dữ liệu của khách khác. Không có khách nào cần nó lúc này.

## Thông tin thêm

- Mã bản cài (`install_id`, ADR-0024) có mặt trong `event_id`, đường dẫn kho đối tượng và bản ghi kiểm toán, để sau này nối nhiều bản cài mà không đụng định danh.
- Đường quay lại nhiều tổ chức: rất đắt sau khi có dữ liệu (đổi khoá sắp xếp của ClickHouse là chép lại bảng). Đây là cái giá đã biết của quyết định này.
