# Thuật ngữ mini-siem

Ngôn ngữ chung của sản phẩm SIEM đa tenant mini-siem: mỗi từ ở đây có đúng một nghĩa trong tài liệu, issue, test và commit. Từ ở dòng _Tránh_ là từ đồng nghĩa hoặc dễ nhầm; gặp chúng trong tài liệu thì sửa về từ chuẩn.

Đây chỉ là bảng định nghĩa. Cách lưu, cách tính, giao thức nằm trong HLD và LLD.

## Tenant và nguồn

**Tenant**:
Một khách hàng của đơn vị SOC; ranh giới cách ly dữ liệu, hạn mức và quyền truy cập.
_Tránh_: khách (khi nói về ranh giới dữ liệu), tổ chức, account

**Nguồn**:
Một bên gửi log đã đăng ký cho một tenant (máy chủ, firewall, collector, ext_edr), có danh tính riêng và danh sách parser được phép.
_Tránh_: log source, thiết bị gửi, sender

**Danh tính nguồn**:
Thứ chứng minh một kết nối thuộc về một nguồn cụ thể: chứng chỉ client, token ingest hoặc dải IP đã đăng ký. Danh tính nguồn quyết định cả tenant lẫn nguồn của mọi bản ghi đi qua kết nối đó.
_Tránh_: credential (khi nói chung chung), tenant_hint

**Nguồn đã gỡ**:
Nguồn không còn được nhận log nữa nhưng vẫn được giữ lại để truy vết; mã của nó không được cấp lại cho nguồn khác trong cùng tenant.
_Tránh_: nguồn đã xoá

**Định dạng tự khai**:
Thông tin nguồn tự ghi trong nội dung về loại log của mình (APP-NAME syslog, tiền tố `CEF:`, header); chỉ là dữ liệu tham khảo, không bao giờ vượt quyền danh tính nguồn.
_Tránh_: source type, sourcetype

## Dữ liệu

**Log**:
Một bản ghi thô đúng như nguồn gửi tới.
_Tránh_: bản ghi gốc (khi đã chuẩn hoá), raw event

**Sự kiện**:
Log đã qua parser và được đặt vào một lớp OCSF, kèm trường hệ thống.
_Tránh_: event (trong văn bản tiếng Việt), bản ghi chuẩn hoá

**Parser**:
Cách đọc một loại log và ánh xạ nó sang OCSF; là một mục nội dung có phiên bản.
_Tránh_: decoder, bộ giải mã

**Trường hệ thống**:
Trường của sự kiện do chính mini-siem gắn (tenant, nguồn, thời điểm nhận, kết quả làm giàu); parser và nội dung log không bao giờ đặt được giá trị cho chúng.
_Tránh_: trường nội bộ, metadata (vì trùng tên đối tượng `metadata` của OCSF)

## Nội dung

**Gói nội dung**:
Tập parser, luật, ánh xạ và danh sách có phiên bản và chữ ký, phát hành cùng nhau.
_Tránh_: bundle, content pack, siempack (khi nói về khái niệm thay vì định dạng tệp)

**Kênh nội dung**:
Dòng phát hành gói của nhà cung cấp (`stable`, `candidate`) mà một tenant có thể theo.
_Tránh_: channel, nhánh

**Nhập gói**:
Đưa một gói đã kiểm chữ ký vào hệ thống; chưa làm thay đổi cách xử lý dữ liệu của tenant nào.
_Tránh_: cài gói, import (khi đã kích hoạt)

**Kích hoạt gói**:
Cho một gói đã nhập có hiệu lực với một tenant; có thể chọn lại một phiên bản cũ hơn đã nhập.
_Tránh_: cài gói, bật gói, deploy

## Phát hiện

**Luật**:
Mô tả một hành vi đáng ngờ cần tìm trong sự kiện, kèm mức nghiêm trọng, thực thể và điểm rủi ro gốc.
_Tránh_: rule (trong văn bản tiếng Việt), detection

**Phiên bản luật**:
Một bản cố định của luật; ở trạng thái Nháp thì sửa được, đã Phát hành thì bất biến.
_Tránh_: revision

**Gán luật**:
Quyết định cho một phiên bản luật chạy trên một tenant, kèm chế độ gán và ngoại lệ của tenant đó.
_Tránh_: bật luật, kích hoạt luật

**Chế độ gán**:
Mức tác động của một gán luật: **Chạy thử** (ghi kết quả để đánh giá, không góp điểm rủi ro), **Tín hiệu** (góp điểm rủi ro, không tạo cảnh báo), **Cảnh báo** (tạo cảnh báo), **Tắt**.
_Tránh_: Live, Staging, Bật cảnh báo, mode (khi không rõ là của luật hay của gán)

**Việc phát hiện**:
Một lần chạy của một gán luật trên một cửa sổ thời gian; tenant của mọi kết quả lấy từ việc này.
_Tránh_: job (trong văn bản tiếng Việt), lần quét

**Tín hiệu**:
Một lần một luật khớp trên một thực thể của một tenant.
_Tránh_: finding, match, building block

**Điểm rủi ro**:
Mức đáng ngờ tích luỹ của một thực thể trong một tenant, gộp từ các tín hiệu của nó.
_Tránh_: risk score (trong văn bản tiếng Việt), điểm nguy cơ

**Cảnh báo**:
Kết quả cần analyst xem: sinh từ tín hiệu của gán luật ở chế độ Cảnh báo, hoặc từ luật rủi ro.
_Tránh_: alert (trong văn bản tiếng Việt), finding, tín hiệu

**Vụ việc**:
Một hoặc nhiều cảnh báo được gộp lại để xử lý như một sự cố.
_Tránh_: case (trong văn bản tiếng Việt), incident, ticket
