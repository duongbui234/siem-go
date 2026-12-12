# Thuật ngữ mini-siem

Ngôn ngữ chung của sản phẩm SIEM đa tenant mini-siem: mỗi từ ở đây có đúng một nghĩa trong tài liệu, issue, test và commit. Từ ở dòng _Tránh_ là từ đồng nghĩa hoặc dễ nhầm; gặp chúng trong tài liệu thì sửa về từ chuẩn.

Đây chỉ là bảng định nghĩa. Cách lưu, cách tính, giao thức nằm trong HLD và LLD.

## Tenant và nguồn

**Đơn vị vận hành**:
Tổ chức vận hành một cụm mini-siem và trực SOC cho các tenant của mình (MSSP, hoặc SOC nội bộ của một doanh nghiệp). Mỗi cụm có đúng một đơn vị vận hành; không có cấp nào nằm giữa đơn vị vận hành và tenant.
_Tránh_: MSSP (khi nói chung), nhà cung cấp, tổ chức cha

**Tenant**:
Một khách hàng của đơn vị vận hành; ranh giới cách ly dữ liệu, hạn mức và quyền truy cập.
_Tránh_: khách (khi nói về ranh giới dữ liệu), tổ chức, account

**Tenant tạm ngừng**:
Tenant không được gửi log mới và không có luật nào chạy, nhưng dữ liệu cũ vẫn tra cứu được, cảnh báo và vụ việc đang mở vẫn xử lý được.
_Tránh_: tenant bị khoá, tenant vô hiệu

**Tenant đã xoá**:
Tenant mà dữ liệu đã bị huỷ không khôi phục được; mã của nó không bao giờ được cấp lại.
_Tránh_: tenant lưu trữ, tenant đã đóng

**Nguồn**:
Một bên gửi log đã đăng ký cho một tenant (máy chủ, firewall, collector, ext_edr), có danh tính riêng và danh sách parser được phép.
_Tránh_: log source, thiết bị gửi, sender

**Danh tính nguồn**:
Thứ chứng minh một kết nối thuộc về một nguồn cụ thể: chứng chỉ client hoặc token ingest. Dải IP đã đăng ký là danh tính yếu, chỉ được chấp nhận khi kết nối đi qua mạng riêng. Danh tính nguồn quyết định cả tenant lẫn nguồn của mọi bản ghi đi qua kết nối đó.
_Tránh_: credential (khi nói chung chung), tenant_hint

**Nguồn đã gỡ**:
Nguồn không còn được nhận log nữa nhưng vẫn được giữ lại để truy vết; mã của nó không được cấp lại cho nguồn khác trong cùng tenant.
_Tránh_: nguồn đã xoá

**Định dạng tự khai**:
Thông tin nguồn tự ghi trong nội dung về loại log của mình (APP-NAME syslog, tiền tố `CEF:`, header); chỉ là dữ liệu tham khảo, không bao giờ vượt quyền danh tính nguồn.
_Tránh_: source type, sourcetype

## Truy cập

**Người dùng**:
Một người đăng nhập vào mini-siem (analyst, quản trị tenant, quản trị nền tảng); có danh tính riêng và không thuộc riêng một tenant nào.
_Tránh_: account, tài khoản (khi nói về người)

**Người dùng của tenant**:
Người dùng phía khách hàng, chỉ có vai trò trên đúng tenant của mình; xem cảnh báo, vụ việc, báo cáo và bình luận trên vụ việc, nhưng không cấu hình nguồn, luật hay người dùng.
_Tránh_: khách hàng (khi nói về người đăng nhập), người dùng phụ

**Vai trò**:
Một tập quyền có tên, được gán cho một người dùng trên một tenant cụ thể.
_Tránh_: nhóm, group

**Tập tenant được cấp**:
Các tenant mà một người dùng hay token có ít nhất một vai trò; mọi thao tác chỉ được chạm dữ liệu của các tenant trong tập này.
_Tránh_: tenant hiện tại (khi người dùng có nhiều tenant)

**Đọc chéo tenant**:
Đọc được dữ liệu của một tenant nằm ngoài tập tenant được cấp; luôn là lỗi bảo mật. Tra cứu nhiều tenant cùng lúc trong tập được cấp không phải đọc chéo.
_Tránh_: truy cập đa tenant (khi nói về lỗi)

**Tenant nền tảng**:
Tenant do chính mini-siem sở hữu, chứa log và kiểm toán của chính hệ thống; được cách ly như mọi tenant khác.
_Tránh_: tenant hệ thống, tenant admin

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
