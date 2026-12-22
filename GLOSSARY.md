# Thuật ngữ siem-go

Mỗi từ ở đây có đúng một nghĩa trong tài liệu, ticket, test và commit. Từ ở dòng _Tránh_ là từ đồng nghĩa hoặc dễ nhầm; gặp chúng thì sửa về từ chuẩn. Tên trong mã Go ghi trong ngoặc ở chỗ cần nối hai bên.

Đây chỉ là bảng định nghĩa. Cách lưu, cách tính nằm ở [kien-truc.md](docs/kien-truc.md) và các LLD.

## Nhận log

**Nguồn** (`source.Source`):
Một nơi gửi log đã được khai báo, ví dụ một máy chủ hay một tường lửa. Nguồn quyết định parser nào chạy.
_Tránh_: tenant, log source, sender, thiết bị gửi

**Danh tính nguồn**:
Thứ chứng minh một kết nối thuộc về một nguồn: token, sau này thêm chứng chỉ client. Nội dung log không bao giờ là danh tính.
_Tránh_: credential

**Token nguồn**:
Chuỗi ngẫu nhiên gắn với đúng một nguồn, dùng để gửi log. Khác với **token API**, dùng để đọc cảnh báo.
_Tránh_: API key

**Định dạng tự khai**:
Thông tin về nguồn hay loại log nằm trong chính nội dung log (APP-NAME của syslog, khoá `source_id` trong JSON). Chỉ để đọc, không có hiệu lực.
_Tránh_: sourcetype

**Bền**:
Dữ liệu còn đó sau `kill -9` và sau mất điện. Chỉ được trả 200 khi đã bền.
_Tránh_: đã lưu, đã ghi (khi muốn nói về bảo đảm này)

**Lô**:
Các sự kiện của một hoặc nhiều yêu cầu được ghi vào kho bằng một câu INSERT.
_Tránh_: batch (trong văn bản tiếng Việt)

**Giữ chỗ**:
Phần bộ nhớ một yêu cầu xin trước khi đọc thân. Hết chỗ thì yêu cầu bị từ chối ngay.
_Tránh_: quota, rate limit (đó là giới hạn theo thời gian)

## Dữ liệu

**Log**:
Một bản ghi thô đúng như nguồn gửi tới.
_Tránh_: raw event

**Sự kiện** (`ocsf.Event`):
Log đã qua chuẩn hoá: có lớp OCSF và trường hệ thống. Mỗi log thành đúng một sự kiện.
_Tránh_: event (trong văn bản tiếng Việt), bản ghi chuẩn hoá

**Base Event**:
Sự kiện của một log mà siem-go không hiểu được. Nó giữ nguyên bản gốc và lý do trong `parse_error`.
_Tránh_: sự kiện lỗi, DLQ

**Chuẩn hoá**:
Biến log thành sự kiện: chạy parser, kiểm thời gian, ghi trường hệ thống.
_Tránh_: normalize (trong văn bản tiếng Việt), parse (chỉ là một phần của chuẩn hoá)

**Parser**:
Cách đọc một loại log và ánh xạ nó sang OCSF.
_Tránh_: decoder, bộ giải mã

**Trường hệ thống**:
Trường do chính siem-go ghi (nguồn, định danh, thời điểm nhận, tên parser). Parser và nội dung log không đặt được giá trị cho chúng.
_Tránh_: metadata (trùng tên đối tượng `metadata` của OCSF)

**Thời gian sự kiện** (`time`), **thời điểm nhận** (`received_at`), **thời điểm ghi** (`ingest_time`):
Ba mốc khác nhau: lúc việc xảy ra theo log, lúc cửa nhận thấy nó, lúc ClickHouse ghi nó. Cửa sổ của luật tính theo mốc thứ nhất, mốc của luật tính theo mốc thứ ba.
_Tránh_: timestamp (khi không nói rõ là mốc nào)

## Kho và truy vấn

**Kho**:
Nơi giữ sự kiện: ClickHouse, sau này là spool. PostgreSQL không phải kho; nó giữ trạng thái (nguồn, mốc, cảnh báo).
_Tránh_: database (khi muốn nói riêng về sự kiện)

**Spool**:
Kho cột tự viết bằng Go ở bước 8.

**WAL**:
Tệp ghi nối đuôi nhận sự kiện trước khi chúng vào kho, ở bước 4.

**Truy vấn**:
Một câu trong ngôn ngữ của siem-go: bộ lọc rồi các lệnh nối bằng `|`.
_Tránh_: query (trong văn bản tiếng Việt), SQL (khi nói về câu của người dùng)

**Đẩy điều kiện**:
Để kho lọc trước một phần của bộ lọc. Kho được trả thừa, không được trả thiếu; Go luôn lọc lại.
_Tránh_: pushdown (trong văn bản tiếng Việt)

## Phát hiện

**Luật**:
Một truy vấn kèm cửa sổ, thực thể, ngưỡng và mức nghiêm trọng, mô tả một hành vi đáng ngờ.
_Tránh_: rule (trong văn bản tiếng Việt), detection

**Luật theo lịch**, **luật tức thời**:
Loại thứ nhất chạy theo nhịp trên một cửa sổ. Loại thứ hai khớp từng sự kiện lúc nhận, có từ bước 4.

**Cửa sổ**:
Khoảng thời gian sự kiện mà một lần tính của luật xét tới, ví dụ 09:00–09:05.
_Tránh_: khoảng, kỳ

**Nhịp**:
Một lần bộ lập lịch thức dậy và xét mọi luật.
_Tránh_: tick (trong văn bản tiếng Việt), chu kỳ

**Mốc** (`ingest_mark`):
Thời điểm ghi mà một luật đã xét xong tới đó. Nhịp kế tiếp bắt đầu từ đây, lùi lại một chút.
_Tránh_: watermark, checkpoint, offset

**Cửa sổ bị chạm**:
Cửa sổ có thêm sự kiện từ sau mốc, nên phải tính lại.

**Khoảng hở**:
Phần thời gian mà một luật không được tính, có lý do ghi lại. Có khoảng hở nghĩa là có thể đã sót cảnh báo ở đó.
_Tránh_: gap (trong văn bản tiếng Việt), lỗi

**Thực thể**:
Đối tượng mà cảnh báo nói tới, ví dụ địa chỉ IP `45.9.1.2`.
_Tránh_: entity (trong văn bản tiếng Việt), đối tượng

**Tín hiệu**:
Một lần luật khớp được ghi lại mà chưa thành cảnh báo. Có từ bước 3.
_Tránh_: finding, match

**Cảnh báo** (`alert.Alert`):
Kết quả cần người xem: một luật, một thực thể, một cửa sổ. Tính lại cùng bộ ba đó chỉ cập nhật số đếm.
_Tránh_: alert (trong văn bản tiếng Việt), vụ việc, sự cố

**Kết luận** (`verdict`):
Điều người xem quyết khi đóng cảnh báo: đúng là tấn công, báo nhầm, hoặc có thật nhưng vô hại.
_Tránh_: trạng thái (đó là mới, đã nhận, đã đóng)

## Nội dung và người dùng

**Gói nội dung**:
Luật và parser đóng cùng nhau, có phiên bản và chữ ký. Bước 9.
_Tránh_: bundle, content pack

**Người dùng**, **vai trò**:
Một người đăng nhập vào siem-go, và tập quyền có tên gán cho họ. Bước 5.
_Tránh_: account, group
