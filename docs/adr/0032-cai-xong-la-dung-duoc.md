# ADR-0032. Cài xong là dùng được: luật, parser, GeoIP, danh sách xấu và dashboard đi kèm

- **Trạng thái:** Đề xuất. Yêu cầu do ddevtk nêu ngày 23/12/2026; văn bản chờ duyệt
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

**Đã chốt:** GeoIP, IP xấu, dashboard và kho luật phải đủ như nano bản mở. **Người viết chọn, cần xem:** danh sách IP xấu không đóng kèm mà người dùng tự bật, vì giấy phép; khoảng 20 parser ở 1.0, ít hơn 64 của nano; parser máy sinh phải có người duyệt mới chạy; GeoIP ghi vào sự kiện, còn IP xấu thì tra lúc khớp luật.

## Bối cảnh và vấn đề

Các ADR 0020–0031 nói kỹ về giữ log và HA, nhưng để trống một câu: người trực cài xong thì **thấy gì**. Có bộ chạy luật mà không có luật thì không phát hiện được gì. Có ô tìm kiếm mà một địa chỉ IP chỉ là bốn con số thì mỗi lần điều tra phải mở thêm ba trang web. nano bản mở có sẵn những thứ này ([báo cáo](../nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md) mục 2.10, 3.2), siem-go thì chưa.

Báo cáo chỉ nói nano **có** gì, không nói chi tiết từng màn hình. Phần dưới là thiết kế riêng của siem-go.

## Yếu tố quyết định

- INV-08: cùng một điều kiện cho cùng kết quả ở luật tức thời, luật theo lịch và ô tìm kiếm, kể cả khi điều kiện đó có tra bảng.
- Giấy phép: repo là MIT và công khai. Đóng kèm thứ không được phép phát lại là lỗi không sửa được bằng một commit sau.
- INV-15: tải dữ liệu từ Internet hỏng thì vẫn nhận và chuẩn hoá log.
- T-13, T-36, T-37: nội dung bị sửa, danh sách xấu bị đầu độc, địa chỉ tải trỏ vào mạng nội bộ.
- Bản cài không có Internet vẫn dùng được.

## Phương án đã cân nhắc

1. Nội dung nhúng trong binary; dữ liệu lớn hoặc không được phát lại thì tải lúc cài.
2. Mọi nội dung tải từ một kho trên mạng lúc chạy.
3. Chỉ giao bộ chạy, người dùng tự viết nội dung.

## Quyết định

Chọn **phương án 1**.

### Giấy phép quyết định cái gì được đóng kèm

Kiểm trên trang gốc ngày 23/12/2026. Đây là cách đọc của người viết, không phải ý kiến pháp lý; đọc lại trước khi phát hành 1.0.

| Dữ liệu | Giấy phép | Đóng kèm? | Phải làm |
|---|---|---|---|
| Luật [SigmaHQ](https://github.com/SigmaHQ/Detection-Rule-License) | DRL 1.1: được sửa, phát lại, bán | Có | Giữ tên tác giả, liên kết, giấy phép; **cảnh báo sinh ra cũng phải mang tên tác giả luật** |
| Bảng [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt) | Miễn phí, kể cả thương mại | Có | Chép nguyên dòng bản quyền và giấy phép |
| [DB-IP Lite](https://db-ip.com/db/lite.php) thành phố và ASN | CC BY 4.0, ra bản mới mỗi tháng | Có, trong bộ cài; không commit vào git vì cỡ tệp | Trang nào hiện kết quả thì có liên kết về DB-IP |
| MaxMind GeoLite | [Cần tài khoản và khoá](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data); đóng vào sản phẩm [cần giấy phép riêng](https://support.maxmind.com/hc/en-us/articles/4408928143643) | **Không** | Người dùng có tệp thì trỏ tới, vì cùng định dạng |
| [Spamhaus DROP](https://www.spamhaus.org/drop/terms/) | Dùng miễn phí, không cấp quyền gì thêm trên dữ liệu | **Không** | Người vận hành tự bật, tải thẳng từ nguồn |
| [abuse.ch](https://abuse.ch/terms-and-conditions/) | Cấm dùng thương mại khi chưa xin phép | **Không** | Như trên, kèm khoá riêng của người dùng |

Vì vậy "IP xấu có sẵn" nghĩa là: khai báo sẵn nguồn, sẵn luật, sẵn màn hình; người vận hành đọc điều khoản và bật. Luật tra danh sách mà danh sách đang trống thì trang sức khoẻ báo "chưa có dữ liệu", không im lặng.

### Bốn loại nội dung

| Loại | Ở đâu | Dạng |
|---|---|---|
| Luật | `content/rules/` | Truy vấn siem-go, mức độ, kỹ thuật ATT&CK, trường cần có, tác giả, mẫu phải khớp và mẫu **không** được khớp |
| Parser | `content/parsers/` | YAML: cách tách dòng, ánh xạ sang OCSF, dòng mẫu và kết quả đúng. Không chạy mã tuỳ ý (ADR-0008) |
| Dashboard | `content/dashboards/` | YAML: danh sách ô, mỗi ô một truy vấn và một kiểu vẽ |
| Bảng tra | `content/lookups/` | Khai báo cột khoá, cột giá trị, nơi tải |

- Cả bốn nhúng vào binary bằng `embed`, nên có chữ ký của bản phát hành và chạy được khi không có mạng.
- Người dùng thêm nội dung của mình qua web, REST hoặc `siemctl content import <thư mục>`. Sửa một mục có sẵn thì thành bản sao mang tên mới; nâng cấp không đè lên bản sao.
- Gói có chữ ký tách khỏi bản phát hành (ADR-0008) vẫn để sau 1.0. **Cái mất:** muốn có luật mới của dự án thì nâng cấp binary, hoặc tự nhập từ thư mục.

### Luật

- **Nguồn thứ nhất:** khoảng 30 luật chọn kỹ, bật sẵn ở chế độ chỉ ghi nhận, mỗi luật có mẫu khớp và mẫu không khớp chạy trong CI.
- **Nguồn thứ hai:** bộ dịch Sigma chạy lúc build trên một phiên bản SigmaHQ đã ghim. Luật dịch được và có parser tương ứng thì vào kho, trạng thái **nháp**. Luật không dịch được thì có lý do trong báo cáo dịch. Đích: ít nhất 80% luật thuộc loại log đã có parser.
- Bật hết hàng nghìn luật chưa chỉnh là cách nhanh nhất để người trực bỏ qua mọi cảnh báo, nên không có nút "bật tất cả".
- **Trang độ phủ ATT&CK** chỉ tô màu kỹ thuật khi luật đang bật **và** nguồn log nó cần đang gửi. Tô theo số luật có trong kho là tự lừa mình.

### Parser

Khoảng 20 loại ở 1.0, phủ sáu nhóm của TCVN 14733 điều 5.2.5:

| Nhóm | Loại |
|---|---|
| Hệ điều hành | Windows Security, Sysmon, Linux auth và sudo, auditd |
| Mạng | BIND, dnsmasq, DHCP |
| Thiết bị an ninh | CEF, LEEF, FortiGate, pfSense, Suricata |
| Web, ứng dụng | nginx, Apache, IIS |
| Cơ sở dữ liệu | PostgreSQL, MySQL |
| Ảo hoá, đám mây | Docker, Kubernetes audit, AWS CloudTrail |

CEF, LEEF và JSON là định dạng chung nên phủ thêm nhiều thiết bị không có tên ở đây. Loại lạ vẫn vào kho nguyên văn (INV-04). Người dùng viết thêm parser bằng YAML, thử với dòng mẫu trên web trước khi bật. Ba connector ở giai đoạn 6 mang theo parser của mình: Microsoft 365, Google Workspace.

**Các cổng kiểm**, dùng chung cho parser đi kèm, parser người dùng viết và parser máy sinh:

1. Biên dịch được; chỉ dùng thao tác cho phép.
2. Chạy với mẫu thật và với rác mà không panic, không vượt trần.
3. Ra đủ trường bắt buộc của OCSF, đúng kiểu.
4. Không sai nghĩa: không đảo nguồn với đích, tiến trình cha với con; giờ và loại hành động không phải hằng số; rác phải thành Base Event.
5. Ánh xạ được phần lớn giá trị quan trọng (IP, người dùng, máy, tiến trình) có trong mẫu.
6. Khi sửa: các mẫu cũ vẫn ra trường cũ.

**Định dạng đổi:** mỗi nguồn có tỉ lệ dòng không hiểu và tỉ lệ khoá lạ; tăng vọt thì báo, kèm danh sách luật và dashboard đang dùng trường vừa mất.

**Sinh nháp parser (giai đoạn 6):** từ các dòng chưa hiểu, siem-go nhận dạng JSON, khoá=giá trị, CEF, LEEF, syslog và sinh nháp YAML, không cần AI, không cần mạng. Nháp qua sáu cổng rồi **chờ người bấm**. nano tự đưa vào chạy; siem-go không, vì ánh xạ sai mà chạy ngay thì luật im lặng bỏ sót.

**Bốn bước xử lý trong YAML của parser:** bỏ dòng, che trường, tách mảng thành nhiều sự kiện, lấy mẫu. Bỏ dòng và lấy mẫu là mất log có chủ ý, nên được đếm và hiện ở trang nguồn. **Múi giờ** đặt theo nguồn cho thiết bị ghi giờ không kèm múi; lệch từ 30 phút thì báo.

**Bí mật trong dòng log** (`password=…`, `Authorization: Bearer …`): che theo mẫu trước khi vào kho, bật sẵn, tắt được theo nguồn (T-39). Kafka vẫn giữ dòng gốc 72 giờ.

### GeoIP: ghi vào sự kiện lúc chuẩn hoá

```text
sự kiện: src_endpoint.ip = 45.9.1.2
normalizer tra tệp GeoIP trong bộ nhớ     → quốc gia, thành phố, số hiệu và tên nhà mạng (ASN)
ghi vào src_endpoint.location.*, .autonomous_system.*, cùng phiên bản dữ liệu GeoIP
10.0.1.5 là địa chỉ nội bộ                → không tra, để trống
```

- Ghi lúc chuẩn hoá vì địa chỉ IP đổi chủ: điều tra chuyện sáu tháng trước cần vị trí của sáu tháng trước.
- Tệp thiếu hoặc hỏng thì hai nhóm trường này trống, sự kiện vẫn đi tiếp, trang sức khoẻ báo đỏ.
- Bản mới được kiểm (mở được, số dải không giảm quá nửa) rồi mới đổi, theo cơ chế bản chụp của ADR-0023.
- Bộ đọc tệp MMDB **tự viết**: định dạng có tài liệu công khai, và nó dạy cây nhị phân trên `[]byte`. Có fuzz vì đọc tệp từ ngoài.
- Không bao giờ gửi địa chỉ IP trong log ra dịch vụ tra cứu trên mạng: làm vậy là báo cho bên thứ ba biết mình đang điều tra ai.

### IP xấu và bảng tra: tra lúc khớp, không ghi vào sự kiện

Ngược với GeoIP: danh sách xấu đổi mỗi giờ, nhãn ghi hôm qua thì hôm nay đã sai.

- Một cơ chế **bảng tra** dùng chung cho IP, tên miền, mã băm tệp xấu, máy quan trọng, tài khoản quản trị, địa chỉ được miễn. Khoá là giá trị chính xác hoặc dải CIDR.
- Bảng nằm trong PostgreSQL, có phiên bản, tới `matcher`, `jobs`, `api` bằng bản chụp. Trần một triệu dòng mỗi bảng (INV-10).
- Ngôn ngữ truy vấn có lệnh `lookup`. Cùng một phiên bản bảng cho cùng kết quả dù tính bằng Go hay ở ClickHouse (INV-08); LLD chọn cách đưa bảng xuống kho.
- Cảnh báo **chép lại** dòng đã khớp: nguồn danh sách, ngày thêm, mức tin. Danh sách đổi sau đó thì cảnh báo vẫn giải thích được.
- **Dò lùi:** địa chỉ mới thêm vào danh sách thì `jobs` tìm nó trong 30 ngày đã qua, ở làn nền. Trúng thì ra cảnh báo ghi rõ "phát hiện muộn".

### Dashboard

- Mỗi ô là một truy vấn của người dùng cộng kiểu vẽ: con số, đường theo thời gian, cột, bảng, bản đồ theo quốc gia, lưới ATT&CK. Không có đường đọc dữ liệu riêng, nên quyền và trần giống hệt ô tìm kiếm.
- Hình vẽ là SVG do Go dựng, đúng ADR-0019. Bấm vào một cột thì mở đúng truy vấn đã lọc theo cột đó.
- Có sẵn sáu trang: tổng quan, đăng nhập, mạng, máy chủ web, Windows, sức khoẻ nguồn log. Người dùng tự tạo, chép, chia sẻ, đổi chỗ các ô, xuất và nhập bằng tệp. Trang có **biến** (ví dụ chọn một máy ở trên cùng); giá trị biến luôn vào câu truy vấn như một hằng, không nối chuỗi.
- **Hồ sơ một máy, một người, một IP:** dòng thời gian, cảnh báo, lần đầu thấy, thứ hay đi cùng. Mở được từ mọi chỗ có giá trị đó.
- Ô chạy ở làn nền, kết quả dùng chung cho mọi người đang mở cùng trang và cùng quyền.

### Hệ quả

- Tốt: cài xong, nối một nguồn log là có dashboard và luật chạy.
- Tốt: mỗi luật và parser tự mang bài thử của nó.
- Xấu: thêm nhiều việc vào giai đoạn 3; người dùng thấy web muộn hơn nếu làm tuần tự.
- Xấu: nội dung phải nuôi. Mỗi bản phát hành phải cập nhật SigmaHQ, ATT&CK, GeoIP.
- Xấu: DB-IP Lite kém chính xác hơn bản trả tiền, nên vị trí chỉ là gợi ý, không dùng làm bằng chứng.
- Xấu: sau khi cài, IP xấu vẫn trống cho tới khi người vận hành bật nguồn.
- **Chưa bằng nano:** ít parser hơn; parser máy sinh phải chờ người duyệt.

### Xác nhận

- F-21: CI chạy mọi luật và parser đi kèm với mẫu của nó; thiếu mẫu, thiếu mã ATT&CK hay thiếu tác giả thì đỏ. Parser phải qua sáu cổng.
- F-22: CI kiểm mọi tệp trong `content/` có giấy phép nằm trong danh sách cho phép.
- `_INV08`: cùng dữ liệu, cùng bảng tra, `matcher`, bộ tính Go và ClickHouse cho cùng tập khớp.
- `_INV15`: tệp GeoIP bị cắt đôi, mọi nguồn danh sách trả lỗi; log vẫn vào kho.
- `_T36`: danh sách trả về rỗng, có `0.0.0.0/0`, có dải nội bộ; bản cũ được giữ, có báo động.
- `_T37`: địa chỉ tải trỏ tới 127.0.0.1, mạng nội bộ, hoặc chuyển hướng tới đó; bị từ chối.
- Fuzz bộ đọc MMDB và bộ đọc YAML của parser.

## Ưu nhược của từng phương án

### Nhúng trong binary, phần còn lại tải lúc cài

- Ưu: chạy không cần mạng; một chữ ký cho cả mã lẫn nội dung.
- Nhược: nội dung mới đi theo nhịp phát hành.

### Tải từ kho trên mạng

- Ưu: luật mới tới trong ngày.
- Nhược: cần hạ tầng phát hành và ký riêng; bản cài không mạng thì không có gì; mất kho là mất nội dung.

### Chỉ giao bộ chạy

- Ưu: ít việc nhất.
- Nhược: chính là chỗ thiếu đang phải sửa.

## Thông tin thêm

- Xét lại khi: có người dùng thật cần luật mới nhanh hơn nhịp phát hành (làm ADR-0008); hoặc DB-IP đổi giấy phép.
