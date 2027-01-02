# Thuật ngữ siem-go

Mỗi từ ở đây có đúng một nghĩa trong tài liệu, ticket, test và commit. Từ ở dòng _Tránh_ là từ đồng nghĩa hoặc dễ nhầm; gặp chúng thì sửa về từ chuẩn. Tên trong mã Go ghi trong ngoặc ở chỗ cần nối hai bên.

Đây chỉ là bảng định nghĩa. Cách lưu, cách tính nằm ở [kien-truc.md](docs/kien-truc.md) và các LLD.

## Nhận log

**Nguồn** (`source.Source`):
Một nơi gửi log đã được khai báo, ví dụ một máy chủ hay một tường lửa. Nguồn quyết định parser nào chạy.
_Tránh_: tenant, log source, sender, thiết bị gửi

**Danh tính nguồn**:
Thứ chứng minh một kết nối thuộc về một nguồn: token, chứng chỉ client, hoặc cổng nghe kèm địa chỉ gửi đã khai trước. Loại cuối là **danh tính yếu**, vì địa chỉ giả được. Nội dung log không bao giờ là danh tính.
_Tránh_: credential

**Token nguồn**:
Chuỗi ngẫu nhiên gắn với đúng một nguồn, dùng để gửi log. Khác với **khoá API**, dùng để script gọi REST.
_Tránh_: API key

**Khoá API**:
Chuỗi ngẫu nhiên để script gọi REST, có chủ là một người, có hạn và thu hồi được. Không có quyền riêng: được đúng phần giao của quyền ghi trên khoá và quyền chủ đang có, trong phạm vi nguồn của chủ.
_Tránh_: token API, token tĩnh

**Định dạng tự khai**:
Thông tin về nguồn hay loại log nằm trong chính nội dung log (APP-NAME của syslog, khoá `source_id` trong JSON). Chỉ để đọc, không có hiệu lực.
_Tránh_: sourcetype

**Bền**:
Dữ liệu còn đó sau thứ hỏng mà kiểu cài hứa chịu được: mất một máy với kiểu ba máy, tiến trình chết và mất điện với kiểu một máy. Chỉ được trả 200 khi đã bền.
_Tránh_: đã lưu, đã ghi (khi muốn nói về bảo đảm này)

**Lô**:
Các log người gửi gửi trong một yêu cầu. Nhận hết hoặc không nhận gì.
_Tránh_: batch (trong văn bản tiếng Việt)

**Mã lô**:
Tên người gửi đặt cho một lô và giữ nguyên khi gửi lại, để siem-go biết đó vẫn là lô cũ.
_Tránh_: request id

**Khối ghi**:
Các sự kiện liền nhau được ghi vào kho bằng một câu INSERT. Một khối ghi thường gồm nhiều lô.
_Tránh_: lô (khi nói về kho)

**Giữ chỗ**:
Phần bộ nhớ một yêu cầu xin trước khi đọc thân. Hết chỗ thì yêu cầu bị từ chối ngay.
_Tránh_: quota, rate limit (đó là hạn mức)

**Hạn mức**:
Số byte log, tính sau khi giải nén, một nguồn được gửi trong một giây.
_Tránh_: giữ chỗ, EPS

**Bản chụp**:
Bản sao của cả một bảng cấu hình (nguồn và token, luật) mà mỗi tiến trình giữ trong bộ nhớ và làm mới đều. Có số phiên bản, luôn thay nguyên bản, không vá từng phần.
_Tránh_: cache

## Dữ liệu

**Log**:
Một bản ghi thô đúng như nguồn gửi tới.
_Tránh_: raw event

**Sự kiện** (`ocsf.Event`):
Log đã qua chuẩn hoá: có lớp OCSF và trường hệ thống. Một log thường thành một sự kiện; parser có thể tách nó thành nhiều. Tín hiệu và dòng kiểm toán của siem-go cũng được giữ như sự kiện.
_Tránh_: event (trong văn bản tiếng Việt), bản ghi chuẩn hoá

**Base Event**:
Sự kiện chưa được xếp vào lớp OCSF nào (`class_uid` 0), giữ nguyên bản gốc. Có hai loại: log siem-go không đọc được, với lý do trong `parse_error` (gọi là dòng hỏng), và log đọc được mà chưa có lớp, `parse_error` rỗng.
_Tránh_: sự kiện lỗi, DLQ

**Chuẩn hoá**:
Biến log thành sự kiện: chạy parser, kiểm thời gian, ghi trường hệ thống.
_Tránh_: normalize (trong văn bản tiếng Việt), parse (chỉ là một phần của chuẩn hoá)

**Parser**:
Cách đọc một loại log và ánh xạ nó sang OCSF.
_Tránh_: decoder, bộ giải mã

**Làm giàu**:
Thêm vào sự kiện thứ log gốc không có, ví dụ quốc gia và nhà mạng của một IP. Làm một lần lúc chuẩn hoá và không đổi về sau.
_Tránh_: enrich (trong văn bản tiếng Việt), tra bảng

**Trường hệ thống**:
Trường do chính siem-go ghi (nguồn, định danh, thời điểm nhận, tên parser). Parser và nội dung log không đặt được giá trị cho chúng.
_Tránh_: metadata (trùng tên đối tượng `metadata` của OCSF)

**Thời gian sự kiện** (`time`), **thời điểm nhận** (`received_at`), **thời điểm ghi** (`ingest_time`):
Ba mốc khác nhau: lúc việc xảy ra theo log, lúc cửa nhận thấy nó, lúc ClickHouse ghi nó. Cửa sổ của luật tính theo mốc thứ nhất, mốc của luật tính theo mốc thứ ba.
_Tránh_: timestamp (khi không nói rõ là mốc nào)

## Kho và truy vấn

**Kho**:
Nơi giữ sự kiện để tìm và chạy luật. Kafka không phải kho: nó giữ sự kiện trên đường tới kho. PostgreSQL cũng không phải; nó giữ trạng thái (nguồn, mốc, cảnh báo).
_Tránh_: database (khi muốn nói riêng về sự kiện)

**Đối soát**:
So những gì đã đọc xong từ Kafka với những gì thật sự có trong kho, để tìm phần thiếu.
_Tránh_: audit, reconcile (trong văn bản tiếng Việt)

**Đọc bù**:
Đọc lại từ Kafka đúng phần mà đối soát thấy thiếu rồi ghi vào kho. Khác với **chạy bù**, là luật tính lại phần thời gian nó đã ngừng.
_Tránh_: replay, backfill

**Thiếu có lý do**:
Offset không có trong kho mà siem-go biết vì sao: kho từ chối, đã quá hạn giữ, hay Kafka không có bản ghi ở đó. Không tính là mất.

**Mất hẳn**:
Offset không có trong kho và Kafka cũng không còn giữ, nên không đọc bù được. Luôn là sự cố gấp, tới khi có người xác nhận.

**Tầng nóng**, **tầng lạnh**, **bản lưu**:
Ba chỗ một sự kiện đi qua theo tuổi. Hai chỗ đầu tìm được ngay; bản lưu chỉ tìm được bằng truy vấn chạy nền.

**Lớp thời hạn**:
Nhóm nguồn có cùng số ngày giữ log. Mỗi nguồn thuộc đúng một lớp; đổi lớp chỉ có hiệu lực với log mới.
_Tránh_: gói lưu trữ, storage tier, tầng (đó là tầng nóng, tầng lạnh)

**Truy vấn**:
Một câu trong ngôn ngữ của siem-go: bộ lọc rồi các lệnh nối bằng `|`.
_Tránh_: query (trong văn bản tiếng Việt), SQL (khi nói về câu của người dùng)

**Đẩy điều kiện**:
Để kho lọc trước một phần của bộ lọc. Kho được trả thừa, không được trả thiếu.
_Tránh_: pushdown (trong văn bản tiếng Việt)

## Phát hiện

**Luật**:
Một truy vấn kèm cửa sổ, thực thể, ngưỡng và mức nghiêm trọng, mô tả một hành vi đáng ngờ.
_Tránh_: rule (trong văn bản tiếng Việt), detection

**Luật theo lịch**, **luật tức thời**:
Loại thứ nhất chạy theo nhịp trên một cửa sổ trong kho. Loại thứ hai khớp từng sự kiện ngay khi nó được chuẩn hoá, trước khi vào kho.

**Cửa sổ**:
Khoảng thời gian sự kiện mà một lần tính của luật xét tới, ví dụ 09:00–09:05.
_Tránh_: khoảng, kỳ

**Bước**:
Khoảng cách giữa hai đầu cửa sổ liền nhau của một luật. Bước ngắn hơn cửa sổ thì các cửa sổ **gối nhau**, và một sự kiện nằm trong nhiều cửa sổ.
_Tránh_: nhịp (đó là lúc bộ lập lịch thức dậy), step, slide

**Nhịp**:
Một lần bộ lập lịch thức dậy và xét mọi luật.
_Tránh_: tick (trong văn bản tiếng Việt), chu kỳ

**Mốc** (`ingest_mark`):
Thời điểm ghi mà một luật đã xét xong tới đó. Nhịp kế tiếp bắt đầu từ đây, lùi lại một chút.
_Tránh_: watermark, checkpoint, offset

**Cửa sổ bị chạm**:
Cửa sổ có thêm sự kiện từ sau mốc, nên phải tính lại.

**Quyền chạy**:
Quyền có hạn để một tiến trình làm một việc, ví dụ chạy một luật. Hết hạn mà không gia hạn thì tiến trình khác nhận.
_Tránh_: lock, lease (trong văn bản tiếng Việt), leader

**Thế hệ**:
Số tăng lên mỗi lần quyền chạy đổi chủ. Lần ghi mang thế hệ cũ bị từ chối, nên một tiến trình đứng hình rồi tỉnh dậy không ghi đè được.
_Tránh_: epoch, fencing token (trong văn bản tiếng Việt)

**Khoảng hở**:
Phần thời gian mà một luật không được tính, có lý do ghi lại. Có khoảng hở nghĩa là có thể đã sót cảnh báo ở đó.
_Tránh_: gap (trong văn bản tiếng Việt), lỗi

**Đếm thiếu** (dấu của cảnh báo, `count_incomplete`):
Số sự kiện của cảnh báo có thể thấp hơn sự thật vì luật chạm trần tín hiệu. Là chữ "có thể": dấu gắn cho mọi cảnh báo của luật trong quãng bị bỏ, kể cả cái không thiếu gì.
_Tránh_: bị cắt (đó là chữ của giá trị thực thể quá dài), sai số đếm

**Thực thể**:
Đối tượng mà cảnh báo nói tới, ví dụ địa chỉ IP `45.9.1.2`. Luật khai thực thể bằng một hoặc hai trường. **Thực thể rỗng** là khi mọi trường đó đều thiếu.
_Tránh_: entity (trong văn bản tiếng Việt), đối tượng

**Tín hiệu**:
Một lần luật khớp được ghi lại, dù sau đó nó có thành cảnh báo hay không. Tính lại cùng cửa sổ thì vẫn là tín hiệu đó, với số đếm mới.
_Tránh_: finding, match

**Chế độ của luật**:
Nháp, chỉ ghi nhận, cảnh báo, tạm dừng. "Chỉ ghi nhận" là luật chạy và ghi tín hiệu mà không báo ai.
_Tránh_: staging, live, enabled

**Thời gian nguội**:
Khoảng thời gian sau một cảnh báo mà tín hiệu cùng luật, cùng thực thể nhập vào cảnh báo đó thay vì sinh cảnh báo mới. Đóng cảnh báo với kết luận "đúng là tấn công" thì thời gian nguội của nó hết ngay.
_Tránh_: cooldown, throttle (trong văn bản tiếng Việt)

**Ngoại lệ**:
Điều kiện chặn cảnh báo, có lý do, người tạo và hạn dùng. Chặn cảnh báo chứ không chặn tín hiệu.
_Tránh_: whitelist, suppression, sửa truy vấn để loại trừ

**Lần đầu thấy**:
Lúc một giá trị (tên miền, IP, băm tệp) xuất hiện lần đầu trong bản cài này.
_Tránh_: prevalence, độ hiếm

**Điểm rủi ro**:
Tổng điểm các tín hiệu của một thực thể trong một khoảng thời gian, điểm cũ nhẹ dần.
_Tránh_: risk score (trong văn bản tiếng Việt), mức nghiêm trọng (đó là của luật)

**Cảnh báo** (`alert.Alert`):
Kết quả cần người xem: một luật, một thực thể, một cửa sổ. Tính lại cùng bộ ba đó chỉ cập nhật số đếm.
_Tránh_: alert (trong văn bản tiếng Việt), vụ việc, sự cố

**Kết luận** (`verdict`):
Điều người xem quyết khi đóng cảnh báo: đúng là tấn công, báo nhầm, hoặc có thật nhưng vô hại.
_Tránh_: trạng thái (đó là mới, đã nhận, đã đóng)

**Vụ việc**:
Một nhóm cảnh báo cùng một chuyện, có người phụ trách và dòng thời gian.
_Tránh_: case, incident, sự cố (đó là khi chính siem-go hỏng)

## Nội dung và người dùng

**Gói nội dung**:
Luật và parser đóng cùng nhau, có phiên bản và chữ ký.
_Tránh_: bundle, content pack

**Người dùng**, **vai trò**:
Một người đăng nhập vào siem-go, và tập quyền có tên gán cho họ.
_Tránh_: account, group

**Mã hai lớp**:
Mã sáu số đổi mỗi 30 giây do ứng dụng trên điện thoại sinh (TOTP), gõ sau mật khẩu. Bắt buộc với vai trò quản được người khác.
_Tránh_: OTP, 2FA, xác thực hai bước

**Bước chờ mã**:
Trạng thái sau khi gõ đúng mật khẩu và trước khi gõ đúng mã. Sống 5 phút, không phải một phiên: không mở được gì.
_Tránh_: phiên tạm, phiên chờ

**Mã khôi phục**:
Một trong mười mã cấp lúc đăng ký mã hai lớp, mỗi mã dùng một lần, thay cho mã sáu số khi mất điện thoại.
_Tránh_: backup code, mã dự phòng

**Phạm vi nguồn** (`contract.Scope`):
Tập nguồn mà một người được xem, do vai trò của họ khai. Cảnh báo chỉ nằm trong phạm vi khi **mọi** nguồn của nó nằm trong đó.
_Tránh_: scope (trong văn bản tiếng Việt), tenant, quyền (đó là được làm việc gì)

**Tài khoản khẩn cấp**:
Quản trị để dành, tạo bằng `siemctl user create -emergency`: loại người dùng duy nhất còn vào được bằng mật khẩu khi bản cài đăng nhập qua nhà cung cấp danh tính. Dùng khi bên đó chết; mỗi lần vào đều được báo ra các kênh.
_Tránh_: break-glass, tài khoản quản trị (đó là tài khoản của `siemctl` ở kho)

**Nội dung đi kèm**:
Luật, parser, dashboard và khai báo bảng tra nằm sẵn trong binary. Người dùng sửa thì thành bản sao mang tên mới. Đổi chế độ một luật đi kèm không phải là sửa.
_Tránh_: gói nội dung (đó là tệp rời có chữ ký), luật mặc định, luật hệ thống

**Luật do Git quản**:
Luật mà `siemctl rule sync` đã nhận từ một thư mục tệp. Web và REST chỉ cho xem; muốn sửa thì sửa tệp rồi sync lại, hay trả nó về web bằng `siemctl rule release`.
_Tránh_: luật khoá, luật chỉ đọc

**Gỡ (luật)**:
Luật không còn chạy và không còn hiện vì tệp của nó đã bỏ khỏi Git và người chạy `rule sync` thêm `-prune`. Phiên bản cũ vẫn còn, và tệp trở lại thì luật sống lại.
_Tránh_: xoá (không có gì bị xoá khỏi bảng)

**Bảng tra**:
Bảng khoá và giá trị mà truy vấn hỏi tới lúc chạy, ví dụ danh sách IP xấu hay danh sách máy quan trọng. Khác với làm giàu: kết quả tra không ghi vào sự kiện.
_Tránh_: lookup (trong văn bản tiếng Việt), blacklist, IOC list

**Dò lùi**:
Tìm trong log đã qua một mục vừa được thêm vào bảng tra. Khác với **chạy bù**, là luật tính lại phần thời gian nó đã ngừng.
_Tránh_: retro hunt

**Độ phủ**:
Phần kỹ thuật ATT&CK có luật đang bật và nguồn log nó cần đang gửi. Luật chỉ nằm trong kho thì không tính.
_Tránh_: coverage

**Dashboard**, **ô**:
Một trang gồm nhiều ô; mỗi ô là một truy vấn và một cách vẽ.
_Tránh_: widget, panel, bảng điều khiển

**Cổng kiểm**:
Một phép thử tự động mà parser phải qua trước khi được chạy.
_Tránh_: gate (trong văn bản tiếng Việt), cửa nhận

## Vận hành

**Bản cài**:
Một hệ siem-go đầy đủ, phục vụ đúng một tổ chức. **Mã bản cài** (`install_id`) của nó không đổi suốt đời.
_Tránh_: tenant, instance

**Múi giờ của bản cài**:
Múi giờ duy nhất mà truy vấn và mọi giờ in ra cho người đọc dùng. Khác với **múi giờ của nguồn**, chỉ để đọc giờ trong log không ghi múi giờ.

**Kiểu cài**:
Hình dạng của một bản cài: một máy hoặc ba máy. Kiểu cài quyết định bản cài hứa chịu được gì.
_Tránh_: mode, edition

**Miền lỗi**:
Nhóm thứ chết cùng nhau. Ở đây là một máy có điện, đĩa và mạng riêng.
_Tránh_: zone, node (khi nói về việc hỏng cùng nhau)

**Bản đang sống**:
Một tiến trình của siem-go còn gửi **nhịp sống** đúng hạn. Nhịp sống là dòng mỗi tiến trình ghi đều để các bản khác đếm được nó; khác với **nhịp** (bộ lập lịch thức dậy) và **nhịp chuông** (gửi cho chuông canh).
_Tránh_: instance, node, replica, heartbeat

**Địa chỉ ảo**:
Một địa chỉ mạng không gắn với máy nào: lúc nào cũng do đúng một máy giữ, và máy đó chết thì máy khác nhận. Người gửi log chỉ khai địa chỉ này.
_Tránh_: VIP, floating IP

**Tắt êm**, **đóng êm**:
Tắt êm là một tiến trình báo mình sắp nghỉ, vẫn nhận thêm một lúc, làm xong việc dở rồi mới thoát. Đóng êm là một kết nối báo "tôi thôi gửi" mà vẫn đọc nốt phần bên kia đang gửi.
_Tránh_: graceful shutdown, drain (trong văn bản tiếng Việt)

**Chạy lẫn**:
Bản cũ và bản mới của siem-go cùng chạy trên một bản cài trong lúc nâng cấp hay lùi.
_Tránh_: rolling upgrade, song song

**Nguồn im lặng**:
Nguồn đã khai mà quá lâu không gửi log nào, tính trong lúc siem-go đang chạy. Là một sự cố, không phải cảnh báo.

**Sự kiện thử**:
Một dòng log do chính siem-go gửi vào cửa nhận của nó mỗi mười giây, dưới nguồn `smoke`, rồi đi tìm lại trong kho. Đo việc nhận và tìm đúng như một nguồn thật thấy.
_Tránh_: probe, canary, ping, heartbeat, nhịp tim

**Báo động**:
Điều kiện mà siem-go tự canh về chính nó, ví dụ "đĩa còn dưới 15 GB". Khác với luật, vốn canh hành vi trong log.
_Tránh_: cảnh báo vận hành, alarm

**Sự cố**:
Một lần một báo động đúng: có lúc mở, và tự đóng khi điều kiện hết. Có hai mức, **nhẹ** và **gấp**.
_Tránh_: cảnh báo (đó là kết quả của luật), vụ việc, incident

**Kênh**:
Một nơi nhận thông báo đã khai trước, ví dụ một hộp thư hay một cuộc trò chuyện Telegram.
_Tránh_: channel (trong văn bản tiếng Việt), đích

**Thông báo**:
Một tin gửi ra một kênh, nói về một cảnh báo hoặc một sự cố. Có thể tới hai lần, không được không tới.
_Tránh_: notification, cảnh báo (khi muốn nói về cái tin)

**Chuông canh**:
Dịch vụ nằm ngoài bản cài, báo cho người trực khi không còn nhận được nhịp chuông từ siem-go.
_Tránh_: watchdog

**Nhịp chuông**:
Tín hiệu "còn sống" siem-go gửi đều cho chuông canh. Khác với **nhịp**, là một lần bộ lập lịch thức dậy.
_Tránh_: heartbeat, nhịp (khi nói về chuông canh)

**Bản sao lưu**:
Bản chép của trạng thái (nguồn, mốc, cảnh báo) để quay về một thời điểm. Sự kiện thì có **bản lưu**.
_Tránh_: backup (trong văn bản tiếng Việt), bản sao (đó là bản nhân đôi đang chạy)

**Bản kê**:
Tờ khai đi kèm mỗi tệp của bản lưu: gồm những sự kiện nào, bao nhiêu, băm là gì. Có bản kê nghĩa là tệp đã trọn.
_Tránh_: manifest

**Phiếu khôi phục**:
Các khoá và địa chỉ cần để dựng lại bản cài khi mất máy, cất ở ngoài máy đó.
_Tránh_: recovery kit, gói khôi phục (đó là tệp mã hoá thay cho phiếu về sau)

**Diễn tập**:
Cố ý làm hỏng hoặc khôi phục trên hệ thật để đo, có biên bản.
_Tránh_: test (test chạy trong CI)
