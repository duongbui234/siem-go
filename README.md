# siem-go

Một SIEM viết bằng Go cho một tổ chức: nhận log bảo mật, chuẩn hoá về [OCSF](https://schema.ocsf.io/), lưu, tìm kiếm bằng ngôn ngữ riêng, chạy luật phát hiện và quản lý cảnh báo.

Đích là một SIEM cài xong là dùng được: có sẵn luật, parser, vị trí địa lý của IP, dashboard; thiết kế để chạy trên ba máy và mất một máy vẫn không mất log đã nhận. Dự án cũng là một cách học Go, nên mỗi phần có một bài giải thích đi kèm. Ý tưởng ban đầu đến từ hành vi của [nano](https://github.com/nano-rs/nano), một SIEM mã mở; thiết kế và mã ở đây là của riêng dự án, không có dòng mã nào của nano.

**Chưa dùng được để giữ log thật.** Chưa có bản phát hành để cài (tag `v0.1.0` chỉ đánh dấu hết giai đoạn 1), và chưa điều gì ở đoạn trên được làm xong. Bản 1.0 nhắm tới một máy; việc thử trên ba máy thật nằm sau 1.0.

## Trạng thái

Thiết kế đã duyệt, kế hoạch chi tiết đang được xem lại từng giai đoạn; giai đoạn 0 (chốt hợp đồng dữ liệu) xong ngày 24/12/2026, giai đoạn 1 (lát cắt dọc, từ HTTP tới cảnh báo) xong ngày 25/12/2026.

**Log đã nhận không mất khi một tiến trình bị giết.** Điều đã thử: giết tiến trình siem-go ở 13 điểm đặt tên và 1.000 điểm ngẫu nhiên, trên một máy. Kafka, ClickHouse và PostgreSQL không bị giết trong các bài đó. Chưa nói gì về mất điện, mất đĩa hay mất máy.

**Kho đứng lâu thì ngừng nhận, không xoá.** Kafka giữ theo dung lượng, tính cho 72 giờ ở tải khai lúc cài. Hàng đợi gần đầy thì `normalizer` dừng trước, rồi `ingest` trả 503 kèm giờ gửi lại và thôi đọc syslog, nên Kafka không phải xoá phần chưa vào kho; kho sống lại thì tự nhận tiếp. Đã thử với ClickHouse chết trên một bản cài nhỏ. Log tới nhanh hơn hay dòng dài hơn mức khai thì ngừng nhận sớm hơn 72 giờ, và nguồn không có đệm (syslog) thì mất phần chưa gửi được. Còn một chỗ hở hẹp, khi tiến trình khởi động lại đúng lúc hàng đợi đang ứ (LLD 05 mục 3.6).

| Có ngay | Việc |
|---|---|
| `loggen` | Sinh log sshd, nginx, Sysmon, firewall, kèm chín kịch bản tấn công và tệp đáp án; gửi qua syslog TLS hay HTTP, gửi lại đúng lô khi cửa bận |
| Đường ống Kafka | Syslog TLS (mTLS) → Kafka → chuẩn hoá → ClickHouse; ghi lại sau khi chết không nhân đôi khối ghi; dòng quá 256 KiB bị cắt, sự kiện trong kho mang cờ và cỡ gốc |
| Cửa HTTP | `POST /ingest` với token, lô theo dòng hay mảng JSON, thân thường hay nén gzip (tối đa 4 MiB sau giải nén): trả 200 khi mọi bản ghi đã bền trong Kafka. Thử cho Kafka đứng 60 giây: không có 200 nào, yêu cầu nhận 503, gửi lại thì đủ sự kiện. Cùng cổng nhận theo Splunk HEC (`/services/collector`, `/event`, `/raw`, `/health`): thử qua HTTPS với Kafka thật, cắt đường tới Kafka giữa lô thì mọi sự kiện đã được 200 vẫn đủ; `host`, `sourcetype` của bên gửi chỉ để đọc, không đổi được nguồn. **HEC chưa thử với Vector, Fluent Bit hay công cụ Splunk thật.** Cũng cổng đó nhận OTLP/HTTP log (`POST /v1/logs`, protobuf hay JSON), cùng bài cắt đường tới Kafka; **chưa thử với OpenTelemetry Collector thật.** Khai chứng chỉ thì chạy TLS; không khai thì chỉ nghe trên chính máy đó |
| Mẫu cho bốn collector | Tệp cấu hình cho rsyslog, Vector, Fluent Bit và OpenTelemetry Collector ở [`deploy/collectors/`](deploy/collectors/README.md), hiện cả ở trang nguồn. Đã thử với bản thật trên một máy: đường tới Kafka bị cắt 5 phút rồi nối lại, không mất dòng nào; dòng trùng thì có |
| Nguồn và danh tính | `siemctl` tạo nguồn, cấp và thu hồi token, chứng chỉ khi đang chạy (ba tiến trình `ingest` từ chối token đã thu hồi trong 10 giây); chặn khẩn được cả khi PostgreSQL dừng |
| Parser `sshd`, `syslog` | Dòng log thành sự kiện OCSF, kể cả dòng Vector hay Fluent Bit bọc trong JSON (thử bằng thân dựng theo dạng của chúng, chưa chạy với chính chúng). Giờ sai quá +15 phút hay −365 ngày thì dùng lúc nhận và gắn cờ |
| Truy vấn | `POST /v1/searches` và `siemctl query`, bằng khoá API: chạy nền, mỗi câu một dòng kiểm toán có nguyên câu, người chỉ xem vài nguồn thì câu chỉ đọc được nguồn đó; lọc theo trường (so bằng, thứ tự, `IN`, `web*`, dải CIDR, regex RE2, `CONTAINS`, `STARTSWITH`, `ENDSWITH`, `ioc=`, `unmapped.<khoá>`), tìm từ trong log gốc, `earliest=`/`latest=` trong câu, `stats count` theo nhóm, `where` sau `stats`; `eval` và 31 hàm, gọi được cả trong `where` (danh sách ở trang `/help/query`; `hour`, `strftime` tính theo múi giờ của bản cài); `table`, `fields`, `rename`, `rex`, `sort`, `head`, `tail`, `dedup`; `stats` với `dc`, `sum`, `avg`, `min`, `max`, `first`, `last`, `values`, `p50`, `p95`, `p99` (đếm khác nhau và phân vị tính đúng, không ước lượng), `top`, `rare`, `bin`, `timechart`, `chart` (luật chưa dùng được `eval`, hàm giờ, các lệnh này hay phép gộp ngoài `count`). Phần lớn phép so, tìm từ (dùng chỉ mục chữ) và `sort` trên cột của kho chạy trong ClickHouse, đọc từng đợt; `stats`, `top`, `rare`, `timechart`, `chart` trên cột của kho cũng gom ở đó (một test sinh 10.000 câu ngẫu nhiên so hai đường cho cùng kết quả). Còn lại (`eval` và hàm, `values`, `unmapped.*`, `rex`, `tail`, câu gom sau `sort`, `head`, `dedup`, hay có bộ lọc kho chỉ trả lời gần đúng) tính bằng Go, nên chạm trần 1 triệu dòng thì câu gom báo lỗi chứ không ra số thiếu; kết quả lưu theo trang, chạm trần thì có cờ, giữ 24 giờ; đọc bằng tài khoản kho riêng chỉ `SELECT`; log không điều khiển được terminal; REST báo tiến độ (SSE), huỷ được thì ClickHouse dừng thật, lưu được câu hay dùng; bản `api` mất đường tới PostgreSQL giữa chừng thì câu chạy lại ở bản khác (thử bằng cách cắt mạng trong test, chưa giết tiến trình thật); trang `/search` trên web đặt, huỷ, lật trang và lưu câu được cả khi trình duyệt tắt JavaScript; bấm giờ một dòng kết quả mở trang sự kiện (log gốc cạnh các trường đã chuẩn hoá, bấm một giá trị để điền sẵn câu lọc), và nút "Xem sự kiện" trên cảnh báo tìm lại những log đã làm luật kêu (một bài test cho Chrome thật đi hết đường đó) |
| Kho cảnh báo | PostgreSQL: ghi lại cùng cửa sổ không sinh cảnh báo thứ hai, số đếm chỉ tăng; `GET /v1/alerts` lọc theo trạng thái, phân trang bằng con trỏ; xem một cảnh báo thấy lý do nó kêu; nhận và đóng, đóng lại y hệt vẫn 200; mỗi script một khoá API mang tên chủ, có hạn, thu hồi được, khoá người chủ thì khoá ngừng ngay; mặc định chỉ nghe trên chính máy |
| Web từ máy khác | `setup.sh --name may-siem --ip 192.168.1.10` mở web và REST qua TLS bằng CA riêng của bản cài; CA đó chỉ ký được cho các tên và địa chỉ đã khai. `renew-ca.sh` làm CA mới bằng một lệnh. Đã thử trên container thật ngày 29/12/2026: bản cài kiểu cũ lên bản mới rồi thay CA trong lúc Vector gửi 1.737 dòng đánh số (đọc một tệp thay journald), kho đủ 1.737, không trùng; đăng nhập qua `https`, cookie `__Host-`, `Host` lạ nhận 421. **Mới thử từ chính máy đó**, chưa mở từ máy hay điện thoại khác. [Cách cài CA](docs/van-hanh/cai-ca.md) |
| Đổi và canh chứng chỉ | Ba cổng TLS đọc lại tệp chứng chỉ khi đang chạy; tệp hỏng hay mới chép một nửa thì giữ bản cũ. Còn dưới 21 ngày, hay tệp mới không nạp được quá 5 phút, thì mở sự cố, và trang sức khoẻ ghi hạn của từng cổng. Đã thử trên container thật ngày 29/12/2026: cấp lại bằng `setup.sh`, cả ba cổng đổi sau 14 giây, không container nào khởi động lại. Kết nối syslog TLS đang mở không bị cắt mới thử bằng bài test của Go; hai tin cảnh báo mới thử với máy nhận giả. [Cách cấp lại](docs/van-hanh/cai-ca.md#6-cấp-lại-chứng-chỉ-máy-chủ) |
| Hạn giữ log | `siemctl retention show` đặt số ngày đã khai cạnh hạn thật của log mới nhất trong kho; `retention set` đổi nó, rút ngắn thì phải gõ lại số ngày. `normalizer` đang chạy nhận hạn mới trong 10 giây, log cũ giữ hạn cũ. `jobs` tự so khai với thật mỗi ngày; `show` in từng dòng `LỆCH` |
| Đối soát | Mỗi 5 phút `jobs` đếm lại mọi sự kiện đã nhận trong 6 ngày gần nhất và so với kho; thiếu thì đọc lại từ Kafka ngay trong lượt đó. `siemctl reconcile status` nói còn thiếu bao nhiêu, ở dải nào, và bao nhiêu vắng mặt có lý do: kho từ chối, đã quá hạn giữ, Kafka không có bản ghi. Phần chưa kiểm mà kho không có và Kafka cũng đã xoá thì được nói là mất hẳn, và là sự cố tới khi gõ `reconcile ack`; phần đã kiểm rồi mới mất ở cả hai nơi thì chưa thấy được. `reconcile run` làm ngay. Đã thử xoá tay một khối, giết `jobs` ở bốn bước của lượt bù (kho về đủ, cảnh báo không ra lần hai), và xoá cùng một đoạn ở cả kho lẫn Kafka |
| Hàng đợi có trần | `/metrics` của `ingest` và `normalizer` cho biết hàng đợi Kafka đầy bao nhiêu phần trăm, còn bao lâu thì phải dừng nếu cứ tăng như giờ qua, và ổ của Kafka còn bao nhiêu chỗ. Gần đầy thì hai bên ghi tự dừng, `/readyz` vẫn 200 và nói vì sao. Kafka không trả lời câu hỏi đo thì con số tăng theo phần tự ghi, và vẫn dừng đúng lúc |
| Kho đối tượng cho bản lưu | Khai một bucket S3 thì `siemctl archive status` nói nó dùng được không; bucket không giữ phiên bản, không có khoá chống xoá, hay hạn khoá dưới 365 ngày bị từ chối kèm lý do. Thử trên SeaweedFS của lab: đè, xoá, xoá đúng phiên bản, rút hạn bằng khoá của `jobs` thì bản gốc vẫn tải về được. Thử trên Backblaze B2 thật ngày 26/12/2026: cùng kết quả; bản cài hằng ngày gửi ra đó từ cùng ngày. Đặt trần dung lượng được: tệp kế tiếp sẽ quá trần thì ngừng gửi và báo sự cố, thử cả khi lần gửi nào cũng đứt giữa chừng |
| Bản lưu sự kiện | Mỗi 30 phút, hay thưa hơn nếu khai, `jobs` xuất phần đã đối soát ra Parquet, mã hoá trên máy bằng khoá công khai rồi mới gửi đi, tải về băm lại, và để lại một bản kê có băm. Dải còn thiếu sự kiện mà không rõ lý do thì không xuất. Đã thử trên SeaweedFS: tải về, giải mã, nạp vào kho trống thì khớp từng cột; mở được chỉ bằng `age` và `clickhouse local`. Giết `jobs` ở từng bước của việc xuất, hay đưa PostgreSQL về lúc trước, thì các tệp vẫn nối nhau, không hở không chồng. Mỗi ngày soát lại: ai cầm khoá của `jobs` đè, ẩn một tệp hay bản kê thì có sự cố gấp, và bản gốc vẫn tải về được; `siemctl archive ack` xác nhận đã xem, và lần phá sau lại mở sự cố mới (thử trên SeaweedFS); `siemctl archive verify` tải về băm lại. `siemctl archive status` nói đã xuất tới giờ nào, trễ bao lâu |
| Kiểu một máy | Hai lệnh dựng Kafka, ClickHouse, PostgreSQL và siem-go bằng Docker trên một máy, mọi cổng chỉ ở 127.0.0.1 (trừ web khi mở cho máy khác), mật khẩu sinh ngẫu nhiên. Đã thử: `down` rồi `up` dữ liệu còn; giết cả bốn container cùng lúc rồi bật lại, kho đủ mọi sự kiện đã nhận 200. Cắt điện trong máy ảo giữa lúc nhận log, 40 vòng, 220.313 dòng đã trả 200: không mất dòng nào, 251 dòng nằm trong kho hai lần, lên lại trong 21 tới 62 giây. Chưa khai chỗ lưu ngoài máy thì hỏng đĩa hay mất máy là mất dữ liệu |
| Nâng cấp một bản cài | `siemctl upgrade` dump PostgreSQL, tạo bảng khi bản cũ còn chạy, đổi container rồi gửi một sự kiện thử; hỏng thì bản cũ chạy lại. `siemctl install -adopt` nhận quản một bản cài bằng script mà giữ dữ liệu. Đã thử trên bản cài vứt đi, kể cả với một image cố ý hỏng; chưa thử trên bản đang giữ log thật: [cách làm](docs/van-hanh/tiep-quan.md) |
| Bản thử và việc cần làm | `siemctl install -demo` dựng một bản riêng (thư mục, dự án, cổng, dải mạng) có `loggen` gửi log giả, và không đè được bản thật hay ngược lại. Trang `/todo` và `GET /v1/todo` kể việc còn thiếu: nơi chép sao lưu ra ngoài máy, nguồn đầu tiên, danh sách IP xấu, luật chưa sinh cảnh báo; thiếu nơi chép thì `/health` còn nhắc và không tắt được. Đã cài thật một bản thử (máy không đủ đĩa trống nên bước đo đĩa được giả); chưa nâng cấp thật một bản thử, chưa cài thử cạnh một bản thật do `siemctl` dựng |
| Khám bản cài | `siemctl doctor` xem đĩa trước, rồi hỏi thẳng Docker, Kafka, ClickHouse, PostgreSQL, `/readyz`, hạn chứng chỉ, phiên bản và sao lưu; thoát 0, 1 hay 2 theo xanh, vàng, đỏ, mỗi dòng không xanh có việc nên làm. Đã thử trên bản cài vứt đi (dừng hay `docker pause` ClickHouse đều ra đỏ sau 6 giây) và trên lab (thiếu lược đồ, Kafka không tới được, nhóm đọc đứng). Phép treo mà thư viện không chịu thôi mới thử bằng bài test của Go; chưa chạy trên bản đang giữ log thật |
| Bản cài hằng ngày | Journald của chính máy này chảy vào siem-go qua Vector. Đã thử: dừng siem-go 2 phút trong lúc journald vẫn ghi, bật lại thì kho có đủ, không trùng; bản mới có `migrate` hỏng thì bản cũ vẫn chạy; tắt máy rồi bật lại thì tự lên, 7.929 dòng journald quanh lần đó có đủ trong kho. Log vào kho nguyên văn, kể cả câu lệnh `sudo`: chưa có phần che bí mật |
| Sao lưu PostgreSQL | Khai một chỗ ngoài máy thì mỗi đoạn WAL được mã hoá và đẩy đi trong khoảng một phút, `siemctl backup run` làm một bản đầy đủ, `backup status` nói bản gần nhất và WAL có còn chờ không. Đã thử trên container thật với SeaweedFS: quay về giữa hai câu lệnh sau khi xoá nhầm một bảng; kho đối tượng chết đúng 15 phút rồi sống lại thì không mất dòng nào. `siemctl backup kit` in tờ phiếu đủ để dựng lại, và `kit check` chứng minh tờ phiếu đúng bằng cách giải mã thật với khoá gõ từ giấy |
| Khôi phục thử | `siemctl restore verify` dựng lại PostgreSQL và ClickHouse từ bản lưu vào một chỗ tạm, đếm lại từng tệp so với bản kê, nói mất tối đa bao nhiêu phút cuối, rồi xoá chỗ tạm. Bản cài hằng ngày đã dựng lại từ Backblaze một lượt, gõ tay: 435.940 sự kiện trong 1 phút 21 giây. Đã thử trên container thật với SeaweedFS: thiếu một tệp, sai một bit, hở một dải thì hỏng đúng bước và nêu tên tệp; bị giết giữa chừng thì lượt sau tự dọn; bản đang chạy không đổi gì. Chưa có lượt nào do hẹn giờ tự chạy, và chưa có lệnh khôi phục đè lên bản cài đang chạy |
| Sự cố của chính siem-go | `siemctl issues` nói đang hỏng gì, từ bao giờ, nhẹ hay gấp: bản lưu trễ hay đầy, sao lưu cũ, WAL kẹt, log mất hẳn, đối soát đứng mốc, hạn giữ lệch, việc nền không chạy, nhận log hỏng, log vào kho trễ, hàng đợi hay đĩa sắp đầy, luật chạy trễ hay bị ngắt, nguồn ngừng gửi. Tắt máy qua đêm rồi bật lại thì không báo nhầm. Hết thì tự đóng; việc canh đã dừng thì lệnh nói "chưa biết" và thoát lỗi. Khai kênh thì mỗi sự cố có một thư, và kho chết thì chỉ một thư về kho, không phải thêm một thư cho mỗi luật và mỗi việc trễ vì nó. Cả 29 loại sự cố đã được làm kêu trên các bản cài thử, mỗi loại có thư thật (`make alarm-drill`, 27/12/2026); vài loại phải giả mốc thời gian hay ghi thẳng trạng thái. [Bảng báo động](docs/van-hanh/bao-dong.md) nói mỗi cái nghĩa là gì, làm gì tiếp, và loại nào được giả |
| Thử cả đường đi | `siemctl smoke` gửi một dòng log rồi đi theo nó qua bảy chặng: cửa nhận, Kafka, chuẩn hoá, kho, truy vấn, luật, tin báo. Hỏng ở đâu thì nói đúng chỗ đó và thoát mã 1. Trên lab, cả bảy chặng xong trong 40 giây. Lệnh tự đóng cảnh báo thử của nó |
| Gửi ra ngoài | `siemctl notify add` khai một hộp thư; mật khẩu, token và cả địa chỉ webhook nằm trong PostgreSQL ở dạng đã khoá bằng khoá của bản cài, và chỉ mở được cho đúng máy chủ đã khai. Tiến trình chết giữa lúc gửi thì tin được gửi lại, cùng mã. Có bốn loại kênh: email, Telegram, Slack, webhook. Kênh hỏng hay bị tắt thì kênh khác nhận thay cả phần còn nợ; quá 20 tin chờ thì gom thành một. Email (qua Gmail) và Telegram đã gửi tin thật trên bản cài hằng ngày; **Slack và webhook mới thử với máy chủ giả**. Cảnh báo mới của luật cũng để lại tin, từ mức mà kênh chọn. Khai thêm một mục canh ở Healthchecks.io thì `jobs` gửi nhịp mỗi phút; đã thử trên bản cài hằng ngày: tắt hẳn siem-go thì bên ngoài báo sau 3 phút 35 giây. Lệnh tạm dừng chuông đã thử với tài khoản thật, **chưa thử lúc máy tắt hay ngủ thật** |
| Nguồn im lặng | Nguồn ngừng gửi quá ngưỡng của nó, mặc định 8 phút, thì có sự cố; gửi lại thì tự đóng. Đã thử: mở sau 8 phút 41 giây, đóng sau 1 phút. Kho trễ, máy tắt hay cửa nhận đang từ chối log không bị tính là nguồn im. `siemctl source health` cho thấy từng nguồn im lâu nhất bao lâu, gửi bao nhiêu log hỏng, bao nhiêu dòng đọc được mà chưa có lớp OCSF, và gợi ý ngưỡng |
| Sự kiện thử | Mỗi 10 giây `jobs` gửi một dòng log vào chính cửa nhận của bản cài, bằng token riêng, rồi tìm lại nó trong kho. Đã thử: Kafka treo thì sau 77 giây có sự cố; hỏng lẻ một lần thì không. `siemctl smoke status` nói bao nhiêu phần được nhận và bao nhiêu phần tìm thấy trong 60 giây, trong 28 ngày, **không gồm lúc máy tắt** |
| Tệp luật | Một luật một tệp YAML; `siemctl rule validate` nói tệp nào, dòng nào, khoá nào sai, không cần kho nào đang chạy. Đi kèm một luật dò mật khẩu SSH |
| Chạy luật theo lịch | `jobs` nhận quyền từng luật trong PostgreSQL, gia hạn, dời mốc; `siemctl rule status` cho thấy mốc. Hai bản cùng chạy thì mỗi luật một chủ. Mỗi lần chạy tính lại những cửa sổ có sự kiện mới tới, kể cả sự kiện muộn 25 giờ, rồi ghi cảnh báo và mốc trong một giao dịch. Trên lab, một đợt dò mật khẩu gửi qua HTTP thành một cảnh báo sau khoảng một phút. Tắt lâu rồi bật lại thì bù theo khúc 1 giờ mà cảnh báo của hiện tại vẫn ra trước; phần trễ quá 72 giờ và cửa sổ quá trần thành khoảng hở ghi rõ. Luật quá hạn 3 lần liền bị ngắt tới khi tăng số bản; luật làm lần chạy panic hay chết thì bị lùi dần, luật khác vẫn chạy |
| Tên cố định | Khoá `instance` (biến `SIEM_INSTANCE`): `normalizer`, `event-sink` bị `kill -9` rồi bật lại đọc tiếp dưới 10 giây thay vì 45, `jobs` nhận lại ngay luật mình đang giữ. Cái mất: tắt hẳn một bản thì phần việc Kafka của nó chờ 45 giây mới sang bản khác; hai tiến trình cùng tên thì bản vào trước thoát và nói tên trùng. Không đặt thì như trước |
| Lab, CI | Compose với Kafka 3 broker, linter, kiểm lỗ hổng, kiểm sơ đồ |

Chưa thử: gửi từ một máy khác. Chưa có: luật tức thời, kho luật, tìm toàn văn, dashboard, GeoIP, danh sách IP xấu, nhân bản kho.

Điểm mù đã biết của luật theo lịch: một đợt tấn công vắt qua ranh giới hai cửa sổ (5 phút ở luật đi kèm) có thể thành hai cảnh báo, hoặc không có cảnh báo nào ([TD-15](docs/no-ky-thuat.md), trả ở giai đoạn 3).

## Hình dạng

```text
nguồn log ─▶ cân bằng tải ─▶ ingest ×3 ─▶ Kafka ×3 ─▶ 200 cho người gửi
                                            │
                 ┌──────────────────────────┼───────────────────────┐
                 ▼                          ▼                       ▼
          normalizer ×2+             event-sink ×2+            matcher ×2
         (thành OCSF, ghi lại Kafka)        │              (luật tức thời)
                                            ▼                       │
    kho đối tượng ◀── Parquet ── ClickHouse ×2 ◀── jobs ×2 ◀────────┘
                                                  (luật theo lịch)
                                                       │
              người trực ◀── api, web ×2 ◀── PostgreSQL ×3
```

Bảy giai đoạn tới bản 1.0 và một giai đoạn sau đó, ở [docs/plan.md](docs/plan.md); khối việc, bài thử để thoát và câu được phép nói của từng giai đoạn ở [docs/ke-hoach/](docs/ke-hoach/README.md).

## Đọc gì trước

| Muốn biết | Đọc |
|---|---|
| Nó gồm những gì, một sự kiện đi đường nào | [docs/kien-truc.md](docs/kien-truc.md) |
| Đang làm gì, tiếp theo là gì | [docs/plan.md](docs/plan.md) |
| Nếu một phần chết thì sao | [docs/kien-truc.md mục 5](docs/kien-truc.md#5-khi-một-phần-chết) |
| Vì sao chọn như vậy | [docs/adr/](docs/adr/README.md) |
| Học Go qua mã của dự án | [docs/bai-hoc/](docs/bai-hoc/README.md) |
| Từ này nghĩa là gì | [GLOSSARY.md](GLOSSARY.md) |

## Chạy thử

Cần Go 1.27 và Docker 28 trở lên.

```sh
make            # xem các lệnh
make loggen     # sinh log mẫu 10 giây ra màn hình
make check      # mọi bước kiểm mà CI chạy
make lab-up     # dựng lab (chỉ nghe trên 127.0.0.1), áp lược đồ và tạo topic Kafka
make run        # chạy siem-go với lab: https POST /ingest ở 127.0.0.1:8444, syslog TLS ở 6514
make e2e        # bốn bài qua HTTP và REST, cắt đường tới từng kho, và quét đầu ra (cần make lab-up, vài phút)
make chaos      # giết tiến trình ở điểm ngẫu nhiên, chạy lại được: make chaos POINTS=20 SEED=7
make collectors-test   # bốn collector thật gửi qua tệp mẫu, Kafka bị cắt 5 phút (cần Docker và lab, khoảng 8 phút)

go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl

# gửi một đợt dò mật khẩu tới siem-go đang chạy (tệp token: xem `siemctl token create`)
go run ./cmd/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
  -token-file /tmp/bastion.token -scenario-once ssh-bruteforce

# hỏi qua REST của siem-go đang chạy, bằng khoá API (`siemctl apikey create … -perm events.search`);
# -from nhận giờ RFC 3339 hay khoảng lùi như -15m, -2h; câu tự ghi earliest= thì không cần -from
export SIEM_API_KEY=sgk_…
go run ./cmd/siemctl query -from -15m 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
```

Chạy như một bản cài thật trên một máy, không cần lab. Ba kho và siem-go nằm trong Docker, mọi cổng chỉ ở 127.0.0.1, mật khẩu sinh ngẫu nhiên (mở web cho máy khác thì thêm `--name`, `--ip`: [cách làm](docs/van-hanh/cai-ca.md)):

```sh
deploy/single/setup.sh $HOME/siem-go-single              # sinh cấu hình, mật khẩu, chứng chỉ; chạy lại không ghi đè
make single-up SINGLE_DIR=$HOME/siem-go-single           # dựng image rồi chạy; in lệnh tạo nguồn đầu tiên
deploy/single/compose.sh $HOME/siem-go-single run --rm siemctl source list
make single-down SINGLE_DIR=$HOME/siem-go-single         # dừng, dữ liệu còn nguyên
```

Để nó nhận log thật của máy mỗi ngày, tự lên cùng máy (Linux có systemd):

```sh
sudo install -d -o "$USER" -g "$USER" /etc/siem-go
make single-setup                                        # cấu hình, mật khẩu, unit systemd
make single-upgrade                                      # đưa lên lần đầu, và mỗi lần có bản mới
sudo systemctl enable --now /etc/siem-go/siem-go.service
# tìm kiếm đi qua REST bằng khoá API của một người dùng
/etc/siem-go/siemctl user create <tên> -role analyst
/etc/siem-go/siemctl apikey create script -user <tên> -perm events.search -expires-in 30d
SIEM_API_KEY=sgk_… /etc/siem-go/siemctl query -from -1h '* | stats count by source_id'
```

Bản cài dựng bằng script chuyển sang cho `siemctl` quản, và từ đó nâng cấp bằng `siemctl upgrade`, theo [tiep-quan.md](docs/van-hanh/tiep-quan.md). Diễn tập trên bản chép trước khi đụng bản thật.

Để bản lưu và bản sao lưu rời khỏi máy, khai một kho S3 có khoá chống xoá. Đã thử trọn đường này với SeaweedFS, chưa với nhà cho thuê nào:

```sh
deploy/single/storage.sh /etc/siem-go                    # hỏi hai bucket và ba khoá, sinh khoá mã hoá, in các bước còn lại
```

Dòng log vào kho nguyên văn. Mật khẩu gõ thẳng trên một dòng lệnh `sudo` sẽ nằm trong kho 90 ngày, tới khi giai đoạn 3 có phần che.

Mới dùng Docker thì xem [bài học Docker](docs/docker-mini-siem.md).

## Đóng góp

Dự án có một người làm. Quy ước ở [CLAUDE.md](CLAUDE.md) và [docs/quy-trinh-ky-thuat.md](docs/quy-trinh-ky-thuat.md). Báo lỗ hổng theo [SECURITY.md](SECURITY.md).

## Giấy phép

MIT ([LICENSE](LICENSE)).
