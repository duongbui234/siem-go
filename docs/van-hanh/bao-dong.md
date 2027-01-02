# Báo động của siem-go

siem-go tự canh chính nó. Bảng này nói mỗi sự cố nghĩa là gì, làm gì tiếp, và làm sao cho nó kêu thử trên lab. `siemctl issues` in những gì đang mở; `siemctl issues -all` thêm phần đã đóng trong bảy ngày.

Bảng khớp với mã nhờ `TestAlarms_EveryOneCanFire`: thêm một báo động mà quên dòng ở đây, quên bài thử, hay quên kịch bản diễn tập, thì bài đó đỏ. `make alarm-drill` làm cả bảng kêu trong một lượt, trên lab và trên các bản cài tạm. Cột "Cho kêu thử" là cách làm tay cho một dòng; đừng làm trên bản cài đang dùng.

- **Gấp** là đang mất gì đó, hay sắp mất trong ngày. **Nhẹ** là cần xem trong tuần. Nhẹ thành gấp thì có thêm một tin; đã gấp thì giữ gấp tới khi hết.
- Hết thì tự đóng, không có tin nào. Còn mở sau 24 giờ thì nhắc một lần.
- "Bao lâu" chỉ tính lúc siem-go chạy. Tắt máy qua đêm không sinh báo động nào.
- Khoá kết thúc bằng `:` hay `-` là có tên đi sau, ví dụ `source-silent:bastion`. Riêng nguồn im (`source-silent:`) và luật (`rule-late:`, `rule-disabled:`, `rule-matcher:`, `rule-uncovered:`, `rule-gap:`) thì từ bốn cái cùng loại gom thành một, `…:many`.
- **Một nguyên nhân, một tin.** ClickHouse chết thì chỉ `store-late` thành tin. Mốc đối soát đứng (`reconcile-late`) cũng không thành tin khi `reconcile-stuck` hay `job-late:reconcile` đã nói vì sao, và khi nó mở thì `archive-late` đi theo. Luật trễ và việc nền trễ vì nó vẫn hiện ở `siemctl issues`, và chỉ thành tin khi còn mở 10 phút sau khi kho đã sống lại (`search-late` là 45 phút, vì nó tính trên nửa giờ gần nhất). Chúng luôn đợi 6 phút trước khi được nói, để nguyên nhân kịp lộ ra. `search-late` và `queue-unmeasured` cũng là loại đi sau một nguyên nhân (`store-late`, `ingest-failing`), nên cũng đợi 6 phút: tin của chúng tới khoảng 11 phút sau khi hỏng. `reconcile-late` và `archive-late` cũng đợi 6 phút như vậy.

## Log có vào không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `ingest-failing` | Gấp | Cửa nhận đang từ chối sự kiện thử, nên cũng đang từ chối nguồn thật | Log của `ingest`; Kafka có sống không | Dừng hai trong ba broker Kafka, chờ hai phút |
| `search-late` | Gấp | Log nhận được mà 60 giây sau chưa tìm thấy | `store-late` có mở không; log của `event-sink` | Trỏ riêng `event-sink` vào một database khác đã migrate (`SIEM_CLICKHOUSE_DATABASE`), chờ mười một phút: hàng đợi vẫn vơi mà tìm không thấy. Dừng `event-sink` thì tin là `store-late` |
| `store-late` | Gấp | Log nhận từ hơn 5 phút trước vẫn nằm trong Kafka | ClickHouse có sống không; log của `normalizer`, `event-sink` | Dừng ClickHouse, chờ sáu phút |
| `queue-filling:` | Nhẹ từ 50% hay đầy trong 6 giờ; gấp từ 80% hay đã phải ngừng | Kafka sắp hết chỗ cho phần chưa đọc; ở 90% siem-go ngừng nhận | Như `store-late`. Kho sống lại thì tự vơi | Không chạy `normalizer`; khi siem-go đã chạy, hạ `retention.bytes` của `ingest.raw` (hạ trước thì siem-go không chịu khởi động), rồi gửi log |
| `queue-unmeasured` | Gấp | Năm phút không đo được hàng đợi | Kafka có trả lời không; tài khoản có quyền Describe không | Mới chỉ bài diễn tập làm được: cắt đường riêng từ `jobs` tới Kafka. Dừng cả ba broker thì tin là `ingest-failing` |
| `source-silent:` | Nhẹ | Một nguồn ngừng gửi quá ngưỡng của nó | Máy đó có sống không; bộ chuyển log có chạy không. Nguồn vốn thưa log thì `siemctl source health` gợi ý ngưỡng. Cửa nhận vừa hỏng thì siem-go đợi nó thông lại 5 phút rồi mới đổ cho nguồn | Dừng `loggen`, chờ chín phút |
| `format-drift:` | Nhẹ | Một nguồn đổi định dạng log: trong giờ vừa qua, so với bảy ngày trước, một trường cốt lõi mà parser khai đã mất, hay dòng không hiểu, dòng mang khoá lạ tăng vọt. Log vẫn vào kho, nhưng luật đọc trường đã mất thì câm | Câu báo nêu trường mất cùng luật và trang đang đọc nó. Xem vài dòng mới (`siemctl search`), sửa parser (`siemctl parser update`). Định dạng mới là đúng thì `siemctl source accept-format <nguồn>` | Đổi dạng dòng của một nguồn đã gửi đều hơn một giờ. Trên lab chưa có lịch sử thì chạy kịch bản `doi-dinh-dang` |
| `source-clock:` | Nhẹ | Trong giờ vừa qua, ít nhất 80% dòng của nguồn mang giờ lệch giờ nhận từ 30 phút trở lên, nên sự kiện rơi ra ngoài cửa sổ của luật | Kiểm múi giờ đã khai của nguồn (`siemctl source update <nguồn> -tz <Vùng/Thành_phố>`) và đồng hồ máy gửi. Máy gửi bù một đợt dài hơn một giờ cũng làm nó kêu; hết đợt thì tự đóng | Gửi log có giờ chậm một tiếng (kịch bản `doi-dinh-dang`) |
| `raw-dlq` | Gấp, tự đóng sau 24 giờ | Có dòng log vào `ingest.raw.dlq` thay vì vào kho: parser panic, hay bản ghi không đọc được. Dòng đó không tìm được và không luật nào thấy | Log của `normalizer` nói lý do. Do một parser người dùng thì sửa bằng `siemctl parser update`. Dòng gốc còn nguyên trong topic tới hết hạn giữ của nó | Mới chỉ bài diễn tập làm được: ghi một bản ghi rác vào `ingest.raw` |
| `parser:` | Gấp | Một parser đã thêm không biên dịch được với bản siem-go đang chạy. `normalizer` giữ bản biên dịch được gần nhất, không có thì dòng của nó vào kho dạng Base Event | Câu báo nói dòng nào sai. `siemctl parser show <tên>`, sửa, rồi `siemctl parser update` | Mới chỉ bài diễn tập làm được: ghi một tệp hỏng vào PostgreSQL |
| `udp-loss:` | Gấp | Một bản ingest mất từ 0,1% số gói syslog UDP đã tới socket trong 5 phút, ở tải từ 1.000 gói mỗi giây. Gói mất không gửi lại được | Câu báo tách hai số. "Nhân bỏ": bộ đệm nhận đầy, xem cảnh báo `udp receive buffer` lúc khởi động và nới `net.core.rmem_max`, hay máy quá bận. "Không vào được hàng đợi": Kafka chậm hay đầy, xem như `queue-filling:`. Gói mất trên mạng trước khi tới máy không đếm được. Cần không mất thì chuyển thiết bị sang syslog TCP hay TLS | Mở `ingest.syslog_udp_addr`, khai địa chỉ máy gửi, hạ `ingest.queue_bytes` còn 4096, rồi gửi khoảng 2.000 gói mỗi giây trong bảy phút (kịch bản `mat-goi-udp`) |
| `quota:` | Nhẹ; gấp khi có gói syslog UDP đã bị bỏ | Một nguồn gửi quá hạn mức byte mỗi giây của nó trong 10 phút vừa qua. Gửi HTTP thì nhận 429 kèm `Retry-After`. Các nguồn khác không bị ảnh hưởng. Hết chạm 10 phút thì tự đóng; hai đợt cách nhau ngắn hơn là một sự cố | Lượng log đó bình thường thì nâng hạn mức: `siemctl source limit <nguồn> <byte mỗi giây>`, hay ô "Hạn mức" ở trang nguồn; có hiệu lực trong 10 giây. Không bình thường thì xem máy đó đang ghi gì, hay token có bị lộ không. Bộ gửi có hàng đợi đầy thì tự nó bỏ log: xem log của bộ gửi | `siemctl source limit <nguồn> 100000`, rồi gửi liền vài lô 2 MB (kịch bản `qua-han-muc`) |

## Kho có đủ không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `reconcile-stuck` | Gấp | Kho thiếu sự kiện đã nhận, và đọc bù từ Kafka không lấy lại được | `siemctl reconcile status`; log của `jobs` | Tạo row policy che bảng `events` khỏi tài khoản `siem_reader`: đọc bù ghi xong mà vẫn không thấy |
| `reconcile-late` | Nhẹ khi mốc đối soát đứng quá 1 giờ, gấp quá 24 giờ | Đối soát vẫn chạy mà một partition không được kiểm tới nơi, nên chưa chắc kho đủ, và bản lưu cũng dừng ở mốc đó | `siemctl reconcile status`; log của `jobs`. Kho thiếu hay đối soát không chạy thì tin là `reconcile-stuck` hay `job-late:reconcile` | Mới chỉ bài diễn tập làm được: ghi một mốc cũ vào PostgreSQL |
| `reconcile-lost` | Gấp, đứng yên tới khi có người xác nhận | Sự kiện đã trả 200 mà không còn ở đâu nữa | Xem dải nào, lúc nào; ghi lại vì sao; rồi `siemctl reconcile ack` | Trên lab: xoá sự kiện khỏi kho và bản ghi khỏi `events.norm`, rồi `siemctl reconcile run -partition … -mark-lost` trên dải đó |
| `reconcile-excused-` | Gấp | Một partition có quá nhiều chỗ thiếu có lý do, nên chỉ phần mới được kiểm | Vì sao nhiều bản ghi vào topic lỗi đến vậy | Chỉ có trong bài thử |
| `retention-ttl` | Gấp | Bảng sự kiện không còn xoá log theo hạn đã khai | Ai vừa sửa bảng? `siemctl retention show` | Đổi tay TTL của bảng `events` |
| `retention-class-` | Gấp | Log mới nhất của một lớp mang hạn khác số đã khai | `siemctl retention show`; `normalizer` có đang chạy bằng bản chụp cũ không | Sửa tay hạn trong PostgreSQL, bỏ qua `siemctl` |
| `disk-low` | Nhẹ khi dự báo đầy trong 7 ngày; gấp khi còn dưới 15 GB | Ổ của ClickHouse hay Kafka sắp hết. Dưới 5 GB thì siem-go ngừng nhận log | Dọn ổ, hay giữ log ngắn lại: `siemctl retention set` | Chạy `jobs` với một ClickHouse có ổ dưới 15 GB (ổ trong RAM là đủ) |

## Luật có chạy không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `rule-late:` | Nhẹ sau 5 phút, gấp sau 1 giờ | Luật chưa xét tới bây giờ, nên chuyện vừa xảy ra chưa thành cảnh báo | `siemctl rule status`; kho có chậm không | Mới chỉ bài diễn tập làm được: cắt đường riêng từ `jobs` tới ClickHouse lúc không có log nào đang tới. Dừng cả ClickHouse thì tin là `store-late` |
| `rule-disabled:` | Gấp | Luật bị ngắt vì ba lần hết giờ hay hết bộ nhớ, và không tự chạy lại | Viết câu truy vấn nhẹ hơn, tăng `version` | Một luật thử quét cả kho |
| `rule-matcher:` | Gấp | `matcher` đã ngắt riêng một luật tức thời vì nó làm chương trình panic hay tốn quá hạn mức CPU; sự kiện không được luật đó xét. Tự thử lại sau 5 phút, 30 phút, rồi 6 giờ một lần | Sửa luật rồi tăng `version` là chạy lại ngay; `siemctl rule status` và log của `matcher` nói vì sao | Mới chỉ bài diễn tập làm được: ghi thẳng bản tin ngắt vào topic `alert` |
| `matcher-stuck` | Gấp | Nhóm đọc của `matcher` đứng 5 phút trong khi còn log chưa khớp: luật tức thời không ra cảnh báo. Log vẫn vào kho | `matcher` có chạy không; log của nó; PostgreSQL và Kafka | Cho `matcher` chạy rồi dừng nó, gửi log, chờ sáu phút |
| `alerts-stuck` | Gấp | `jobs` đứng ở topic `alert` 5 phút: tín hiệu của luật tức thời chưa thành cảnh báo | Log của `jobs` (dòng `apply the alert batch, retrying`); PostgreSQL | Khoá dòng `rule_state` của một luật tức thời bằng một giao dịch quản trị để ngỏ, rồi gửi log khớp luật đó |
| `rule-gap:` | Nhẹ, tự đóng sau 24 giờ | Có quãng mà luật không xét, và sẽ không xét nữa | `siemctl rule status` nói quãng nào và vì sao; cần thì tự truy vấn quãng đó | Tắt máy hơn 72 giờ, hay gửi log có giờ cũ hơn 96 giờ |
| `rule-uncovered:` | Gấp, tự đóng sau 24 giờ | Một luật khớp nhiều hơn một lượt chạy đọc được (hơn 2.000 máy hay người, hay hơn 1 triệu sự kiện trong một cửa sổ), hay một luật tức thời chạm trần tín hiệu mỗi phút, nên có cái khớp mà không thành cảnh báo | Thu hẹp bộ lọc của luật, hay thêm ngoại lệ cho phần vô hại; quãng bị cắt xem ở `siemctl rule status` | Một luật chỉ có bộ lọc rất rộng, rồi gửi log từ hơn 2.000 địa chỉ trong 5 phút |
| `field-seen-full` | Nhẹ | Bảng trường đã thấy của trang độ phủ ATT&CK đã tới 200.000 dòng, nên trường mới không được ghi và trang đó có thể báo thiếu. Nhận log, luật và cảnh báo không bị ảnh hưởng | Nguồn nào vừa đổi định dạng, gửi tên khoá đổi liên tục? Sửa ở nguồn; dòng không thấy lại sau 7 ngày tự bị xoá | Ghi đủ 200.000 dòng vào `siem.field_seen`, rồi gửi log |
| `first-seen-full` | Nhẹ | Bảng "lần đầu thấy" đã quá 100 triệu khoá ở một loại (tên miền, IP đích, băm tệp hay cặp người và IP), nên giá trị mới của loại đó không được ghi; câu tra lần đầu thấy coi sự kiện nhận trong quãng này là "chưa biết". Nhận log và luật khác không bị ảnh hưởng | Câu báo nêu loại. Tìm nguồn gửi giá trị đổi liên tục và sửa ở đó. Dòng cũ tự rơi theo TTL; cần hết đầy ngay thì bỏ cả một năm bằng `ALTER TABLE siem.first_seen DROP PARTITION <năm>` ở ClickHouse, và mất lịch sử của năm đó | Mới chỉ bài diễn tập làm được: ghi số khoá quá trần vào `siem.job_state` (kịch bản `bang-lan-dau-day`) |
| `first-seen-stalled` | Gấp | Việc gom "lần đầu thấy" đứng quá 15 phút: bảng cũ dần, và luật dùng `lookup first_seen_*` chờ nó | Log của `jobs` (việc `first-seen`); ClickHouse có sống không; bảng `siem.first_seen` còn không | Trên bản thử: `DROP TABLE siem.first_seen`, chờ mười sáu phút (kịch bản `lan-dau-thay-dung`) |

## Bản lưu và sao lưu

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `archive-late` | Nhẹ khi quá khoảng cách hai lượt 90 phút; gấp sau 24 giờ | Phần log mới chưa có bản lưu ngoài máy | `siemctl archive status` nói vướng ở đâu. Kho đối tượng không tới được thì tin là `job-late:archive`, không phải khoá này | Xoá khỏi kho phần đã đối soát mà chưa xuất |
| `archive-full` | Gấp | Đã chạm trần `archive.max_bytes`, nên ngừng gửi | Tăng trần, hay chờ tệp cũ hết hạn khoá | Đặt trần nhỏ hơn phần đã dùng |
| `archive-nearly-full` | Nhẹ | Sắp chạm trần đó | Như trên, còn thời gian | Đặt trần sát phần đã dùng |
| `archive-unprotected` | Gấp | Bucket không giữ phiên bản hay không có khoá chống xoá, nên chưa gửi gì | `siemctl archive status` nói thiếu gì | Khai một bucket không có khoá chống xoá |
| `archive-missing` | Gấp | Tệp đã gửi nay không còn trong kho đối tượng | Ai có quyền xoá? `siemctl archive verify -all`. Xem xong thì `siemctl archive ack`, để lần phá sau có tin mới | Xoá đúng phiên bản một tệp, bằng khoá chủ |
| `archive-tampered` | Gấp | Tệp đã gửi bị đè hay bị ẩn; bản gốc vẫn tải về được | Khoá nào đã làm việc đó? Đổi khoá, rồi `siemctl archive ack`, để lần phá sau có tin mới | Ghi đè một tệp bằng khoá của `jobs` |
| `wal-late` | Nhẹ sau 10 phút, gấp sau 1 giờ | WAL của PostgreSQL chưa ra khỏi máy, và đang dồn trên ổ | Mạng; `docker compose logs postgres` | Trên một PostgreSQL tạm có `archive_command` luôn hỏng: `SELECT pg_switch_wal()`, chờ mười một phút |
| `backup-late` | Gấp | 49 giờ chưa có bản sao lưu PostgreSQL nào đạt; mỗi ngày phải có một bản | `journalctl -u siem-go-backup` | Tắt hẹn giờ của sao lưu hai ngày |
| `backup-nearly-full` | Nhẹ | Kho sao lưu PostgreSQL sắp quá `recovery.max_bytes` | siem-go không tự chặn phần này: giảm số bản giữ, hay tăng trần | Đặt trần sát phần đã dùng |
| `restore-verify-late` | Gấp | Hơn tám ngày chưa lần khôi phục thử nào đạt, nên chưa biết bản sao lưu dùng được không | `journalctl -u siem-go-restore-verify`; `siemctl restore verify` | Tắt hẹn giờ của khôi phục thử tám ngày |
| `kit-unchecked` | Nhẹ | Phiếu khôi phục chưa kiểm, đã quá 90 ngày, hay thiếu một mục mới | `siemctl backup kit`, rồi `siemctl backup kit check` | Bản cài mới, chưa gõ `kit check` |

## Đăng nhập

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `emergency-untried:` | Nhẹ | Một tài khoản khẩn cấp đang bật mà 90 ngày chưa ai đăng nhập, nên chưa biết lúc cần nó có vào được không | Lấy bộ đã cất và đăng nhập một lần ở web. Mất bộ đó thì tạo tài khoản khẩn cấp mới rồi `siemctl user disable` cái cũ | Trên lab: ghi lùi `created_at` của một tài khoản khẩn cấp chưa vào lần nào |
| `apikey-idle:` | Nhẹ | Một người đã nối với nhà cung cấp danh tính có khoá API mà còn không quá 7 ngày nữa là tròn 30 ngày không đăng nhập, hay đã quá. Quá 30 ngày thì khoá bị từ chối | Người đó đăng nhập web một lần là khoá chạy tiếp. Họ đã nghỉ thì `siemctl apikey revoke <tên khoá> -user <người>` | Trên lab: ghi lùi `last_login_at` của một người đã nối có khoá |
| `emergency-missing` | Gấp | Đăng nhập qua nhà cung cấp danh tính đang bật mà không có tài khoản khẩn cấp nào đang bật. Lúc này chỉ tài khoản khẩn cấp còn dùng được mật khẩu, nên nhà cung cấp chết là không ai vào được web | `siemctl user create -emergency <tên>` rồi cất bộ được in ra; hay `siemctl user enable` tài khoản khẩn cấp đang khoá. Sự cố tự đóng ở lượt canh sau, trong một giờ | Trên lab: khai mục `oidc` trong cấu hình rồi chạy `jobs` khi chưa có tài khoản khẩn cấp |

Mỗi lần **đăng nhập** bằng tài khoản khẩn cấp còn gửi một tin gấp, "tài khoản khẩn cấp … vừa đăng nhập từ …". Đó không phải sự cố: không có gì mở hay đóng, nên không có dòng trong bảng. Không ai trong nhóm vừa làm việc đó thì coi như tài khoản đã lộ: `siemctl user disable`, rồi `siemctl audit list`.

## Nhật ký kiểm toán

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `audit-rewritten` | Gấp | Dòng đã chép ra bản sao không còn như cũ trong PostgreSQL: bảng bị lùi (khôi phục từ bản sao lưu) hay bị viết lại. Việc chép đã dừng | `siemctl audit verify` nói dòng nào. Chính bạn vừa khôi phục thì khai `siemctl audit restored`. Không ai khôi phục thì coi như PostgreSQL đã bị chiếm: các dòng gốc còn ở bản sao | Trên lab: xoá dòng cuối đã chép, bằng tài khoản quản trị PostgreSQL |
| `audit-chain-broken` | Gấp | Phần nhật ký chưa chép không nối tiếp: có người sửa hay xoá dòng trong PostgreSQL. Việc chép dừng ở dòng đứng trước đó | `siemctl audit verify`. Sự cố còn mở tới khi chuỗi liền lại, nên khôi phục từ bản sao lưu rồi khai | Trên lab: dừng `jobs`, sửa cột `actor` của một dòng chưa chép, rồi chạy lại |
| `audit-copy-late` | Nhẹ | Dòng kiểm toán quá 5 phút chưa chép ra được vì Kafka không nhận, nên bản duy nhất của nó nằm trong PostgreSQL | Kafka có nhận bản ghi vào `events.norm` không; log của `jobs`. Cửa nhận cũng hỏng thì tin chính là `ingest-failing` | Trên lab: hạ `max.message.bytes` của `events.norm` còn 100, làm một thao tác quản trị, chờ mười một phút, rồi bỏ cấu hình đó. Nâng `min.insync.replicas` quá số bản sao thì không được: Kafka hạ nó về đúng số bản sao |

Ai đó khai khôi phục bằng `siemctl audit restored` (hay viết thẳng lời khai vào bảng) thì mọi kênh nhận một tin gấp. Đó cũng không phải sự cố, nên không có dòng trong bảng. Không ai trong nhóm vừa khôi phục PostgreSQL thì coi như nó đã bị chiếm.

## Chứng chỉ

Chữ sau dấu `:` là cổng: `web` (web và REST), `ingest_http` (cửa nhận HTTP), `syslog_tls` (cửa syslog TLS). Trang `/health` có hạn của cả ba.

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `cert-expiry:` | Nhẹ khi còn dưới 21 ngày; gấp khi còn dưới 3 ngày hay đã hết | Chứng chỉ máy chủ của một cổng sắp hết hạn. Hết rồi thì mọi kết nối mới bị từ chối, và câu sự cố nêu các nguồn đang gửi qua cổng đó | [Cấp lại chứng chỉ máy chủ](cai-ca.md#6-cấp-lại-chứng-chỉ-máy-chủ). Cấp xong mà vẫn còn ít ngày thì CA sắp hết hạn: `renew-ca.sh` | Chạy `ingest` bằng một chứng chỉ còn hai ngày |
| `cert-file:` | Nhẹ | Tệp chứng chỉ mới trên đĩa không dùng được đã quá 5 phút; cổng vẫn đưa bản cũ | Câu sự cố nói tệp nào hỏng ra sao. Sửa tệp, trong 30 giây siem-go tự nhận, không cần khởi động lại | Ghi đè tệp chứng chỉ bằng một dòng rác |

## Vị trí và nhà mạng (GeoIP)

Chữ sau dấu `:` là loại tệp: `city` (nước, thành phố, toạ độ) hay `asn` (nhà mạng). Log vẫn vào và luật vẫn chạy trong cả ba trường hợp; cái mất là các trường vị trí và nhà mạng của sự kiện mới. Sự kiện đã chuẩn hoá thì không được điền lại.

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `geoip-broken:` | Gấp | Tệp GeoIP trên đĩa hỏng, sai loại hay nhỏ hơn một nửa bản đang dùng. `normalizer` giữ bản cũ trong RAM; khởi động lại thì mất luôn bản đó | Câu sự cố nói tệp nào. Tệp DB-IP: `siemctl content update geoip -force`. Tệp của bạn: đặt lại tệp tốt, trong 30 giây siem-go tự nhận. Cố ý đổi sang bộ nhỏ hơn hẳn thì khởi động lại `normalizer` | Ghi đè tệp bằng một dòng rác |
| `geoip-missing:` | Nhẹ | Không có tệp quá 10 phút | Bật `enrich.geoip.download: true`, hay chạy `siemctl content update geoip`; máy không ra Internet thì chép tệp vào chỗ câu sự cố nêu. Tải lỗi thì log của `normalizer` nói vì sao | Trỏ `enrich.geoip.asn_file` vào một tệp không có |
| `geoip-old:` | Nhẹ | Dữ liệu đang dùng dựng quá 60 ngày, nên địa chỉ đã đổi chủ có thể ra sai nước | Xem log `geoip database was not downloaded` của `normalizer`; chạy `siemctl content update geoip`. Tệp của bạn thì tự cập nhật | Dùng một tệp dựng từ hơn 60 ngày trước |

## Danh sách tải

| Khoá | Mức | Nghĩa là gì | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `feed-rejected:` | Nhẹ | Bản mới nhất của một danh sách tải bị từ chối vì nội dung (rỗng, đứt, mất quá nửa, dải quá rộng hay thuộc mạng nội bộ). Bản nhận trước đó vẫn đang dùng, nên luật không câm | Câu báo nói vì sao. Mở trang nguồn của danh sách xem họ có đổi gì. Muốn ngừng dùng thì `siemctl feed disable <tên>` | Mới chỉ bài diễn tập làm được: ghi thẳng trạng thái vào PostgreSQL |
| `feed-failed:` | Nhẹ | Không tải được danh sách ba lần liền (mỗi lần cách một giờ). Bản nhận trước đó, nếu có, vẫn đang dùng và cũ dần | Máy có ra được Internet không; `siemctl feed list` và log của `jobs`. Danh sách đòi khoá thì `siemctl feed key <tên>` | Chặn máy ra Internet hơn ba giờ; hay kịch bản diễn tập |

## Chính việc canh

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `job-late:` | Nhẹ sau 3 chu kỳ, gấp sau gấp đôi thế và ít nhất 1 giờ | Một việc nền không chạy tốt, nên những gì nó canh là "không biết" | Tin nói loại lỗi gần nhất; log của `jobs`. `job-late:wal-check` là nặng nhất: việc đó canh WAL, cả sao lưu, khôi phục thử và phiếu khôi phục | Dừng ClickHouse 15 phút: `disk-check` hỏng. Nó hiện ở `siemctl issues`, còn tin thì `store-late` đã mang |
| `channel-down:` | Gấp | Một kênh gửi không gửi được; các kênh khác đang nhận thay | `siemctl notify list` nói loại lỗi; `siemctl notify update`, rồi `notify test` | Thêm kênh webhook trỏ vào cổng không ai nghe, gõ `notify test` ba lần. Đừng sai mật khẩu hộp thư thật: dễ bị khoá tài khoản |

`job-late:duplicate-scan` là việc đánh dấu giờ có bản trùng. Nó đứng thì câu gom trên khoảng lớn đếm chậm hơn, không sai. Sau khi nạp dữ liệu vào ClickHouse mà **giữ `ingest_time` cũ** (khôi phục bản sao lưu của ClickHouse, nạp lại bản lưu), việc này không thấy các dòng đó là mới: xoá mốc của nó để xét lại cả kho, bằng tài khoản quản trị PostgreSQL: `DELETE FROM siem.duplicate_scan;`. Giờ đã đánh dấu thì giữ nguyên.

Hai chuyện không nằm trong bảng, vì siem-go không báo được chúng: PostgreSQL chết, và cả máy chết. Chuông canh ở ngoài lo hai chuyện đó.

## Đã kêu thật chưa

Rồi. Ngày 27/12/2026, bài thoát 7 của [giai đoạn 2](../ke-hoach/giai-doan-2.md#7-bài-thử-để-thoát-giai-đoạn) đã chạy: cả 28 khoá có lúc đó, mỗi khoá có ít nhất một thư thật qua Gmail, từ các bản cài tạm trên lab (`make alarm-drill` kèm `SIEM_DRILL_MAIL`). Cả lượt 16 phút, 28 sự cố thành tin ([bản ghi của lượt đó](../nghien-cuu/2026-12-27-dien-tap-bao-dong.md)). Cùng đêm bài được sửa theo rà soát mã, chủ yếu bỏ chờ quãng cố định và kiểm chặt hơn, rồi chạy lại với máy nhận giả: 28/28 khoá, 28 sự cố thành tin. 5 sự cố đi kèm một nguyên nhân (luật trễ, việc nền trễ) không thành tin trong lúc bài còn chạy.

`reconcile-late` thêm sau lượt đó và có thư thật riêng cùng đêm (7 phút 5 giây).

`emergency-untried:` thêm ngày 29/12/2026: mới chạy kịch bản diễn tập với máy nhận giả, **chưa có thư thật**. Bài ghi thẳng một tài khoản tạo 100 ngày trước, vì chờ thật mất ba tháng.

`emergency-missing` thêm ngày 29/12/2026 (ticket 52) và **chưa có thư thật**: chỉ kịch bản `khan-cap-thieu` chạy với máy nhận giả, sự cố thành tin sau 40 giây.

`apikey-idle:` thêm ngày 29/12/2026 (ticket 53) và **chưa có thư thật**: chỉ kịch bản `khoa-vang` chạy với máy nhận giả, sự cố thành tin sau 40 giây.

`cert-expiry:` và `cert-file:` thêm ngày 29/12/2026 (ticket 50) và **chưa có thư thật**: mới chạy với máy nhận giả (`TestDrill_EveryAlarmSendsAMessage_INV06/chung-chi`), `cert-expiry:` đi sau 35 giây, `cert-file:` sau 5 phút 30 giây. Chứng chỉ trong bài là loại còn hạn 48 giờ, và tệp hỏng được ghi thẳng vào chỗ của chứng chỉ.

`udp-loss:` thêm ngày 29/12/2026 (ticket 58) và **chưa có thư thật**: chỉ kịch bản `mat-goi-udp` chạy với máy nhận giả trong bài.

`audit-rewritten`, `audit-chain-broken` và `audit-copy-late` thêm ngày 29/12/2026 (ticket 60) và **chưa có thư thật**: chỉ ba kịch bản `kiem-toan-*` chạy với máy nhận giả. Tin tới sau lúc bài bắt đầu chờ lần lượt 30 giây, 35 giây và 11 phút 30 giây (sự cố trễ nằm chờ 6 phút cho nguyên nhân lộ ra).

`parser:` và `raw-dlq` thêm ngày 30/12/2026 (ticket 08 của 3B) và **chưa có thư thật**: chỉ hai kịch bản `parser-hong` và `log-vao-topic-loi` chạy với máy nhận giả, tin đi sau 35 giây và 1 phút 5 giây. Parser panic thật đi tới `ingest.raw.dlq` đã có bài riêng ở `internal/e2e`, nhưng chưa nối một lượt với tin báo.

`geoip-old:`, `geoip-broken:` và `geoip-missing:` thêm ngày 30/12/2026 (ticket 16 của 3B) và **chưa có thư thật**: chỉ kịch bản `tep-geoip` chạy với máy nhận giả. Tệp cũ đi sau 35 giây, tệp hỏng sau 1 phút 30 giây, tệp thiếu sau khi thiếu đủ 10 phút. Tệp trong bài là tệp thử nhỏ, dựng ngày lùi 100 ngày rồi bị ghi rác đè.

`rule-matcher:`, `matcher-stuck` và `alerts-stuck` thêm ngày 30/12/2026 (ticket 28 của 3B) và **chưa có thư thật**: chỉ ba kịch bản `matcher-ngat-luat`, `matcher-dung` và `alerts-dung` chạy với máy nhận giả. Tin đi lần lượt sau 1 phút 5 giây, 6 phút và 6 phút kể từ lúc bài bắt đầu chờ.

`feed-rejected:` và `feed-failed:` thêm ngày 30/12/2026 (ticket 32 của 3B). Kịch bản `danh-sach-tai` **chưa được chạy lần nào** và chưa có thư thật; đường từ danh sách hỏng tới sự cố chỉ mới thử ở `internal/app`.

`field-seen-full` thêm ngày 30/12/2026 (ticket 46 của 3B) và **chưa có thư thật**: chỉ kịch bản `bang-truong-day` chạy với máy nhận giả, tin đi sau 5 phút 35 giây kể từ lúc bài bắt đầu chờ (chờ lượt thứ hai của việc `field-seen`).

`first-seen-full` và `first-seen-stalled` thêm ngày 31/12/2026 (ticket 54 của 3B) và **chưa có thư thật**: hai kịch bản `bang-lan-dau-day`, `lan-dau-thay-dung` chỉ chạy với máy nhận giả, tin đi sau 25 giây và 15 phút kể từ lúc bài bắt đầu chờ.

`quota:` thêm ngày 02/01/2027 (ticket 08 của 3C) và **chưa có thư thật**: chỉ kịch bản `qua-han-muc` chạy với máy nhận giả, tin đi sau 35 giây kể từ lúc bài bắt đầu chờ. Mới thử mức nhẹ, bằng lô HTTP; mức gấp vì mất gói UDP chờ ticket 09.

Điều các lượt đó **chưa** chứng minh:

| Khoá | Vì sao yếu hơn một lần hỏng thật |
|---|---|
| `ingest-failing`, `store-late`, `queue-unmeasured`, `rule-late:`, `job-late:` | Chỉ đường nối của một tiến trình bị cắt, bằng bộ quay số của bài; không dịch vụ nào bị dừng. Dừng thật ClickHouse và Kafka đã thử riêng cho tin `store-late` và `ingest-failing` (đoạn cuối mục này) |
| `search-late` | `event-sink` ghi sang một database khác, không phải một kho chậm thật |
| `queue-filling:` | Trần của `ingest.raw` bị hạ còn 4 MB và `normalizer` không chạy |
| `audit-copy-late` | Kafka không nhận vì trần cỡ bản ghi của một topic bị hạ, không phải vì broker chết |
| `audit-rewritten`, `audit-chain-broken` | Dòng bị xoá hay sửa bằng tài khoản quản trị của lab; chưa thử một lần khôi phục PostgreSQL thật |
| `field-seen-full` | Đủ 200.000 dòng được ghi thẳng vào PostgreSQL, không phải do một nguồn gửi tên khoá đổi liên tục |
| `first-seen-full` | Số khoá quá trần được ghi thẳng vào PostgreSQL; chưa có bảng 100 triệu khoá thật |
| `udp-loss:` | Hàng đợi của nguồn bị hạ còn 4 KiB để gói mất ở tải vừa phải; không có gói nào do nhân bỏ; máy nhận giả, chưa gửi thư thật |
| `format-drift:`, `source-clock:` | Mốc bảy ngày và khoá đã biết được ghi thẳng vào PostgreSQL, vì không chờ được bảy ngày; dòng "đổi dạng" là do bài viết ra, chưa phải một thiết bị thật được nâng cấp |
| `raw-dlq` | Bản ghi vào topic lỗi là byte rác ghi thẳng vào `ingest.raw`, không phải một parser panic |
| `rule-matcher:` | Bản tin ngắt được ghi thẳng vào topic `alert`; không tệp luật nào làm được `matcher` panic thật. Phần `matcher` ngắt luật thử riêng ở `TestMatch_PanicRule_T16` |
| `matcher-stuck` | `matcher` không được chạy, không phải một `matcher` đang chạy mà đứng |
| `alerts-stuck` | `jobs` bị chặn bằng một khoá dòng trên `rule_state`; khoá đó cũng làm việc `rule-check` đứng nên `job-late:rule-check` kêu theo |
| `parser:` | Tệp hỏng được ghi thẳng vào PostgreSQL; chưa thử một lần nâng cấp làm một tệp cũ hết biên dịch được |
| `reconcile-stuck` | Kho bị che bằng một row policy |
| `reconcile-late` | Mốc cũ được ghi thẳng cho một partition không có thật |
| `retention-class-` | Số ngày giữ và giờ đổi hạn (lùi hai tiếng) được ghi thẳng vào PostgreSQL |
| `wal-late` | Lệnh lưu WAL luôn hỏng, không phải mất mạng tới kho sao lưu |
| `rule-disabled:` | Lỗi hết giờ được tiêm vào bộ đánh giá luật, không phải một câu truy vấn nặng thật |
| `rule-gap:`, `backup-late`, `backup-nearly-full`, `restore-verify-late` | Mốc thời gian và trạng thái việc được ghi thẳng vào PostgreSQL, vì chờ thật mất nhiều ngày |
| `rule-uncovered:` | Khoảng hở được ghi thẳng vào PostgreSQL; việc trần thật sinh ra nó thử riêng ở `TestRule_TooManyEntities_INV10` |
| `reconcile-excused-` | 10.001 dải được ghi thẳng vào bảng, không phải hơn mười nghìn bản ghi hỏng thật |
| `archive-late` | Sự kiện mất thật, còn mốc trễ ba ngày và mười ngày đã chạy là ghi vào |
| `disk-low` | Ổ 13 GB trong RAM, không phải ổ của bản cài đầy dần |
| Mọi khoá | Một kênh thư. Telegram, Slack, webhook không đi qua lượt này |

Thời gian chờ đo được ở lượt đó, tính từ lúc bài bắt đầu chờ tới lúc thư đi: `store-late` 6 phút 10 giây, `source-silent:` (ngưỡng 2 phút) 5 phút 10 giây, `wal-late` 11 phút 10 giây, `search-late` 11 phút 10 giây, `queue-unmeasured` 11 phút 45 giây, `job-late:` 10 phút 40 giây, `rule-late:` 12 phút 40 giây, `ingest-failing` 1 phút 10 giây (sau sáu phút chạy khoẻ).

Trước đó, trên bản cài hằng ngày, `source-silent:` đã kêu thật ngày 26/12/2026: dừng `loggen`, sự cố mở sau 8 phút 40 giây, đúng một thư, tự đóng sau 53 giây khi bật lại. Cắt thật ClickHouse, rồi Kafka, mỗi lần 14 phút, với một webhook thử (cùng ngày): mỗi lần đúng một tin về nguyên nhân, dù `siemctl issues` có tới sáu sự cố.
