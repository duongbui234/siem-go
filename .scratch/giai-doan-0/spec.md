# Giai đoạn 0: chốt hợp đồng dữ liệu

Status: done
Loại: feature
Khu vực: ids, ingest, normalize, sink, storage, alertcase, siemctl, app, platform, loggen, api, ops

Kế hoạch gốc: [giai-doan-0.md](../../docs/ke-hoach/giai-doan-0.md). Quyết định: [ADR-0021](../../docs/adr/0021-kafka-la-diem-ben.md), [0024](../../docs/adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0036](../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [0037](../../docs/adr/0037-mot-engine-va-fsync.md), [0038](../../docs/adr/0038-kafka-4-3-2.md). Số đo: [báo cáo ngày 23/12/2026](../../docs/nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md).

Thiết kế chi tiết: [LLD 02](../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md), ddevtk duyệt ngày 23/12/2026. Ticket: [issues/](issues/), cách chia đã được nhận ngày 23/12/2026.

## Tiêu chí thoát

1. Mọi test Kafka cũ xanh sau khi đổi hợp đồng, trừ các test về mốc `sink.watermark` bị bỏ cùng tính năng đó.
2. CI chạy tay 20 lần song song, cả 20 xanh ở lần đầu.
3. Giết `normalizer` giữa lúc ghi `events.norm` và commit: kho có dòng trùng, số `event_id` khác nhau bằng số đã gửi (INV-11).
4. Xoá rồi tạo lại topic cùng tên: tiến trình thoát, chạy lại, dữ liệu mới vào kho đủ (INV-11).
5. Kafka nghẽn 60 giây trong lúc log vẫn tới: `/readyz` và `/healthz` trả 200 suốt, sau đó không thiếu sự kiện nào.
6. Kiểu cài ba máy mà một topic chỉ có 1 bản sao: tiến trình thoát với mã khác 0, lỗi nêu tên topic (F-14).
7. Mọi công thức định danh khớp giá trị mẫu cố định (INV-11, T-27, T-32).

## Kết quả thoát

Cả bảy đạt ngày 24/12/2026. Lệnh và kết quả ở [ticket 24](issues/24-kafka-nghen-dong-giai-doan.md). Hai điều cần biết khi đọc lại:

- Tiêu chí 2 đỏ ở lượt đầu (19/20) vì bộ thử coi topic là dùng được quá sớm; xanh 20/20 sau khi sửa.
- Tiêu chí 4 ghép từ các bài từng target, không có bài nào đi hết cả chuỗi "thoát, chạy lại, đủ dữ liệu".

## Vấn đề

Đường ống Kafka hiện có chạy được: log syslog vào, được chuẩn hoá, nằm trong ClickHouse. Nhưng người vận hành chưa tin được nó, vì những chỗ sau hỏng mà không ai thấy:

- Tên đăng nhập có dấu gạch đứng làm phép tính khoá lỗi, và **cảnh báo mất**. Tên đó do kẻ tấn công chọn.
- Xoá rồi tạo lại một topic thì ClickHouse bỏ im lặng dữ liệu mới và báo thành công.
- Mất điện thì ClickHouse mất gần hết phần vừa ghi, dù `event-sink` đã báo xong với Kafka.
- Một dòng trong kho không chỉ ngược được về chỗ của nó trong Kafka, nên không ai biết có thiếu gì không.
- `events.norm` chỉ giữ 24 giờ. Kho chết một ngày là mất phần đã chuẩn hoá.
- Topic chỉ có 1 bản sao thì siem-go vẫn chạy bình thường, và lời hứa "200 là không mất" sai từ đầu.
- Kafka nghẽn 30 giây thì mọi bản của cửa nhận cùng báo "chưa sẵn sàng", và cân bằng tải loại hết.
- CI đỏ ngẫu nhiên, nên đỏ không còn nghĩa là mã hỏng.

Cả tám chỗ đều chạm hợp đồng dữ liệu hoặc nền thử. Hôm nay chưa có dữ liệu nào phải giữ nên sửa là miễn phí. Sau khi ddevtk dùng thật thì mỗi chỗ là một lần chuyển dữ liệu.

## Lời giải

Sau giai đoạn này:

- Mỗi sự kiện có một mã cố định, tính từ danh tính kết nối và nội dung. Gửi lại hay xử lý lại vẫn ra mã đó.
- Mỗi dòng trong kho mang vị trí Kafka của nó: mã topic, partition, offset.
- Mỗi bản cài có một `install_id` thay cho tenant. Nối nhầm kho, nhầm topic hay nhầm cấu hình thì tiến trình dừng và nói rõ lệch ở đâu.
- Kafka giữ đủ 72 giờ ở tải người cài đã khai, tính từ số đo.
- Mất điện trên một máy không làm mất dữ liệu đã ghi vào kho.
- `/readyz` chỉ nói về chính tiến trình đó.
- CI đỏ nghĩa là mã hỏng.

Người dùng cuối chưa thấy màn hình hay lệnh mới nào. Người vận hành thấy lỗi khởi động rõ ràng hơn và một tệp cấu hình có thêm mục `install`.

## User story

**Định danh**

1. Là người phân tích, tôi muốn một log gửi lại ba lần chỉ được đếm là một sự kiện, để số lần đăng nhập hỏng không bị thổi lên.
2. Là người phân tích, tôi muốn tên đăng nhập chứa ký tự bất kỳ vẫn ra cảnh báo, để kẻ tấn công không né được luật bằng cách chọn tên lạ.
3. Là người phân tích, tôi muốn hai dòng khác nội dung trong cùng một lô không bao giờ bị coi là một, để không ai giấu được log bằng cách gửi lại mã lô cũ.
4. Là người viết luật, tôi muốn đảo thứ tự hai trường thực thể trong tệp luật mà khoá cảnh báo không đổi, để tính lại cửa sổ cũ không sinh cảnh báo thứ hai.
5. Là người viết connector sau này, tôi muốn có sẵn công thức cho bản ghi của hãng, để đọc gối lại một đoạn mà không đếm hai lần.
6. Là người viết parser sau này, tôi muốn các sự kiện tách ra từ một dòng có mã riêng và cố định, để xử lý lại không sinh thêm sự kiện.
7. Là người phát triển, tôi muốn mọi công thức có giá trị mẫu cố định, để ai đổi nhầm công thức thì test đỏ ngay.
8. Là người phát triển, tôi muốn trình biên dịch báo lỗi khi truyền nhầm mã tín hiệu vào chỗ mã sự kiện, để lỗi đó không tới được lúc chạy.

**Bản cài**

9. Là người vận hành, tôi muốn mỗi bản cài có một mã không đổi, để dữ liệu của hai bản cài không lẫn vào nhau.
10. Là người vận hành, tôi muốn lệnh cài tự sinh mã khi tôi chưa có và in ra dòng cần chép, để tôi không phải tự nghĩ ra nó.
11. Là người vận hành, tôi muốn tiến trình từ chối chạy khi mã trong cấu hình khác mã trong PostgreSQL, để một tệp cấu hình chép nhầm không ghi vào hệ thật.
12. Là người vận hành, tôi muốn `event-sink` từ chối chạy khi nối nhầm kho hoặc gắn nhầm ổ trống, để không có hai nửa dữ liệu ở hai nơi.
13. Là người vận hành, tôi muốn bản ghi mang mã bản cài khác làm đường xử lý dừng lại, thay vì bị đổ vào topic lỗi, để cấu hình sai không biến log tốt thành log hỏng.
14. Là người vận hành, tôi muốn khai được mã lạ nào cho qua sau khi sửa cấu hình, để các bản ghi đã nhận không kẹt mãi.
15. Là người vận hành, tôi muốn không ai hạ được kiểu cài bằng một dòng cấu hình, để "ba bản sao" không lặng lẽ thành "một".
16. Là người vận hành một máy, tôi muốn thấy câu "bản cài này không chịu được mất máy" lúc khởi động và ở `/readyz`, để tôi biết mình đang có gì.
17. Là người phát triển, tôi muốn chữ tenant biến khỏi mã, để không phải hiểu một khái niệm sản phẩm không còn dùng.

**Kho sự kiện**

18. Là người vận hành một máy, tôi muốn mất điện không làm mất dữ liệu đã ghi vào kho, để không phải chờ đối soát lấp lỗ.
19. Là người vận hành, tôi muốn `event-sink` từ chối chạy khi bảng thiếu cấu hình fsync, để tôi biết trước lúc mất điện chứ không phải sau.
20. Là người vận hành, tôi muốn có một runbook đã thử cho lúc Keeper nhúng mất dữ liệu, để đưa kho về ghi được mà không mất dòng nào.
21. Là người vận hành, tôi muốn khai số ngày giữ khác nhau cho từng nguồn, để tường lửa ồn không chiếm chỗ của log máy chủ.
22. Là người vận hành, tôi muốn dữ liệu hết hạn được bỏ cả mảnh, để việc dọn không làm kho chậm.
23. Là người phân tích, tôi muốn đọc lại được dòng log gốc của mọi sự kiện, để kiểm chứng điều parser đã hiểu.
24. Là người phân tích, tôi muốn địa chỉ IPv4 và IPv6 hiện đúng dạng quen thuộc, và ô trống khi không có, để không phải đoán.
25. Là người vận hành, tôi muốn dòng log gốc chỉ lưu một lần, để không trả tiền đĩa hai lần cho cùng một dòng chữ.
26. Là người phụ trách an toàn, tôi muốn tài khoản ghi không đọc được sự kiện, tài khoản đọc không ghi được, và tài khoản ứng dụng không đổi được lược đồ, để một lỗ hổng không thành toàn quyền (T-12).

**Vị trí và gửi lại**

27. Là việc đối soát sau này, tôi muốn mỗi dòng mang mã topic, partition và offset, để so được kho với Kafka.
28. Là việc đối soát sau này, tôi muốn bản ghi lỗi cũng mang mã topic nguồn, để phân biệt "thiếu có lý do" với "mất".
29. Là người vận hành, tôi muốn `event-sink` chết giữa lúc ghi rồi chạy lại mà không nhân đôi khối nào, để kho không phình.
30. Là người vận hành, tôi muốn tạo lại một topic mà dữ liệu mới vẫn vào kho đủ, để một thao tác bảo trì không thành mất dữ liệu.
31. Là người vận hành, tôi muốn tiến trình thoát với lỗi nêu tên topic khi topic bị tạo lại, thay vì đứng im, để tôi biết mà xử lý.
32. Là việc đọc bù sau này, tôi muốn ghi lại được một khối đã mất mà không bị coi là trùng, để phần bù thật sự vào kho.

**Kafka**

33. Là người vận hành, tôi muốn khai tải và độ dài log rồi để siem-go tính dung lượng Kafka, để không phải tự làm phép nhân.
34. Là người vận hành, tôi muốn lệnh cài báo lỗi khi tôi chưa khai tải, để không có lời hứa 72 giờ nào dựa trên con số không ai chọn.
35. Là người vận hành, tôi muốn thấy câu "đủ 72 giờ ở X EPS, dòng log Y byte" lúc cài, để biết khi nào lời hứa đó hết đúng.
36. Là người vận hành, tôi muốn tiến trình từ chối chạy khi topic có quá ít bản sao, sai số partition hoặc giữ quá ngắn, và nói rõ giá trị đang có cùng giá trị cần, để sửa được ngay.
37. Là người vận hành, tôi muốn siem-go không ghi bản ghi nào trước khi kiểm topic xong, để không có log nằm ở một topic yếu.
38. Là người vận hành một tường lửa lớn, tôi muốn một kết nối syslog trải ra mọi partition, để nhiều `normalizer` cùng xử lý được và thời gian giữ không co lại.
39. Là người vận hành, tôi muốn một bản ghi hỏng hay quá to không chặn cả partition, để một dòng log không làm đứng cả hệ.
40. Là người vận hành, tôi muốn bộ nhớ của tiến trình có trần khi Kafka chậm, để nó không bị hệ điều hành giết.
41. Là người gửi log, tôi muốn một nguồn ồn không làm nghẽn nguồn của tôi, để log của tôi vẫn vào đều.
42. Là người vận hành, tôi muốn một client Kafka bất kỳ không làm sập được broker, để điểm bền của hệ không phụ thuộc vào cách nén của người gửi.

**Sẵn sàng**

43. Là cân bằng tải, tôi muốn `/readyz` chỉ trả 503 khi chính tiến trình đó không nhận việc được, để không loại cả ba bản vì Kafka nghẽn.
44. Là người vận hành, tôi muốn trạng thái của Kafka, ClickHouse, PostgreSQL nằm trong thân `/readyz` và trong một số đo, để vẫn biết hệ nào chết.
45. Là bộ quản lý tiến trình, tôi muốn `/healthz` trả lời nhanh kể cả khi cả ba hệ treo, để không khởi động lại một tiến trình đang khoẻ.
46. Là người gửi syslog, tôi muốn kết nối vẫn mở khi Kafka nghẽn và siem-go chỉ ngừng đọc, để log chờ ở phía tôi thay vì mất.

**Nền thử**

47. Là ddevtk, tôi muốn CI đỏ luôn nghĩa là mã hỏng, để không phải bấm chạy lại.
48. Là ddevtk, tôi muốn bấm một lần để chạy bộ test tích hợp 20 lần, để tự thấy nó ổn định.
49. Là người phát triển, tôi muốn CI in container nào chết với mã nào khi hỏng, để tìm gốc mà không phải đoán.
50. Là người phát triển, tôi muốn chương trình tái hiện lỗi snappy nằm trong repo, để kiểm trước mỗi lần đổi phiên bản Kafka.
51. Là ddevtk, tôi muốn mỗi ticket có một bài học Go trong cùng commit, để đọc hiểu mã vừa viết.

## Quyết định khi làm

**Định danh** (story 1–8)

- Gói `ids` được viết lại thành các hàm thuần, không trả lỗi: mọi giá trị đều băm được. Mỗi phần ghi kèm độ dài của nó, nên không còn ký tự phân cách nào để chọn.
- Có công thức cho HTTP, syslog, connector, sự kiện con, dòng kiểm toán, tín hiệu của hai loại luật, cảnh báo, và token khối ghi. Bảng công thức và giá trị mẫu ở ADR-0036 và khối 0.2 của kế hoạch.
- Mã sự kiện, mã tín hiệu, mã cảnh báo là ba kiểu khác nhau. Mã cảnh báo và token dài 32 byte, còn lại 16 byte.
- Hàm tính khoá tự xếp các trường thực thể theo tên.
- Hàm mới đứng cạnh hàm cũ; hàm cũ bị xoá khi không còn ai gọi.

**Bản cài** (story 9–17)

- Cấu hình có mục `install`: mã, kiểu cài, tải thiết kế, độ dài log trung bình, danh sách mã lạ được cho qua. `siem-go` và `siemctl` đọc **cùng** mục này.
- PostgreSQL có schema `siem`, role `siem_app`, và một bảng một dòng giữ mã cùng kiểu cài. ClickHouse có một bảng một dòng giữ mã.
- Ba ca: chỉ cấu hình có mã thì ghi mã đó; cả hai trống thì sinh mã và in ra; lệch nhau thì lỗi.
- `ingest` không nối PostgreSQL (INV-15). Nó đóng mã vào từng bản ghi, và bên đọc so.
- Tenant bị bỏ theo năm bước nhỏ, mỗi commit đều xanh: thêm cái mới, chuyển từng người dùng, xoá cuối cùng. Trường protobuf bị xoá thì giữ chỗ cả số lẫn tên; mức canh của `buf` đổi từ `FILE` sang `WIRE_JSON`.
- Phá sạch: sửa thẳng migration cũ, không viết đường chuyển dữ liệu.
- `alertcase` ở lại tới 1.9; ở đây nó chỉ mất tenant và đổi schema.

**Kho sự kiện** (story 18–26)

- Một bảng `siem.events` thay bốn đối tượng hiện có. Engine nhân bản với một bản sao, Keeper chạy trong ClickHouse, bật fsync. Khoá sắp xếp là giờ, loại sự kiện, nguồn, thời điểm. Phân vùng theo lớp thời hạn và ngày nhận.
- Lớp thời hạn khai ở từng nguồn, tối đa 8 lớp.
- Phần OCSF không chứa dòng gốc và `unmapped`; gói `storage` ghép lại khi đọc.
- Hai tài khoản ClickHouse: ghi và đọc. Tài khoản ghi đọc được đúng một thứ là bảng mã bản cài, để kiểm nó đang nối đúng kho.
- `event-sink` kiểm cấu hình bảng lúc khởi động và thoát nếu thiếu fsync.
- Bỏ tầng lạnh giả, bỏ một chỉ mục toàn văn, bỏ bốn cột không ai đọc.

**Vị trí và token** (story 27–32)

- Lớp Kafka của siem-go cho biết mã topic. Broker không trả mã thì tiến trình không khởi động.
- Token khối ghi gồm mã topic, partition, dải offset, shard và số lần đọc bù. Đường thường dùng số 0.
- Mã topic đổi là lỗi thuộc nhóm "dừng tiến trình", cho cả đọc lẫn ghi.
- Quy tắc đếm: luật và truy vấn đếm theo `event_id` khác nhau, không theo số dòng.

**Kafka** (story 33–42)

- Danh sách topic nằm một chỗ trong Go. `siemctl migrate up` tạo và áp cấu hình từ đó; tiến trình lúc khởi động so với cùng danh sách. Không bao giờ tự thêm partition.
- Năm topic. Hai topic chính 12 partition, giữ 72 giờ theo dung lượng. Topic lỗi và topic cảnh báo có trần dung lượng riêng.
- `ingest.raw` không có khoá. `normalizer` ghi mỗi bản ghi vào đúng số partition của bản ghi vào; topic lỗi thì chọn partition theo khoá.
- Producer gom 20 ms, bộ đệm có trần 64 MiB, và thử lại mãi khi broker chưa biết topic.
- Producer không gửi gì cho tới khi bước kiểm topic đạt. Kafka chết lúc khởi động thì tiến trình chờ, không thoát.
- Bỏ topic `signals`, `sink.watermark` và toàn bộ phần công bố mốc.
- Hàng đợi của `ingest` chia theo nguồn: 8 MiB mỗi nguồn, 64 MiB tổng.
- Lab và CI dùng Kafka 4.3.2, dữ liệu broker nằm trong volume.

**Sẵn sàng** (story 43–46)

- `/readyz` trả 503 chỉ khi đang tắt, chưa khởi động xong, hoặc cổng của chính nó hỏng. Sửa ở cả bốn target, vì `/readyz` là của cả tiến trình.
- Trạng thái hệ khác nằm trong thân trả lời và ở số đo `siem_dependency_up`.

**Nền thử** (story 47–51)

- Hàm tạo topic của bộ thử chỉ trả về khi mọi broker đều thấy topic.
- Test chỉ chạm Kafka qua client của bộ thử hoặc của sản phẩm; linter cấm tạo client trần.
- CI chạy tay nhận số lần lặp, mọi lần nằm trong một lượt chạy.

**Thêm một cấu hình mới: tiền tố tên topic (ddevtk nhận, 23/12/2026).** Hôm nay tên topic và nhóm đọc là hằng số trong mã, nên hai bài thử chạy cả chương trình sẽ giẫm lên nhau trên lab dùng chung. `kafka.topic_prefix`, mặc định rỗng, áp cho mọi tên topic và nhóm đọc, ở cả `siem-go` lẫn `siemctl`. Nó thay cho các trường đè tên topic đang rải ở từng target. **Cái mất:** thêm một khoá cấu hình; đặt lệch giữa hai chương trình thì tiến trình báo thiếu topic và không chạy.

## Quyết định về test

**Thế nào là một bài thử tốt ở đây:** gửi log vào cửa thật, giết hoặc làm nghẽn thứ gì đó, rồi nhìn từ ngoài: kho có gì, `/readyz` trả gì, tiến trình thoát với mã và câu lỗi nào. Không nhìn vào hàm bên trong, không giả Kafka hay database. Bài quan trọng phải từng đỏ trên mã cũ.

**Ba chỗ đặt bài thử, từ cao xuống thấp:**

| Chỗ | Vào và ra | Dùng cho | Có sẵn chưa |
|---|---|---|---|
| **1. Cả chương trình** (chỗ chính) | Vào: `siemctl migrate up`, rồi `siem-go` với mọi target, log gửi qua cửa syslog TLS. Ra: dòng trong kho, `/readyz`, `/healthz`, số đo, mã thoát, câu lỗi | Tiêu chí 5, 6; story 9–26, 33–46 | Hai hàm chạy chương trình đã có và nhận đối số, biến môi trường. Test hiện tại mới chỉ bật rồi tắt, chưa cho log đi qua |
| **2. Từng target** | Vào: bản ghi trong topic riêng. Ra: kho, topic kế tiếp, offset đã commit | Chỗ phải giết đúng giữa hai bước: tiêu chí 3, 4; story 27–32, 38–40 | Có đủ cho cả bốn target, gồm cách tự `kill -9` tiến trình con |
| **3. Công thức định danh** | Vào: các phần. Ra: mã | Tiêu chí 7; story 1–8 | Có, phải viết lại theo công thức mới |

- Chỗ 1 là mới về cách dùng, không phải về mã: sản phẩm chỉ thêm tiền tố topic, và một tuỳ chọn thay cách nối tới Kafka mà chỉ test dùng. Mỗi bài có tiền tố topic, database ClickHouse và database PostgreSQL riêng.
- Ba bản proxy TCP đang nằm rải ở test của `ingest`, `sink`, `alertcase` gộp thành một trong bộ thử. Riêng Kafka thì proxy không chen vào giữa được, vì client nối thẳng tới địa chỉ broker quảng bá; bài thử chèn ở chỗ quay số. "Nghẽn" là giữ kết nối mà không chuyển byte; "chết" là cắt kết nối. Không dừng broker của lab, vì các bài khác đang dùng.
- Phần có thời gian (`/readyz` sau 60 giây nghẽn) thử thêm bằng đồng hồ giả của `testing/synctest`.
- Ghép độ dài thử bằng fuzz: hai dãy phần khác nhau không ra cùng chuỗi byte.
- Công thức dung lượng Kafka thử dạng bảng với bốn hàng ở khối 0.5 của kế hoạch.
- Mã `INV-xx`, `T-xx`, `F-xx` mà bài bảo vệ nằm trong tên bài.

**Test cũ bị đổi hoặc bỏ, để không ai ngạc nhiên:**

| Test | Xử lý | Vì sao |
|---|---|---|
| Bảy test của gói `watermark`, và `TestWrite_WaitsForWatermarkGate` | Bỏ | Tính năng bị bỏ |
| `TestSink_GracefulStopAndWatermark` | Tách, giữ nửa tắt êm | Tắt êm vẫn là lời hứa |
| `TestRowPolicy_F03`, `TestReaderWithoutTenantSeesNothing_F03`, `TestNoPolicyUserSeesNothing_T15`, `TestList_OtherTenantInvisible_F03`, `TestQueriesBindTenant_F03`, `TestQueriesStoreWithTokenTenant_F03`, test của gói `tenant` | Bỏ | Không còn tenant để tách; F-03 đã bỏ |
| `TestReaderCannotLoosenSettings_F03` | Giữ, đổi tên, bỏ phần nói về lọc dòng | Tài khoản đọc vẫn không được ghi (T-12) |
| `TestServiceRoleIsolation_ADR0010` | Thay bằng "`siem_app` không tạo được bảng" | ADR-0016 |
| `TestSink_StoreOutage`, `TestService_PostgresOutage` | Giữ, đảo phần `/readyz`: kho chết vẫn 200 | Story 43 |
| `TestBuild_TenantFromConnection_T01`, `TestGateway_SyslogTLSToIngestRaw_T01`, `TestPublish_BackpressurePerTenant` | Giữ ý, đổi tenant thành nguồn | INV-03, story 41 |

## Ngoài phạm vi

- Cửa HTTP, token nguồn, bản chụp nguồn: 1.1 đến 1.3.
- Ngôn ngữ truy vấn, luật, phép đếm thật: 1.4 đến 1.6.
- Gỡ `alertcase`, đổi tên target: 1.9.
- Đối soát, đọc bù: 2.1. Dừng ghi khi Kafka đầy 90%: 2.2.
- Toạ độ GeoIP: 3B.3. Hai bản sao ClickHouse: 4.2. Tầng lạnh: 4.5. Connector: 6.3.
- Quyền ghi Kafka theo từng target: 5.1.
- Tag phiên bản và câu quảng bá mới trong README.

## Ghi thêm

- **Chỗ yếu đã được ddevtk chấp nhận ngày 23/12/2026** nằm ở mục 9 của kế hoạch. Nặng nhất: tới 2.2, kho chết lâu hơn thời gian Kafka giữ được thì log đã nhận bị xoá.
- **Thứ tự làm:** 24 ticket, bảng ở [mục 8 của LLD 02](../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md#8-chuyển-đổi). Bài thử ở chỗ 1 viết sớm, trên mã cũ, để canh cả đợt sửa phía sau.
- **Bốn điều phải thử khi viết LLD 02 đã thử xong:** [báo cáo](../../docs/nghien-cuu/2026-12-23-do-khi-viet-lld-02.md). Một điều đổi thiết kế: phải bật thêm fsync cho lúc gộp mảnh.
- **Việc xong chung cho mọi ticket:** theo `CLAUDE.md`, gồm bài học Go trong cùng commit, comment đầy đủ, sửa LLD và bảng gói khi khác, cập nhật mô hình đe doạ khi chạm biên tin cậy.
- **Nợ được trả:** TD-02, TD-17 đến TD-23, TD-25.
