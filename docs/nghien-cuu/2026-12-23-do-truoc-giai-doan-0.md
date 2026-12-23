# Số đo trước giai đoạn 0

- **Ngày:** 23/12/2026
- **Người đo:** Claude, cho lần grill [giai đoạn 0](../ke-hoach/giai-doan-0.md)
- **Máy:** i7-12700H, 20 luồng, 38 GB RAM, NVMe, ext4. Các container đo đã xoá, chương trình đo dùng một lần không vào repo

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Kafka 4.4.0 có chết vì snappy không? | Có, 25 trên 520 lần chạy thư viện của nó. Kafka 4.3.2: 0 trên 520 |
| Kafka 4.3.2 có đủ cấu hình bền của ADR-0021 không? | Có, giống 4.4.0 ở các điểm đã thử |
| Hệ số nén 4 có đúng không? | Không. Ở 8 EPS chỉ 0,95 đến 1,7; ở 1.000 EPS là 3,2 đến 5,4 |
| Mất điện thì ClickHouse mất gì? | Không fsync: mất phần lớn hoặc toàn bộ khối vừa ghi, ở **cả hai** engine. Bật fsync: không mất khối nào |
| Keeper nhúng mất dữ liệu thì sao? | Bảng thành chỉ đọc; một lệnh sửa đưa về ghi được, không mất dòng nào |
| Khoá sắp xếp nào? | Không khoá nào thắng mọi câu. Khoá theo giờ chỉ chậm hơn quá 2 lần ở một câu |
| Ba cột vị trí tốn bao nhiêu? | 2,2 byte mỗi dòng |
| ClickHouse chạm trần số nhóm thì số của nhóm giữ lại có đúng không? | **Không**, với chế độ `any` và nhiều luồng |
| `buf` mức `WIRE_JSON` cho xoá trường đã giữ chỗ không? | Có. Quên giữ chỗ thì báo lỗi. Mức `FILE` thì cấm |

## 2. Kafka và snappy (TD-25)

Chương trình tái hiện của [lỗi 618](https://github.com/xerial/snappy-java/issues/618): bốn luồng cùng giải nén lần đầu, chạy bằng Java và thư viện nằm trong chính image Kafka.

| Image | snappy-java | Số lần | Chết với `recursive_init_error` |
|---|---|---|---|
| `apache/kafka:4.4.0` | 1.1.10.7 | 520 | 25 |
| `apache/kafka:4.3.2` | 1.1.10.11 | 520 | 0 |

Thử qua mạng (2 và 8 client gửi khối snappy đầu tiên cùng lúc vào broker vừa dựng) thì cả hai bản đều không chết, mỗi bản 10 đến 22 lần. Các yêu cầu tới lệch nhau quá nhiều nên khó trúng. Vì vậy lỗi này hiếm trên broker thật, nhưng thông báo lỗi trùng đúng với log CI ngày 23/12/2026.

Cụm ba broker 4.3.2, dựng từ compose của lab:

- `eligible.leader.replicas.version` đang ở mức 1.
- Topic nhận `min.insync.replicas=2`, `unclean.leader.election.enable=false`, `retention.bytes`, `segment.bytes`.
- Đổi `min.insync.replicas` ở từng broker bị từ chối, cùng câu lỗi như 4.4.0.
- Tắt một trên ba broker, vẫn ghi được với `acks=all`.

## 3. Byte trên đĩa Kafka

`loggen` với bốn nguồn mặc định, dòng log trung bình 310 byte, đi qua đúng mã `envelope` và `normalize` của repo. Producer zstd, gom 20 ms, 12 partition, không khoá, 50 giây mỗi mức. Số là byte mỗi bản ghi; "trên đĩa" lấy từ broker.

| Topic | Trước nén | Trên đĩa, 8 EPS | 100 EPS | 1.000 EPS |
|---|---|---|---|---|
| `ingest.raw` | 470 | 491 | 313 | 147 |
| `events.norm`, dòng gốc lưu hai lần | 1.350 | 791 | 503 | 248 |
| `events.norm`, dòng gốc lưu một lần | 958 | 735 | 452 | 207 |

- Ở 8 EPS, mỗi lô chỉ có một bản ghi nên gần như không nén được.
- Lưu dòng gốc một lần chỉ bớt 7% đến 17% trên Kafka. Lợi chính nằm ở ClickHouse, nơi hai cột không nén chung được.
- **Giới hạn:** mới có parser `sshd` và syslog, nên nginx, tường lửa, Sysmon chỉ ra Base Event. Khi có parser thật, `events.norm` sẽ lớn hơn. Log Windows thật cũng dài hơn 310 byte nhiều. Đo lại ở 5.4.

72 giờ, cả hai topic chính, mỗi broker, dòng gốc lưu một lần:

| Tải | Kế hoạch đoán | Tính từ số đo |
|---|---|---|
| 5 EPS | 1,1 GB | 1,6 GB |
| 8 EPS | 1,8 GB | 2,5 GB |
| 1.000 EPS | 227 GB | 92 GB |

## 4. Mất điện

ClickHouse 26.8.62.8 với Keeper nhúng, dữ liệu trên một ext4 riêng. "Cắt điện" là lệnh `EXT4_IOC_SHUTDOWN` với cờ không ghi nốt journal, rồi `kill -9`, gắn lại đĩa và khởi động. Mỗi lần đều kiểm rằng nội dung một tệp chưa fsync đã mất. Bốn bảng cùng ghi, mỗi khối 100 dòng, cắt sau 3,5 đến 6,5 giây.

| Bảng | Khối đã báo thành công mà mất, sau lần cắt đầu của bốn container | Bảng không nạp lại được |
|---|---|---|
| `MergeTree`, mặc định | 56/71, 60/60, 82/82; container còn lại không nạp được | 4 trên 4, muộn nhất ở lần cắt thứ hai |
| `ReplicatedMergeTree`, mặc định | 44/56, 74/74, 43/43, 61/61 | 4 trên 4, ở lần cắt thứ hai |
| `MergeTree`, có fsync | 0 sau 16 lần cắt | 0 |
| `ReplicatedMergeTree`, có fsync | 0 sau 16 lần cắt | 0 |

"Có fsync" là `fsync_after_insert=1, fsync_part_directory=1`.

- **Không nạp được** là lỗi 231: hơn 100 mảnh rỗng, vượt `max_suspicious_broken_parts`. Bảng đứng yên chờ người gỡ. Nó xảy ra ở cả hai engine.
- **Ghi lại cùng token vào `ReplicatedMergeTree` thì báo thành công mà dữ liệu vẫn thiếu**, vì Keeper có fsync nên còn nhớ token, còn mảnh dữ liệu thì mất. Ghi với token mới thì vào đủ. `MergeTree` quên luôn token nên ghi lại được.
- Không lần nào bảng nhân bản rơi vào chế độ chỉ đọc.
- `kill -9` không cắt điện: bốn lần, không bảng nào mất khối.
- Cái giá của fsync: khoảng 30 ms mỗi INSERT, ước từ số khối ghi được khi bốn bảng cùng ghi. siem-go ghi nhiều nhất khoảng 6 INSERT mỗi giây.
- **Giới hạn:** `EXT4_IOC_SHUTDOWN` không giả được ổ đĩa nói dối về việc đã ghi xong. Chưa thử cắt điện lúc gộp mảnh đã quá 8 phút.

## 5. Khoá sắp xếp

10 triệu dòng sinh bằng SQL, 14 ngày (khoảng 8 EPS), 30 nguồn, 4 loại sự kiện, 1% log tới trễ tới 6 giờ. Mỗi ngày một mảnh sau khi gộp. Trung vị 7 lần chạy, dữ liệu đã ở trong bộ nhớ đệm. Mỗi ô là mili giây và số dòng phải đọc.

| Câu | A. giờ, loại, nguồn, `time` | B. nguồn, loại, `time` | C. loại, nguồn, `time` |
|---|---|---|---|
| 1 giờ gần nhất, đếm theo loại | 6; 49 nghìn | 9; 256 nghìn | 10; 262 nghìn |
| Luật dò mật khẩu, cửa sổ 5 phút | 5; 8 nghìn | 5; 33 nghìn | 5; 33 nghìn |
| `ingest_time` trong 10 phút | 5; 197 nghìn | 6; 452 nghìn | 5; 459 nghìn |
| Đối soát 5.000 offset | 6; 278 nghìn | 6; 493 nghìn | 7; 491 nghìn |
| 100 dòng mới nhất, không lọc | 13; 822 nghìn | 13; 1,15 triệu | 12; 1,19 triệu |
| Một IP trong 7 ngày | 46; 5,3 triệu | 47; 5,8 triệu | 46; 5,9 triệu |
| Một nguồn trong 24 giờ | 9; 523 nghìn | 5; 41 nghìn | 5; 90 nghìn |
| Một loại trong 7 ngày, IP nhiều nhất | 21; 1,7 triệu | 13; 328 nghìn | 14; 328 nghìn |
| Một nguồn trong 14 ngày | 27; 2,9 triệu | 9; 229 nghìn | 8; 229 nghìn |

- Cả ba bảng cùng cỡ: 121 byte mỗi dòng.
- A đọc ít nhất ở năm câu chỉ có khoảng thời gian, là dạng mà luật và đối soát chạy liên tục. B và C đọc ít hơn 5 đến 13 lần khi hỏi một nguồn hoặc một loại trong nhiều ngày.
- **Giới hạn:** dữ liệu nằm trong bộ nhớ đệm và nhỏ, nên chênh lệch mili giây ít ý nghĩa hơn số dòng đọc. Chưa đo ở 1.000 EPS. Ở 8 EPS mỗi giờ chỉ có khoảng 30 nghìn dòng, tức chưa tới bốn khối chỉ mục, nên A gần như không tách được nguồn bên trong một giờ.
- `offset` 0,80, `partition` 1,36, `topic_id` 0,07 byte mỗi dòng. Chỉ mục nhỏ trên `offset` bỏ được 97% số dòng.

## 6. Chạm trần số nhóm

5 triệu dòng, 500.000 khoá, mỗi khoá khoảng 10 dòng; trần 100.000 nhóm.

| Cách | Số nhóm trả về | Nhóm có số sai |
|---|---|---|
| `group_by_overflow_mode='any'`, 1 luồng | 115.295 | 0 |
| `group_by_overflow_mode='any'`, 8 luồng | 272.251 | **262.774** |
| Chọn 100.000 khoá trước, rồi gom đúng các khoá đó | 100.000 | 0 |

Mỗi luồng giữ một danh sách khoá riêng, nên một khoá bị luồng này bỏ mà luồng kia đếm thì ra số thiếu.

## 7. Keeper nhúng mất dữ liệu

ClickHouse 26.8.62.8, một bản sao, Keeper nhúng. Ghi 5 khối, mỗi khối 100 dòng; `kill -9`; xoá thư mục của Keeper; bật lại. Hai lần, kết quả giống nhau.

| Bước | Kết quả |
|---|---|
| Gửi lại khối 3 trước khi hỏng | Bị bỏ, vẫn 500 dòng |
| Bật lại với Keeper trống | Bảng chỉ đọc; đọc đủ 500 dòng; ghi thì lỗi 242 |
| `SYSTEM RESTORE REPLICA` | Bảng ghi lại được, đủ 500 dòng |
| Ghi khối mới | 600 dòng |
| Gửi lại khối 3 | **Được nhận lần nữa**: 700 dòng, 600 `event_id` khác nhau |

Keeper mới không còn nhớ token cũ, nên khối gửi lại thành dòng trùng. Đếm theo `event_id` khác nhau vẫn đúng.
