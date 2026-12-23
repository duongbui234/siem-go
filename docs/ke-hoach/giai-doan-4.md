# Giai đoạn 4: Nhân bản phần giữ trạng thái

**Trạng thái:** Nháp để grill (23/12/2026). Chưa có mã.
**Cần xong trước:** giai đoạn 2 (đối soát, sao lưu) và 3C (phần Go chạy nhiều bản). **ADR:** [0021](../adr/0021-kafka-la-diem-ben.md), [0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0025](../adr/0025-clickhouse-hai-ban-sao.md), [0026](../adr/0026-tang-luu-tru-va-sao-luu.md), [0027](../adr/0027-luat-theo-lich-nhieu-ban.md), [0028](../adr/0028-postgresql-ba-may.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md). **Tag khi xong:** `v0.4.0`

Đọc gấp thì đọc mục 1, mục 4 và câu G4-1. **G4-1 được hỏi ở giai đoạn 0 (câu G0-11)**, vì nó đổi câu tạo bảng sự kiện.

## 1. Xong thì bạn làm được gì

Bạn giết bất kỳ tiến trình nào của Kafka, ClickHouse, Keeper hay PostgreSQL khi log đang vào. Log đã nhận 200 không mất, luật và tìm kiếm tự chạy tiếp, không ai phải bấm gì. Mỗi đêm một chương trình tự phá hệ thống sáu giờ, rồi tự chấm xem có mất hay trùng gì không. Khi một bản sao hỏng hẳn, bạn mở đúng một trang runbook và làm theo. Tất cả vẫn trên **một máy**. Máy tắt là hệ thống tắt; điều đó tới giai đoạn 7 mới đổi.

Lệnh và kết quả dưới đây, cũng như ở mọi mục sau, là **dự kiến**:

```sh
make lab-ha-up SYS=all              # dựng đủ bản sao; từ chối nếu thiếu RAM hoặc đĩa
#   → RAM trống 19,2 GB, cần 17: đủ. Đĩa trống 40 GB, cần 23: đủ. 35 container khoẻ

docker kill siem-go-lab-ch-1-1      # giết một ClickHouse khi loggen đang gửi
bin/siemctl query -from -1h 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
#   → vẫn ra kết quả, đọc từ ch-2

make chaos LAB=ha FOR=1h SEED=8141  # phá một giờ rồi tự chấm
#   → 61 lần phá, 1.800.000 sự kiện đã 200, thiếu 0, lạ 0; 7/7 đợt tấn công ra đúng một cảnh báo
```

## 2. Hôm nay có gì

Đọc trong mã ngày 23/12/2026. Phần 0–3C chưa có mã, nên cột phải chỉ nói thứ giai đoạn 4 phải lo.

| Có trong mã | Còn thiếu |
|---|---|
| `deploy/lab/compose.yaml`: ba broker Kafka 4.4.0, mỗi broker kiêm controller, heap 512 MB | Controller chạy riêng (TD-24). Chưa test nào tắt một container thật |
| Cùng tệp: một ClickHouse 26.8, một PostgreSQL 18.7 | Bản sao thứ hai, Keeper, hai PostgreSQL dự phòng, thứ tự chuyển máy |
| `migrations/clickhouse/0001_events.up.sql`: bảng `events_local` dùng `MergeTree`, TTL theo `cold_at` và `expires_at` | `ReplicatedMergeTree` mới chỉ là một comment |
| `deploy/clickhouse/config.d/siem.xml`: cụm `siem` một bản sao; đĩa `cold` là thư mục **trên cùng ổ** với `hot` | Đĩa lạnh trên S3 |
| `migrations/clickhouse/accounts.sql`: `insert_quorum = 1`, comment ghi "2 ở profile chuẩn" | Comment đó trái ADR-0025 (không dùng quorum); sửa khi chạm tệp |
| `storage/chquery/internal/chconn`: một pool, nhận danh sách địa chỉ, thư viện thử lần lượt khi **mở** kết nối mới | Kết nối sống tới 1 giờ, nên bản ưu tiên sống lại thì vẫn ghi ở bản kia. Không hỏi riêng được từng bản sao |
| `storage/chquery/insert_errors.go`, `sink/writer`: phân loại mã lỗi khi ghi; lỗi tạm thời thì ghi lại cùng token, mãi; 252 `TOO_MANY_PARTS` là tạm thời | Chưa thử ở bản sao kia. Chưa gom khối to hơn khi gặp 252 (TD-13). Mã 369 `ALL_REPLICAS_ARE_STALE` không có trong bảng nên bị coi là lỗi lập trình |
| `storage/chquery/chmigrate`: chạy migration qua một pool; bảng phiên bản không nhân bản | Chạy lần lượt từng bản sao |
| `platform/pgdb`: mở pool, ping một lần trong **5 giây cho mọi địa chỉ cộng lại** | Địa chỉ đầu không trả lời thì hết 5 giây trước khi thử tới địa chỉ thứ hai |
| `platform/errclass`: phân loại lỗi PostgreSQL theo hai ký tự đầu của SQLSTATE | Lớp `25` rơi vào "lỗi lập trình". Mã 25006 (ghi vào bản chỉ đọc) là thứ sẽ gặp ngay khi chuyển máy, và hôm nay nó làm target dừng |
| `alertcase/store`: `pgx.BeginFunc(ctx, …)`, tức là `COMMIT` dùng `ctx` của người gọi | Commit bằng `ctx` riêng (ADR-0028) |
| `sink`: hai điểm chèn lỗi cho test (`WithStore`, `WithCommit`), một test tự `SIGKILL`, một proxy TCP giả đứt mạng | Phá theo lịch, bộ kiểm lịch sử |

## 3. Làm và không làm

**Làm:**

- Kafka tách controller; ClickHouse hai bản sao, ba Keeper; PostgreSQL ba bản. Mỗi "máy" là một nhóm container. **Từng hệ một.** Mỗi hệ: dựng tay, thử hỏng tay, viết runbook, rồi mới tự động. Làm hai hệ cùng lúc thì hỏng không biết tại ai.
- Mã Go chọn máy đích và chuyển máy cho ClickHouse, PostgreSQL.
- Tầng lạnh S3, vòng đời dữ liệu, giữ theo yêu cầu 24 tháng.
- Bộ phá đêm và bộ kiểm lịch sử; 28 đêm sạch.
- ADR nền triển khai. Ba con số đo: byte mỗi sự kiện, EPS mỗi nhân, thời gian dựng lại một bản sao. Trả TD-13, TD-24.

**Không làm:**

| Thứ | Ở đâu |
|---|---|
| Mất điện, mất cả một máy (container không thử được); đo 99,9% | 2.10 cho bản một máy; 7.1–7.4 cho ba máy |
| mTLS, phân quyền giữa các phần; Keeper, etcd, Patroni chỉ nghe trong mạng của Compose | 5.1 |
| Bộ cài kiểu ba máy | 5.2 |
| Tăng tải tới khi gãy | 5.3 |
| Ba bản sao ClickHouse, nhiều shard, tự động bỏ bản sao chết | Không làm trước 1.0 (ADR-0025) |

Không ca thử nào trong [24 ca của nano](../nghien-cuu/2026-12-23-nano-tai-lieu-chinh-thuc.md#4-ca-thử-lấy-từ-lỗi-của-nano) và không ý nào của [báo cáo AiSOC](../nghien-cuu/2026-12-23-aisoc-tai-lieu.md) được gán cho khối 4.x. Bốn ca nano chạy **lại** vì có nhiều bản thì kết quả có thể khác: số 1, 8, 12 ở 4.2 và số 19 ở 4.4.

## 4. Đi theo một ví dụ

02:13 đêm thử, 500 EPS. Máy `bastion-01` đang bị dò mật khẩu từ `45.9.1.2`: 12 lần hỏng trong cửa sổ 02:10–02:15, năm lần trong đó nằm trong khối dưới đây. Bộ phá (hạt giống 8141) giết `ch-1` đúng lúc tệ nhất.

```text
02:13:05  event-sink-1 có khối [18.390.000, 18.390.083] của partition 3, 84 sự kiện
1. khai báo dải vào metadata của offset       → như từ trước tới nay
2. INSERT vào ch-1 (bản ưu tiên), token T0    → ch-1 ghi xong, Keeper nhớ T0
3. bộ phá: SIGKILL ch-1                       → ch-2 chưa kịp chép khối này
4. event-sink-1 không nhận được câu trả lời   → lỗi "network", nhóm tạm thời
                                                nhánh "sang bản kế" chạy
                                                nhánh "chia đôi khối" không chạy: đó là cho lỗi dữ liệu
5. INSERT lại vào ch-2, cùng token T0         → ch-2 báo THÀNH CÔNG, nhưng ch-2 thiếu 84 dòng:
                                                Keeper nhớ T0 nên bỏ khối đi
6. commit offset 18.390.084                   → Kafka coi khối này đã xong. Lỗ hổng sinh ra ở đây

02:13:30  jobs-2 chạy luật "do-mat-khau", đọc qua bảng events_all
7. ch-1 chết, ch-2 mới trễ 25 giây (ngưỡng 60) → đọc ch-2: thấy 7 lần hỏng, luật cần 10
                                                → chưa có cảnh báo, mốc tiến tới 02:13:30
02:14:30
8. ch-2 trễ 85 giây                           → lỗi 369. Luật giữ mốc, lùi dần rồi thử lại (INV-07)
   cùng lúc có người tìm trên web             → lần đọc 1: lỗi 369
                                                lần đọc 2, cho phép bản trễ: có kết quả,
                                                kèm cờ "kết quả có thể thiếu" (INV-06)

NHÁNH A: ch-1 sống lại lúc 02:18 (bộ phá tự bật lại)
9a.  ch-2 chép khối T0 từ ch-1                → 84 dòng về, độ trễ về 0
10a. luật chạy, xét lại từ mốc lùi 2 phút     → 02:11:30; khối có ingest_time 02:13:05, nằm trong đó
     tính lại cửa sổ 02:10–02:15              → 12 lần → đúng một cảnh báo cho 45.9.1.2
11a. đối soát 02:20                           → cả hai bản đủ. Nhánh đọc bù không chạy

NHÁNH B: đĩa của ch-1 mất hẳn
9b.  đối soát 02:15, 02:20                    → ch-2 có 0/84, chưa quá 10 phút, hẹn lại
10b. đối soát 02:25                           → quá 10 phút: đọc bù từ Kafka, token T1 (số lần bù = 1)
                                                → 84 dòng vào ch-2, ingest_time 02:25
11b. ch-2 vẫn tự coi là trễ                   → nó chờ khối T0 mà chỉ ch-1 có; luật vẫn lỗi 369
12b. người vận hành mở runbook 4.3            → SYSTEM DROP REPLICA 'ch-1' → khoảng 1 phút sau độ trễ về 0
13b. luật chạy                                → thấy ingest_time 02:25 → tính lại 02:10–02:15 → một cảnh báo

07:00  bộ kiểm đọc lịch sử của cả đêm
14. đã 200: 10.800.000   có trong kho: 10.800.000   thiếu 0   lạ 0
    đợt tấn công: 40     cảnh báo: 40, mỗi đợt một  → đêm này tính
```

Bước 5 và 11b đã đo thật ngày 22/12/2026 (ADR-0024, 0025). Phần còn lại là thiết kế.

## 5. Các lát, theo thứ tự làm

Mã khối giữ nguyên, thứ tự thì khác số. Bộ kiểm đứng trước ClickHouse, vì không có nó thì không biết nhân bản có làm mất gì. Nền triển khai (4.7) đứng trước 28 đêm, vì đêm chạy trên nền này không chứng minh được nền kia.

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| 4.1 | Kafka: tách controller, đo `flush.messages=1` | 3C | 3 |
| 4.6, phần 1 | Bộ phá và bộ kiểm lịch sử, chạy tay | 4.1, 1.10 | 4 |
| 4.2 | ClickHouse hai bản sao, ba Keeper | 4.6 phần 1, 2.1 | 5 |
| 4.3 | Runbook bản sao mất hẳn; ba con số đo | 4.2 | 2 |
| 4.4 | PostgreSQL ba bản | 4.6 phần 1 | 5 |
| 4.5 | Tầng lạnh S3, vòng đời, giữ theo yêu cầu | 4.2, 2.3 | 4 |
| 4.7 | ADR nền triển khai | 4.2, 4.4 | 3 |
| 4.6, phần 2 | 28 đêm | Tất cả | 2 |

Bài thử cần lab đủ bản sao mang build tag `ha`, chạy bằng `make test-ha SYS=kafka|clickhouse|postgres`. CI chạy ba job riêng, mỗi job một hệ. Runner miễn phí cho repo công khai có [16 GB RAM và 14 GB đĩa](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), nên trong CI bỏ Prometheus, Grafana và đặt trần đĩa nhỏ hơn bảng ở mục 6.

### 4.1 Kafka: tách controller, đo flush

- **Việc:** thêm ba controller chạy riêng, ba broker chỉ làm broker; Kafka ghi [chế độ gộp không nên dùng ở nơi quan trọng](https://kafka.apache.org/44/operations/kraft/). Đo `flush.messages=1` (broker ép xuống đĩa sau mỗi bản ghi) ở 3.000 EPS rồi quyết theo ngưỡng của ADR-0021. Viết runbook broker và controller. Lab hằng ngày vẫn gộp cho nhẹ; trả TD-24 nghĩa là bộ đủ bản sao và mẫu `cluster` thì tách.
- **Chỗ chạm:** `deploy/lab/compose.kafka-ha.yaml` (mới), `scripts/lab-check.sh`, `scripts/lab-topics.sh` (sửa), `platform/kafkax` (thêm một dòng vào phép kiểm F-14 của 0.5), `docs/van-hanh/kafka.md` (mới).
- **Hợp đồng:** controller dùng quorum động (`controller.quorum.bootstrap.servers`) thay cho `controller.quorum.voters` cố định hôm nay, để thay được một controller hỏng đĩa bằng lệnh `remove-controller`, `add-controller`. Kafka có [ví dụ Compose cho đúng kiểu này](https://github.com/apache/kafka/blob/trunk/docker/examples/README.md). Controller mang số 101–103, heap 256 MB; broker giữ số 1–3.
- **Cách đo:** 3.000 EPS, 100 dòng mỗi yêu cầu, tắt và bật xen kẽ ba lượt, mỗi lượt 10 phút, đủ `normalizer` và `event-sink` chạy cùng. Ghi p50, p99 từ lúc `ingest` đọc xong thân tới lúc Kafka xác nhận. Bật thì bật cho cả `ingest.raw`, `events.norm`, `alert`.
- **Đọc số đo:** ba broker ở đây chung một ổ, nên một ổ phải fsync gấp ba. p99 thêm dưới 50 ms ở đây là tin tốt cho ba máy có ổ tương đương. Vượt 50 ms ở đây thì **chưa** kết luận được gì cho ba máy thật; xem G4-10.
- **Khi hỏng:** một broker chết thì chậm vài giây, vẫn 200. Hai broker chết thì 503, không có 200 giả. Hai controller chết thì chưa thấy gì, cho tới khi có thêm broker hỏng: runbook phải nói rõ vì đây là hỏng im lặng.
- **Test:**
  - `TestLab_BrokerKill_INV01`: giết lần lượt từng broker khi có tải; mọi lô đã 200 có trong kho.
  - `TestLab_TwoBrokersDown_INV01`: 60 giây chỉ có 503, không 200 nào.
  - `TestLab_TwoControllersDown_INV01`: vẫn nhận 200; bật lại thì cụm lành.
  - `TestTopicCheck_FlushMessages_F14`: `single` mà topic thiếu `flush.messages=1` thì tiến trình thoát, nêu tên topic.
- **Bài học Go:** đo độ trễ cho đúng: đồng hồ đơn điệu, phân vị thay cho trung bình. Một p99 xấu trốn được sau một trung bình đẹp.
- **Xong khi:** `make test-ha SYS=kafka` xanh; bảng số đo có trong `docs/van-hanh/kafka.md`; TD-24 đóng.

### 4.6 Bộ phá đêm và bộ kiểm lịch sử

- **Việc, phần 1 (ngay sau 4.1, chạy tay):** một chương trình vừa gửi log vừa phá, ghi lại mọi việc nó làm và mọi câu trả lời nó nhận. Hết giờ, nó sửa lành mọi thứ, chờ hàng đợi về 0, rồi so lịch sử đó với những gì thật sự có trong kho và PostgreSQL. Đây là ý tưởng của [Jepsen](https://jepsen.io/analyses), bản rất nhỏ. Nó mở rộng bộ giết tiến trình của 1.10 (F-15): vẫn lệnh `make chaos`, thêm `LAB=ha`.
- **Việc, phần 2 (cuối cùng, 28 đêm):** hẹn giờ 01:00, sáu giờ mỗi đêm, tự kiểm RAM và đĩa trước, bắt đầu với kho trống, tự viết báo cáo.
- **Chỗ chạm:** `cmd/siem-chaos`, `internal/chaos` (mới; không gói sản phẩm nào import, `depguard` chặn), `deploy/chaos/` (đơn vị systemd), `docs/van-hanh/bien-ban/dem-pha.md` (mỗi đêm một dòng).
- **Hợp đồng:** mỗi thao tác gửi có ba kết quả, không phải hai: `ok` (đã 200), `refused` (chắc chắn không nhận), `unknown` (đứt giữa chừng, 503 do hết hạn chờ). `ok` thì **phải** có trong kho; `unknown` thì có hay không đều đúng.

```json
{"t":"02:13:05.120","who":"sender-2","op":"ingest","batch":"b-88412","lines":100,"result":"ok"}
{"t":"02:13:05.131","who":"chaos","op":"kill","target":"ch-1","seed":8141,"seq":17}
{"t":"02:18:05.140","who":"chaos","op":"heal","target":"ch-1","seq":17}
```

**Năm kiểu phá** của kế hoạch, và làm bằng gì:

| Kiểu | Cách làm | Đã kiểm chưa |
|---|---|---|
| Giết | `docker kill`, tức SIGKILL | Rồi |
| Dừng hình | `docker pause`: đóng băng bằng cgroup, [tiến trình không biết mình bị dừng](https://docs.docker.com/reference/cli/docker/container/pause/) | Rồi |
| Cắt mạng | Luật `nft` trong mạng của container, cắt được một chiều và từng cặp | Phải thử |
| Đầy đĩa | Mỗi hệ một ổ có trần riêng, rồi ghi tệp rác vào đó. **Không** đổ rác lên ổ chung: nó làm đầy đĩa của cả laptop | Phải thử |
| Lệch giờ | Khó nhất. Container dùng chung đồng hồ với máy, và [time namespace không tách `CLOCK_REALTIME`](https://www.man7.org/linux/man-pages/man7/time_namespaces.7.html). Với Go: độ lệch chèn qua build tag, có từ 3C.4. Với ClickHouse: thử `libfaketime` | Phải thử |

**Bộ kiểm hỏi gì** sau mỗi đêm:

| # | Điều phải đúng | Mã |
|---|---|---|
| K1 | Mọi lô `ok` có đủ trong kho, tính theo `event_id` | INV-01, NFR-05 |
| K2 | Không có sự kiện nào chưa từng gửi; nguồn đúng với token | INV-03 |
| K3 | `stats count()` qua siem-go bằng số `event_id` khác nhau | INV-11 |
| K4 | Mỗi đợt tấn công đúng một cảnh báo, đúng IP; mỗi cảnh báo có ít nhất một thông báo | INV-05, NFR-13 |
| K5 | Mỗi cửa sổ của luật hoặc đã tính, hoặc nằm trong bảng khoảng hở | INV-06 |
| K6 | Không lần ghi nào mang thế hệ cũ được nhận | INV-14 |
| K7 | Đối soát thiếu 0; **số lần đọc bù giải thích được** bằng một lần phá ClickHouse | INV-12, F-13 |
| K8 | ClickHouse và PostgreSQL cùng chết thì vẫn nhận 200 | INV-15 |
| K9 | Câu tìm trong lúc phá: đúng, hoặc có cờ, hoặc lỗi. Không bao giờ thiếu mà im lặng | INV-06 |

Nửa sau của K7 quan trọng hơn vẻ ngoài. Đối soát **che** được lỗi: nếu `event-sink` lỡ commit trước khi ghi, 15 phút sau đối soát bù lại và K1 vẫn đẹp. Đêm mà không ai đụng ClickHouse thì số lần đọc bù phải bằng 0.

**Lỗi cài sẵn.** Bản build có tag `faultbug` mang bảy lỗi, bật từng cái. Bộ kiểm phải bắt được cả bảy, đúng tên dòng:

| Lỗi | Dòng phải kêu |
|---|---|
| `event-sink` commit trước khi INSERT | K7 |
| `normalizer` commit trước khi ghi `events.norm` | K1: đối soát không nhìn thấy đoạn này |
| `ingest` trả 200 khi Kafka hết hạn chờ | K1 |
| `jobs` bỏ điều kiện `lease_epoch` | K6 |
| Khoá cảnh báo lẫn thêm giờ chạy | K4: hai cảnh báo cho một đợt |
| Đọc bù dùng lại token cũ | K7: thiếu không bao giờ về 0 |
| Tìm kiếm đọc bản trễ mà không gắn cờ | K9 |

- **Khi hỏng:** mỗi đêm mở đầu bằng 10 phút chạy với một trong bảy lỗi, xoay vòng: 28 đêm là bốn vòng. Bộ kiểm không kêu thì cả đêm đó không tính: thước đo hỏng thì số đo vô nghĩa. Máy tắt giữa đêm thì đêm đó không tính, nhưng vi phạm đã thấy vẫn là vi phạm. Thiếu RAM hoặc đĩa thì không chạy và ghi lý do.
- **Test:**
  - `TestCheck_PlantedBugs`: table-driven, bảy lỗi; mỗi lỗi bị bắt đúng dòng trong 10 phút, chạy trong CI.
  - `TestCheck_NoFalseAlarm`: lịch sử sạch, và lô `unknown` có hay không có trong kho, đều không báo gì. Bộ kiểm hay báo nhầm thì sẽ bị tắt.
  - `TestRun_HealsAfterFailedInject`: phá hỏng giữa chừng vẫn trả lab về lành.
- **Bài học Go:** build tag để lỗi chèn **không tồn tại** trong bản phát hành (khác `if (process.env.X)` của Node, vốn vẫn nằm trong mã chạy thật); đọc lại `debug.ReadBuildInfo` để chứng minh; so hai tập 10,8 triệu phần tử bằng sắp xếp rồi trộn thay vì map; `os/exec`.
- **Xong khi, phần 1:** `make chaos LAB=ha FOR=1h SEED=8141` sạch, và bảy lỗi cài sẵn đều bị bắt. **Phần 2:** 28 đêm theo mục 7.

### 4.2 ClickHouse hai bản sao, ba Keeper

- **Việc:** `ch-1`, `ch-2` và ba Keeper (dịch vụ giữ danh sách khối và token, giống ZooKeeper) chạy riêng. `event-sink` ghi vào bản ưu tiên, lỗi thì sang bản kia. Luật không bao giờ đọc bản trễ quá 60 giây; ô tìm kiếm thì được, nhưng phải có cờ. Trả TD-13.
- **Chỗ chạm:** `storage/chquery` (nhiều pool, đọc qua `events_all`, mã 369), `storage/chquery/chmigrate` (lần lượt từng bản sao), `sink` (gom khối to hơn khi gặp 252), `reconcile` (bỏ giả định một bản), `deploy/clickhouse/`, `deploy/lab/compose.clickhouse-ha.yaml` (mới), `docs/van-hanh/clickhouse.md` (mới).
- **Hợp đồng:** engine của `siem.events` theo G4-1. Nếu chọn A thì hai dòng `SETTINGS` dưới đây có từ giai đoạn 0, còn khối này chỉ thêm bảng đọc.

```sql
-- mọi kiểu cài cùng một câu; {shard}, {replica} là macro trong cấu hình từng máy chủ
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/{database}/{table}', '{replica}')
SETTINGS replicated_deduplication_window = 50000,
         replicated_deduplication_window_seconds = 14400;

-- bảng đọc, không giữ dữ liệu. Chỉ khi đọc qua nó ClickHouse mới xét độ trễ của từng bản sao
CREATE TABLE siem.events_all AS siem.events ENGINE = Distributed(siem, siem, events);
```

**ADR-0025 thiếu một dòng.** Nó đặt cửa sổ nhớ token là 50.000 khối, nhưng ở 26.8 còn một trần thứ hai theo **thời gian**, [mặc định một giờ](https://github.com/ClickHouse/ClickHouse/blob/26.8/src/Storages/MergeTree/MergeTreeSettings.cpp). 12 partition xả mỗi 2 giây là 6 khối mỗi giây; 50.000 khối là 2,3 giờ, nhưng token đã bị quên sau một giờ. Đặt cả hai thì con số của ADR mới có nghĩa. Quá cửa sổ vẫn không sai kết quả (INV-11), chỉ thêm dòng trùng.

Hai cách đọc, theo ADR-0025:

| Ai | Chạy thế nào | Mọi bản đều trễ thì |
|---|---|---|
| Luật | Trễ tối đa 60 giây, `fallback_to_stale_replicas_for_distributed_queries = 0` | Lỗi 369, nhóm tạm thời, giữ mốc |
| Ô tìm kiếm | Lần 1 y như luật. Gặp 369 thì lần 2 cho đọc bản trễ | Có kết quả, kèm cờ "có thể thiếu" |

Đối soát hỏi thẳng từng bản. Cả hai cài đặt trên [chỉ có tác dụng khi đọc qua bảng `Distributed`](https://github.com/ClickHouse/ClickHouse/blob/26.8/src/Core/Settings.cpp); đọc thẳng `siem.events` thì ClickHouse không báo gì. Vì vậy chỉ `storage` biết tên hai bảng; đọc nhầm thì `TestRule_ReplicaLags120s…` ở dưới đỏ.

```go
// Replicas giữ một pool cho mỗi bản sao. Thứ tự trong clickhouse.addr là thứ tự ưu tiên của tiến trình này.
func (r *Replicas) Insert(ctx context.Context, token string, cols []Column) error      // lỗi thì sang bản kế, cùng token
func (r *Replicas) Each(ctx context.Context, fn func(context.Context, Replica) error) error // Replica của 2.1: đối soát, đo độ trễ
```

- **Chuyển bản khi nào:** không thêm khoá cấu hình; `event-sink-1` khai `clickhouse.addr` là `ch-1,ch-2`, `event-sink-2` khai `ch-2,ch-1`. Chuyển khi gặp mọi lỗi tạm thời trừ 252. Bản vừa lỗi nghỉ 30 giây rồi mới được thử lại, để một bản đứng hình không bắt mỗi khối chờ hết 30 giây. Lỗi 252 thì cả hai bản như nhau, nên không chuyển: giữ khối đang có, tăng gấp đôi thời gian gom khối **sau** (2 giây lên tối đa 30), 10 phút yên thì trở lại 2 giây.
- **Migration:** chạy lần lượt từng địa chỉ, mỗi bản có bảng phiên bản riêng. Một bản không tới được thì dừng, nêu tên nó, không làm nửa chừng ở bản kia.
- **Khi hỏng:** một ClickHouse chết: ghi và đọc sang bản kia. Hai Keeper chết: không ghi được, tìm kiếm vẫn chạy, Kafka giữ. Cả hai ClickHouse chết: như giai đoạn 1. Giờ của một bản lệch quá 5 giây so với PostgreSQL: luật không tăng mốc, báo động (ADR-0027).
- **Test:**
  - `TestReplicas_InsertFallsBackSameToken_INV11`: đứt kết nối sau khi `ch-1` đã ghi; tổng `event_id` khác nhau đúng.
  - `TestSink_ReplicaKilledAfterInsert_INV12`: đúng bước 2 tới 5 ở mục 4; đối soát phát hiện và bù.
  - `TestRule_ReplicaLags120s_INV06_INV07`: mốc của luật đứng yên; câu tìm có cờ (chạy lại ca nano số 12).
  - `TestSink_TooManyParts_GrowsNextBlock`: tắt gộp khối, hạ ngưỡng 252; khối đang giữ không đổi dải, khối sau to hơn. Trả TD-13.
  - `TestLab_KeeperQuorumLost`: INSERT chờ rồi lỗi tạm thời, không mất, đọc vẫn được.
  - Chạy lại ca nano số 1 với mật khẩu chỉ đổi ở `ch-1`, và ca số 8 (tuổi của bản ghi chưa vào kho, đo từ ngoài ClickHouse) khi một bản chết.
- **Bài học Go:** chọn máy đích và chuyển máy trong client: thứ TypeORM giấu sau `replication: {master, slaves}` thì ở đây là một slice pool và một vòng `for` đọc được. `errors.Join`: hai bản cùng lỗi thì giữ cả hai, và `errclass` lấy nhóm nặng nhất.
- **Xong khi:** `make test-ha SYS=clickhouse` xanh; giết `ch-1` khi đang có tải thì `make chaos LAB=ha FOR=30m` sạch; TD-13 đóng.

### 4.3 Runbook bản sao ClickHouse mất hẳn

- **Việc:** viết runbook, rồi ddevtk tự làm theo trên một bảng khoảng 30 triệu sự kiện (gần đầy trần 5 GB của ADR-0030). Nhân lúc đó đo ba con số cho bảng cỡ máy.
- **Chỗ chạm:** `docs/van-hanh/clickhouse.md`, `docs/kien-truc.md` mục 6 (thay ước lượng bằng số đo).
- **Hợp đồng:** trình tự của ADR-0025, mỗi bước có một câu kiểm trước khi sang bước sau.

```text
0. ch-1 chỉ khởi động lại, hay đứt mạng?      → chờ. Không làm gì thêm. Dừng ở đây
1. đĩa của ch-1 mất thật                      → người xác nhận. Máy không phân biệt được hai ca này
2. đọc bù xong? siemctl reconcile status      → "ch-2 thiếu 0" thì đi tiếp. Chưa thì chờ:
                                                bỏ bản sao trước khi bù là đánh cược vào hạn 72 giờ của Kafka
3. trên ch-2:
   SYSTEM DROP REPLICA 'ch-1' FROM TABLE siem.events;
4. SELECT absolute_delay, lost_part_count
   FROM system.replicas                       → độ trễ về 0 trong khoảng 1 phút, luật hết lỗi 369
5. dựng ch-1 trống, siemctl migrate           → bảng rỗng, tự chép từ ch-2
6. trên ch-1: SYSTEM SYNC REPLICA siem.events → chờ xong, bấm giờ
7. siemctl reconcile status                   → cả hai bản thiếu 0
```

- **Ba con số:** byte mỗi sự kiện trên đĩa của một bản sao (ước lượng hiện nay: 162); EPS mỗi nhân, đo riêng `normalizer`, `event-sink`, ClickHouse với mỗi tiến trình bị giới hạn một nhân; thời gian dựng lại, tính ra MB mỗi giây. Bản sao chép qua mạng nội bộ của một máy, nên số cuối là **cận trên** của tốc độ thật.
- **Khi hỏng:** `ch-2` chết trong lúc dựng lại: không còn bản nào, vẫn nhận 200, chờ `ch-2` sống. Mất cả hai: khôi phục từ Parquet (2.5).
- **Test:** `TestRunbook_ReplicaLost_INV12`: chạy đúng các lệnh trong runbook bằng máy, để runbook không cũ đi mà không ai biết. `DROP REPLICA` [chỉ bỏ được bản đang chết](https://clickhouse.com/docs/sql-reference/statements/system), test khẳng định gõ nhầm tên bản đang sống thì bị từ chối.
- **Bài học Go:** `pprof`: xem `event-sink` tốn CPU ở đâu khi chạy một nhân, sửa một chỗ, đo lại bằng `benchstat`.
- **Xong khi:** ddevtk làm trọn runbook không hỏi thêm; ba con số có trong [kien-truc.md](../kien-truc.md) kèm ngày và mã commit.

### 4.4 PostgreSQL ba bản

- **Việc:** một bản chính, hai bản dự phòng, commit chờ ít nhất một bản dự phòng ghi xuống đĩa. Đầu tiên dựng và chuyển máy **bằng tay**, để thấy hai bản chính cùng lúc trông thế nào. Sau đó giao cho Patroni với ba etcd (nơi giữ "ai đang là chính"). Phía Go: tìm bản chính, chịu được đứt kết nối đúng lúc commit.
- **Chỗ chạm:** `platform/pgdb`, `platform/errclass` (thêm lớp `25`), mọi chỗ mở giao dịch ghi (`alert`, `detect`, `lease`, `notify`, `audit`), `deploy/postgres/Dockerfile` của 2.4 (thêm Patroni), `deploy/lab/compose.postgres-ha.yaml` (mới), `docs/van-hanh/postgresql.md` (mới).
- **Hợp đồng:** `postgres.dsn` nhận nhiều địa chỉ: `postgres://siem_app@pg-1,pg-2,pg-3/siem?target_session_attrs=read-write`. Patroni 4.1.6; [bản 5.0.0 ra ngày 16/12/2026](https://patroni.github.io/latest/releases.html), chờ vài bản vá, cùng lý do ADR-0028 chờ PostgreSQL 19.

```yaml
# Patroni, phần quyết định độ bền
ttl: 30                         # khoá của bản chính sống 30 giây
loop_wait: 10
retry_timeout: 10
synchronous_mode: quorum        # → ANY 1 (…) như ADR-0028
synchronous_mode_strict: true   # hết bản dự phòng thì ngừng ghi; xem G4-4
```

```go
// InTx chạy fn trong một giao dịch rồi COMMIT bằng ctx riêng, không bị huỷ theo ctx của người gọi.
// Đứt hoặc quá hạn sau khi đã gửi COMMIT thì trả ErrCommitUnknown: người gọi chạy lại trọn fn.
func InTx(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error
```

- **Đứt lúc commit**, ba ca:

| Đứt ở đâu | Biết gì | Làm gì |
|---|---|---|
| Trước khi gửi `COMMIT` | Chắc chắn chưa ghi | Chạy lại cả giao dịch |
| Sau khi gửi, mạng đứt | Không biết | Nối lại bản chính, chạy lại cả giao dịch; mọi giao dịch đều ghi lặp được |
| Quá 5 giây chờ bản dự phòng | **Bản chính đã ghi, ai cũng đọc thấy, nhưng chưa có bản thứ hai** | Chạy lại, và chưa được coi là xong |

Ca thứ ba là bẫy mà ADR-0028 chưa chặn hết. Hết hạn thì `pgx` [tự gửi lệnh huỷ](https://github.com/jackc/pgx/blob/v5.13.0/pgconn/pgconn.go); PostgreSQL thôi chờ, và [thay đổi hiện ra dù chưa nhân bản](https://patroni.github.io/latest/replication_modes.html). ADR bảo "đọc lại để biết"; nhưng đọc thấy "có rồi" mà tin ngay thì cảnh báo đó mất nếu bản chính chết liền sau. Luật thêm: sau `ErrCommitUnknown`, chỉ coi là xong khi một giao dịch **vừa đọc thấy nó, vừa ghi ít nhất một dòng**, đã commit thành công. WAL sang bản dự phòng theo thứ tự, nên commit sau tới nơi thì commit trước cũng đã tới. Lần gia hạn quyền chạy là dòng ghi có sẵn.

- **Khi hỏng:**
  - Bản chính chết: ước tính 30–45 giây không ghi được; `ingest` không để ý (INV-15), cảnh báo tức thời chờ trong Kafka.
  - Một bản dự phòng chết: không thấy gì. Mất cả hai: không giao dịch nào được coi là xong, không email nào được gửi. Mỗi lần thử để lại ở bản chính một thay đổi chưa nhân bản, nên `jobs` lùi dần tới 30 giây một lần thử.
  - Bản chính cũ bị cô lập: nó còn trả lời câu đọc trong lúc Patroni chưa kịp hạ nó, nhưng không commit được vì không còn bản dự phòng nào theo. Đây là lý do ghi đồng bộ quan trọng hơn tốc độ chuyển máy.
  - Sau khi chuyển máy, sao lưu liên tục của 2.4 phải tự theo bản chính mới.
- **Test:**
  - `TestInTx_ConnCutAtCommit_INV05`: proxy TCP cắt ở ba điểm trong bảng; đúng một cảnh báo, một dòng outbox.
  - `TestPool_OldPrimaryReadOnly`: gặp 25006 thì bỏ kết nối, nối lại bản chính, không dừng target.
  - `TestOpen_FirstHostSilent`: địa chỉ đầu không trả lời; vẫn mở được trong hạn **mỗi địa chỉ** 5 giây.
  - `TestLab_PrimaryKilled_INV15`: `ingest` 200 suốt; `jobs` chạy lại dưới 2 phút; ghi thời gian thật 20 lần.
  - `TestLab_FailoverDuringRuleRun_INV14`: lần ghi mang thế hệ cũ bị từ chối sau khi đổi máy.
  - `TestLab_BothStandbysDown_INV05`: dòng cảnh báo đọc thấy được nhưng `InTx` vẫn báo chưa biết, không email; bật `pg-2`, giết `pg-1`: cuối cùng đúng một cảnh báo, một email.
  - `TestLab_BackupAfterFailover_F18`: khôi phục từ bản lưu lấy sau khi chuyển máy.
  - Chạy lại ca nano số 19 nếu 1.2 dùng `LISTEN`: kết nối riêng đó phải nối lại bản chính mới và đọc lại cả bảng.
- **Bài học Go:** `context.WithoutCancel` và hạn riêng cho bước không được bỏ dở; lỗi "không biết" là một giá trị (`errors.Is(err, ErrCommitUnknown)`), không phải một ngoại lệ bay lên trên cùng như trong NestJS.
- **Xong khi:** `make test-ha SYS=postgres` xanh; số giây chuyển máy đo được thay cho ước tính trong ADR-0028; ddevtk chuyển máy có chủ ý theo runbook.

### 4.5 Tầng lạnh S3, vòng đời dữ liệu, giữ theo yêu cầu

- **Việc:** sự kiện 30–90 ngày nằm trên S3 mà vẫn tìm ngay được. Dữ liệu hết hạn được xoá, nhưng **không bao giờ xoá thứ chưa vào bản lưu**. Một khoảng ngày bị yêu cầu giữ thì giữ được 24 tháng.
- **Chỗ chạm:** `deploy/clickhouse/`, một migration thêm chính sách lưu, `archive` (vòng đời, giữ theo yêu cầu), `siemctl archive`, [mo-hinh-de-doa.md](../mo-hinh-de-doa.md) (T-34; log gốc giờ nằm trên kho đối tượng, có thể là của bên thứ ba).
- **Hợp đồng:** mỗi bản sao một thư mục; [đường dẫn S3 nhận macro `{replica}`](https://clickhouse.com/docs/operations/storing-data), ví dụ `http://s3:8333/siem-cold/{replica}/`. Không dùng nhân bản zero-copy (ADR-0025).

Lệnh mới: `siemctl archive hold add -from 2026-12-01 -to 2026-12-07 -until 2028-12-31 -reason "công văn 123"` và `siemctl archive hold list`. Bảng mới `archive_holds`: `hold_id`, `from_day`, `to_day`, `until_day`, `reason`, `created_by`, `created_at`, `released_at`.

```text
việc "vòng đời" trong jobs, mỗi ngày một lần, giờ của PostgreSQL (theo đề nghị ở G4-6):
  lớp thời hạn 0, ngày 2026-09-10, 90 ngày    → tới hạn 2026-12-09
  bản kê: đã xuất mọi dải có ngày này chưa?   → đủ: DROP PARTITION, cả hai bản sao cùng xoá
                                              → thiếu: giữ lại, báo động
  hôm nay định xoá quá 3 ngày dữ liệu?        → dừng, đòi người xác nhận: nghi sai giờ hoặc sai hạn
```

- **Ràng buộc cho giai đoạn 0:** chính sách lưu mới phải [chứa mọi đĩa của chính sách cũ](https://github.com/ClickHouse/ClickHouse/blob/26.8/src/Disks/StoragePolicy.cpp), nên đĩa `cold` hôm nay (một thư mục cùng ổ) không đổi thành S3 được khi bảng đã có dữ liệu; chỉ thêm được tầng thứ ba, và đĩa thừa nằm lại mãi. [Nháp giai đoạn 0](giai-doan-0.md) còn khai `cold` và TTL chuyển sang nó: nên bỏ cả hai ở đó, khối này thêm sau. Lệnh đổi chính sách [không tự nhân bản](https://github.com/ClickHouse/ClickHouse/blob/26.8/src/Storages/StorageReplicatedMergeTree.cpp), phải chạy ở từng bản sao.
- **Khi hỏng:** S3 chết: log vẫn vào, tìm trong 30 ngày vẫn chạy, câu chạm phần lạnh thì **lỗi** (ca nano số 12), không trả rỗng. Việc chuyển sang lạnh dồn lại; ổ nóng tới 80% thì báo động. Việc chép sang chỗ giữ bị giết giữa chừng: chạy lại, so băm, không có tệp cụt.
- **Test:**
  - `TestLifecycle_24Months_NFR25`: đồng hồ giả chạy 25 tháng qua hàm lập kế hoạch; mỗi ngày khẳng định 3 tháng tìm ngay, 12 tháng còn bản lưu, phần bị giữ còn tới 24 tháng.
  - `TestLifecycle_NotArchived_NotDropped`: dải chưa xuất thì ngày đó không bị xoá.
  - `TestLifecycle_ClockJump_Stops`: giờ nhảy một năm; không xoá gì, có báo động.
  - `TestHold_CopyKilled_T34`: giết giữa lúc chép; khoá của siem-go xoá tệp thì bị từ chối.
  - `TestCold_S3Down_INV06`: câu chạm phần lạnh trả lỗi; câu trong 30 ngày vẫn chạy.
  - Chạy thật một lần: ghi sự kiện có `received_at` lùi 31 và 91 ngày, xem nó xuống S3 rồi biến mất.
- **Bài học Go:** tách "quyết định" khỏi "làm": một hàm thuần nhận giờ, danh sách ngày, bản kê, trả danh sách việc. Nhờ vậy 25 tháng thử trong vài mili giây, không cần đồng hồ giả ở máy chủ.
- **Xong khi:** `TestLifecycle_…` xanh; tìm một sự kiện 45 ngày tuổi trả kết quả từ S3; kết quả thử WORM (ghi một lần, không ai xoá được trong hạn) ghi vào runbook, đạt hay không đều ghi.

### 4.7 ADR nền triển khai

- **Việc:** ở 4.2 và 4.4 ta đã dựng kiểu "máy ảo" (mỗi "máy" một nhóm container, Patroni, keepalived). Khối này dựng kiểu Kubernetes bằng operator, chạy **cùng** bài giết tiến trình, rồi điền bảng dưới và viết ADR.
- **Chỗ chạm:** `deploy/thu-k8s/` (xoá sau khi ADR được duyệt nếu không chọn), ADR mới. Không chạm mã Go: mã không được biết mình chạy trên nền nào (ADR-0030).
- **Hợp đồng:** bảng tiêu chí, xếp theo độ nặng. Hai tiêu chí đầu là loại: nền nào trượt thì không chọn, dù thắng mọi dòng sau.

| # | Tiêu chí | Đo thế nào |
|---|---|---|
| 1 | Không mất dữ liệu đã xác nhận khi chuyển máy | Bài giết của 4.1, 4.2, 4.4, mỗi hệ 20 lần |
| 2 | Cài được không cần mạng (5.2) | Dung lượng bộ cài; số image phải mang theo |
| 3 | Một người gỡ được lúc 3 giờ sáng | Số thứ phải hiểu để làm trọn ba runbook; ddevtk tự làm và ghi chỗ kẹt |
| 4 | Thời gian chuyển máy của từng hệ | Trung vị và lần tệ nhất trong 20 lần |
| 5 | RAM khi không tải, ngoài phần của ba hệ | `docker stats` |
| 6 | Nâng phiên bản nhỏ, rồi lùi | Số bước, số giây gián đoạn |
| 7 | Người dùng của 1.0 đã có sẵn nền đó chưa | ddevtk trả lời |

- **Đã tra:** cả ba hệ đều có operator giấy phép mở. [Strimzi 1.4.0 hỗ trợ Kafka 4.4.0](https://github.com/strimzi/strimzi-kafka-operator/releases). [CloudNativePG 1.30.3](https://www.postgresql.org/about/news/cloudnativepg-1310-and-1303-released-3480/) vá lỗi chuyển máy có thể mất giao dịch đã xác nhận, đúng bản ADR-0028 đòi; phải bật [`failoverQuorum`](https://cloudnative-pg.io/docs/1.30/failover). [Operator chính thức của ClickHouse](https://clickhouse.com/blog/clickhouse-kubernetes-operator) còn để API ở `v1alpha1`: đây là điểm trừ thật của phía Kubernetes.
- **Khi hỏng, Test, Bài học Go:** chưa có gì chạy thật trên nền này và không có mã Go mới, nên không có bài. Bài giết dùng lại `siem-chaos` với đích là pod.
- **Xong khi:** ADR được ddevtk duyệt, bảng trên đủ số, không ô nào ghi "chắc là".

## 6. Trần

### Ngân sách RAM và đĩa

Máy có 38 GB RAM, khoảng 19 GB trống, đĩa trống khoảng 31 GB. Bảng là mức **dự kiến dùng, đoán chờ đo**; ticket đầu của 4.1 đo lại và sửa. Mỗi container còn có trần RAM cứng, để hỏng thì container chết chứ không phải phiên làm việc của bạn.

- RAM, GB mỗi thứ: broker 1,0; controller 0,5; ClickHouse 2,5; Keeper 0,25; PostgreSQL 0,3 (kèm Patroni 0,4); etcd 0,15; 13 tiến trình Go tổng 2,6; hai HAProxy 0,1; S3 0,4; Prometheus và Grafana 0,5; bộ phá 0,5. Tắt Jaeger.
- Đĩa, GB mỗi thứ: broker 2; controller, Keeper, etcd 0,5; ClickHouse 5 hoặc 3; PostgreSQL 1; S3 2; image mới và log 1,5.

| Bước | Hệ nào nhiều bản | RAM | Trần dữ liệu trên đĩa |
|---|---|---|---|
| 4.1 | Kafka 3 + 3 controller | 11,4 GB | 17 GB |
| 4.2, 4.3 | ClickHouse 2 × 5 GB, 3 Keeper | 13,2 GB | 22 GB |
| 4.4 | PostgreSQL 3, etcd 3 | 11,3 GB | 19 GB |
| 4.5 | Như 4.2, ClickHouse 2 × 3 GB, S3 6 GB | 13,2 GB | 22 GB |
| 4.7 | Kubernetes, **một hệ một lần**, không có phần Go | khoảng 8 GB | 11 GB, gồm 6 GB image |
| 4.6, 28 đêm | Tất cả, ClickHouse 2 × 3 GB | **16,0 GB** | 23 GB |

Hai kết luận:

- **RAM:** 16 GB của đêm phá cộng khoảng 5 GB của bản dùng hằng ngày (có từ 3B) là 21 GB, **vượt 19 GB đang trống**. Phải nhường nhau: G4-2.
- **Đĩa:** 23 GB trên 31 GB là sát, và bản dùng hằng ngày còn lớn dần. Cần dọn cho ổ trống ít nhất **40 GB** trước 4.2. Không dọn được thì 4.3 chạy với bảng 10 triệu sự kiện thay vì 30, và số đo dựng lại kém tin hơn.

### Trần của sản phẩm

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Đĩa lab mỗi broker, mỗi ClickHouse | 2 GB, 5 GB | Container báo đầy đĩa, máy không sao | ADR-0030 |
| p99 thêm của `flush.messages=1` | 50 ms | G4-10 | ADR-0021 |
| Độ trễ bản sao cho luật | 60 giây | Lỗi 369, giữ mốc | ADR-0025 |
| Cửa sổ nhớ token | 50.000 khối và 4 giờ | Dòng trùng, đếm vẫn đúng | ADR-0025; phần giờ tính ở 4.2 |
| Bản sao vừa lỗi nghỉ | 30 giây | Thử lại | Đoán, đo ở 4.2 |
| Thời gian gom khối khi gặp 252 | 2 tới 30 giây | Giữ ở 30, báo động | Phải dưới 60 giây của NFR-03 |
| PostgreSQL: `COMMIT`; mở kết nối | 5 giây; 5 giây **mỗi địa chỉ** | `ErrCommitUnknown`, chạy lại; thử địa chỉ kế | Đoán, đo ở 4.4 |
| Khoá bản chính của Patroni | 30 giây | Bầu bản mới | ADR-0028 |
| Hai đồng hồ lệch | 5 giây | Không tăng mốc, báo động | ADR-0027 |
| Xoá dữ liệu hết hạn mỗi lần | 3 ngày dữ liệu | Dừng, đòi xác nhận | Đoán |
| Tải của đêm phá | 500 EPS, 6 giờ, 10,8 triệu sự kiện | | Vừa trần đĩa: khoảng 1,8 GB mỗi bản sao |

## 7. Bài thử để thoát giai đoạn

Bốn dòng đầu là "Thoát khi" của kế hoạch. Năm dòng sau là điều các ADR đòi ở giai đoạn này.

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | 28 đêm phá liền nhau, không tính đêm máy tắt | `siem-chaos` hẹn 01:00; đếm theo G4-3 | Không vi phạm bất biến nào. Mỗi vi phạm trước đó đã thành một test lặp lại được | F-16; INV-01, 03, 05, 06, 11, 12, 14, 15 |
| 2 | Đối soát sau mỗi đêm | K7, sau khi hàng đợi về 0 | Thiếu 0 | INV-12, F-13, NFR-05 |
| 3 | Mỗi hệ có runbook, và người chưa viết nó làm theo được | ddevtk tự làm ba runbook: Kafka, ClickHouse, PostgreSQL. Claude không trả lời câu hỏi trong lúc đó | Làm trọn; chỗ kẹt được sửa vào runbook rồi làm lại | |
| 4 | Ba con số: byte mỗi sự kiện sau nén, EPS mỗi nhân, thời gian dựng lại một bản sao | 4.3 | Có số, ngày, mã commit, cấu hình máy; bảng cỡ máy tính lại theo đó | |
| 5 | Bộ kiểm bắt được lỗi cài sẵn | `TestCheck_PlantedBugs` | 7/7, đúng dòng | F-16 |
| 6 | Luật và tìm kiếm khi một bản sao trễ 120 giây | `TestRule_ReplicaLags120s…` | Mốc đứng yên; tìm kiếm có cờ | INV-06, INV-07 |
| 7 | Bản chính PostgreSQL chết khi đang ghi cảnh báo | 20 lần | Mọi cảnh báo đã báo xong đều còn; `jobs` chạy lại dưới 2 phút; `ingest` 200 suốt | INV-05, INV-15 |
| 8 | Vòng đời 3, 12, 24 tháng | `TestLifecycle_24Months_NFR25` và một lần chạy thật | Như tên | NFR-25, T-34 |
| 9 | ADR nền triển khai | 4.7 | ddevtk duyệt | |

Ngoài ra: `make test-ha` xanh cả ba hệ trong CI; TD-13 và TD-24 đã đóng trong [sổ nợ](../no-ky-thuat.md); cùng bộ E2E chạy trên `single` và `lab` (ADR-0030). F-19 (cắt từng **máy**) và INV-13 **không** đạt được ở đây; chúng thuộc giai đoạn 7.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

**Rủi ro:**

- **Lịch.** Mỗi vi phạm là đếm lại 28 đêm. Đây là phần duy nhất của kế hoạch không rút ngắn được bằng cách viết nhanh hơn.
- **Một máy che lỗi.** Ba bản chung một đồng hồ, một ổ, một nhân hệ điều hành. Lỗi do mạng chập chờn, đồng hồ trôi, ổ chậm chỉ hiện ở giai đoạn 7.
- **Bộ kiểm tự tạo cảm giác an toàn.** Vì vậy có bảy lỗi cài sẵn và 10 phút tự kiểm mỗi đêm.
- **Gánh vận hành tăng vọt:** từ khoảng 5 tiến trình hạ tầng lên khoảng 17. Người dùng `single` không phải chịu phần này.

**Phải thử trước:**

| # | Câu hỏi | Cách thử | Kết quả nào thì đổi thiết kế |
|---|---|---|---|
| 1 | Một ClickHouse với Keeper nhúng có chịu được mất điện như `MergeTree` không? **Thử trước giai đoạn 0** | Ghi liên tục, giết ngang, rồi cắt điện bằng cách của 2.10; đếm `event_id`, xem bảng có vào chế độ chỉ đọc không | Kẹt chỉ đọc mà phải có người gỡ: G4-1 đổi sang B |
| 2 | RAM thật của từng container | Dựng đủ, chạy 500 EPS một giờ | Tổng trên 17 GB: bớt bản `ingest` thứ ba trong đêm phá |
| 3 | Trần đĩa riêng cho từng container | Tệp ảnh ext4 gắn loop (cần `sudo` một lần), so với tmpfs ([Docker cho đặt cỡ](https://docs.docker.com/reference/cli/docker/volume/create/) nhưng ăn RAM) | Không cách nào ổn: bỏ kiểu phá "đầy đĩa" khỏi đêm, chạy tay có người canh, và ghi thành nợ |
| 4 | Làm lệch giờ một ClickHouse được không | `libfaketime` với image ClickHouse. Biết trước: cách này [dựa vào `LD_PRELOAD`](https://github.com/wolfcw/libfaketime) nên không dùng được cho binary Go tĩnh | Không được: chỉ test phần Go "đọc thấy giờ lệch thì đứng mốc", đo thật để tới giai đoạn 7, ghi thành nợ |
| 5 | Cắt mạng một chiều giữa hai container | Container phụ dùng chung mạng, có quyền đổi `nft` | Không được: chỉ cắt hai chiều bằng `docker network disconnect` |
| 6 | S3 chết đúng lúc ClickHouse khởi động, bảng có lên không | Để 1 GB ở tầng lạnh, tắt S3, khởi động lại | Cả bảng không lên: tầng lạnh thành rủi ro cho phần nóng. Khi đó tắt nó mặc định ở **mọi** kiểu cài |
| 7 | Thêm tầng `cold` vào bảng đang có dữ liệu | `ALTER … MODIFY SETTING storage_policy` rồi `MODIFY TTL` ở từng bản sao | Phải chép lại bảng: khai tầng `cold` từ giai đoạn 0 |
| 8 | Hết hạn chờ bản dự phòng thì PostgreSQL 18 và `pgx` làm gì thật | Tắt `pg-2`, `pg-3`; ghi một dòng với hạn 5 giây; đọc từ kết nối khác; để tải chạy 30 phút, đếm kết nối | Lệnh huỷ không tới nơi thì các phiên chờ dồn lại và cạn kết nối: `jobs` chỉ thăm dò bằng một kết nối |
| 9 | Patroni đứng hình mà PostgreSQL còn chạy | `docker pause` không tách được hai tiến trình chung container; dùng `SIGSTOP` cho riêng Patroni | Bản chính cũ còn commit được: cấu hình đồng bộ sai. Không gắn watchdog trong lab: nó [khởi động lại cả máy](https://patroni.github.io/latest/watchdog.html) |
| 10 | SeaweedFS chống xoá (WORM) có thật không | Khoá một tệp ở chế độ Compliance; thử xoá bằng khoá quản trị, bằng quy tắc hết hạn, và bằng công cụ nội bộ của SeaweedFS | Xoá được bằng đường nào thì ghi đường đó ra; không hứa WORM với SeaweedFS |
| 11 | Một fsync trên ổ này tốn bao lâu | Chương trình Go 30 dòng, 10.000 lần `Sync` | Trên 5 ms: phép đo ở 4.1 gần như chắc vượt ngưỡng, đọc G4-10 trước |

Việc 10 nối với việc còn mở số 6 của kế hoạch. Giai đoạn 2 thử khoá kiểu governance với khoá của `jobs`; ở đây thử kiểu mạnh hơn, với cả khoá quản trị. [Chỉ bật được khoá lúc **tạo** bucket](https://github.com/seaweedfs/seaweedfs/wiki/S3-Object-Lock-and-Retention), và 2.3 đã định làm vậy.

## 9. Câu cần chốt khi grill

### Vòng 1

**G4-1. Bản cài một máy dùng engine nào cho bảng sự kiện?** Câu này hỏi ở giai đoạn 0 với tên **G0-11**, vì nó nằm trong câu tạo bảng; ở đây chỉ giữ phần lý lẽ. Kiểu `cluster` cần `ReplicatedMergeTree` và Keeper. Kiểu `single` chỉ có một ClickHouse; nó dùng engine thường, hay dùng luôn loại nhân bản với một bản sao và một Keeper chạy **bên trong** tiến trình ClickHouse?

- **A.** `ReplicatedMergeTree` ở mọi kiểu cài, từ giai đoạn 0. Được: một câu DDL, một cách nhớ token, một bộ lỗi; mọi bài thử từ giai đoạn 0 đã chạy trên đúng engine của `cluster`; thêm bản sao sau này là bật thêm máy chủ. Mất: `single` có thêm một thứ có thể hỏng. Keeper nhúng mất dữ liệu thì bảng thành chỉ đọc, phải chạy `SYSTEM RESTORE REPLICA`.
- **B.** `MergeTree` ở `single` , `ReplicatedMergeTree` ở `cluster`. Được: bản một máy đơn giản nhất có thể. Không phải ngõ cụt: [`DETACH`, `ATTACH … AS REPLICATED`, `SYSTEM RESTORE REPLICA`](https://clickhouse.com/docs/sql-reference/statements/attach) đổi engine mà không chép dữ liệu, bản sao thứ hai bắt đầu rỗng rồi tự chép. Mất: hai câu DDL, hai cơ chế khử trùng, gấp đôi ca thử; lỗi riêng của engine nhân bản tới giai đoạn 4 mới lộ.

➡️ **Đề nghị: A**, nếu việc thử số 1 ở mục 8 đạt, vì phần khó nhất của kho (token, khối bị bỏ, bảng chỉ đọc) được thử suốt bốn giai đoạn thay vì gặp lần đầu ở giai đoạn 4. **Cái mất:** người cài một máy có thể gặp lỗi "bảng chỉ đọc" mà bản `MergeTree` không có. [Đo ngày 23/12/2026](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#4-mất-điện): khi mất điện mà không bật fsync, cả hai engine đều mất dữ liệu và đều có lúc không nạp lại được bảng; bật fsync thì cả hai đều không mất. Bảng "hai kiểu cài" của ADR-0030 chưa nói điều này, nên cần ADR bổ sung.

**G4-2. Đêm phá và bản bạn dùng hằng ngày tranh nhau RAM, ai nhường?** Đêm phá cần 16 GB, bản dùng hằng ngày khoảng 5 GB, máy trống khoảng 19 GB khi bạn đang mở các ứng dụng khác.

- **A.** Đêm phá nhường. Trước khi chạy nó kiểm RAM trống trên 17 GB và đĩa trống trên 23 GB; thiếu thì bỏ đêm đó và ghi lý do. Được: SIEM thật không ngừng lúc nào. Mất: bạn phải đóng trình duyệt và IDE trước khi ngủ; quên là mất một đêm trong 28.
- **B.** Bản dùng hằng ngày tắt từ 01:00 tới 07:00. Được: đêm nào cũng chạy được. Mất: sáu giờ mỗi đêm không ai canh. Nguồn có đệm thì gửi bù, thiết bị gửi UDP mất hẳn phần đó, cảnh báo ban đêm tới sáng mới ra.
- **C.** Chạy đêm phá trên GitHub Actions. Được: không đụng máy của bạn, không có "đêm máy tắt". Mất: runner chỉ có 16 GB RAM, 14 GB đĩa, nên phải cắt bộ thử xuống còn từng hệ một; đêm đó không còn là "mọi hệ cùng lúc" như kế hoạch.

➡️ **Đề nghị: A**, vì SIEM tắt đúng ban đêm là điều tệ nhất với một SIEM. **Cái mất:** 28 đêm được tính có thể trải trên nhiều hơn 28 ngày. CI vẫn chạy bài phá từng hệ, nhưng không tính vào 28.

**G4-3. Thế nào là một đêm được tính, và sửa mã giữa chừng thì đếm lại không?** Kế hoạch ghi "28 đêm phá liền nhau, không tính đêm máy tắt". Còn thiếu: đêm chạy dở, và đêm thứ 12 bạn đẩy một commit sửa chính tả.

- **A.** Đêm được tính khi: phá ít nhất 4 giờ, mỗi kiểu phá ít nhất 10 lần, bộ kiểm chạy xong và bắt được lỗi cài sẵn. Đêm không đủ thì bỏ qua, không làm đứt chuỗi. Chạy trên `main` mới nhất. Vi phạm thì sửa, thêm test, **đếm lại từ 0**. Bảy đêm cuối ghim đúng commit sẽ gắn tag. Được: mã mới của giai đoạn 5 bị phá ngay từ đêm đầu; lỗi lộ sớm. Mất: 28 đêm trải trên nhiều phiên bản, chỉ bảy đêm cuối nói về đúng bản phát hành.
- **B.** Ghim một commit suốt 28 đêm. Được: câu "28 đêm" nói về đúng một bản. Mất: sửa một dòng cũng về 0, và mã mới không ai phá suốt thời gian đó.
- **C.** Như A, nhưng vi phạm chỉ trừ đêm đó, không đếm lại. Được: xong sớm. Mất: "liền nhau" không còn nghĩa gì; một lỗi hiếm có thể lọt vào tag.

➡️ **Đề nghị: A**, vì mục đích của các đêm là tìm lỗi, và lỗi nằm ở mã mới. Giai đoạn 5 bắt đầu được trong lúc đếm, nhưng `v0.4.0` chỉ gắn khi đủ. **Cái mất:** một lỗi ở đêm 27 là chạy lại đủ 28 đêm. Bộ kiểm báo nhầm (sản phẩm đúng) thì đêm đó không tính, không về 0, và phải có bằng chứng bạn đã xem.

**G4-4. PostgreSQL mất cả hai bản dự phòng thì sao?** ADR-0028 chọn ngừng ghi và ghi "người viết chọn, cần xem". Ví dụ: 02:00, `pg-2` và `pg-3` cùng hỏng; `pg-1` vẫn khoẻ.

- **A.** Ngừng ghi cho tới khi có một bản dự phòng. Được: cảnh báo nào đã báo cho người trực thì không bao giờ biến mất. Mất: từ 02:00 không có cảnh báo mới, không email, không đăng nhập được. Log vẫn nhận, luật tính bù sau.
- **B.** Tự hạ xuống một bản sau 5 phút, kèm báo động đỏ. Được: phát hiện chạy tiếp. Mất: `pg-1` chết tiếp trong lúc đó là mất mọi cảnh báo và dòng kiểm toán ghi sau 02:05, kể cả cái đã gửi email. Khác ADR-0028, cần ADR mới.

➡️ **Đề nghị: A**, cộng một mục trong runbook để **người** hạ xuống một bản khi chấp nhận rủi ro đó. **Cái mất:** một khoảng mù cho tới khi có người dậy. Chuông canh ngoài (2.9) phải kêu ở ca này; đó là một bài thử của 4.4.

**G4-5. Bản một máy có tầng lạnh S3 không?** Một máy một ổ thì "tầng lạnh" chỉ có nghĩa khi S3 nằm ở chỗ khác. Theo ước lượng 162 byte mỗi sự kiện, 90 ngày ở 10 EPS là 13 GB; ở 100 EPS là 126 GB, chuyển 60 ngày sau sang S3 thì còn 42 GB.

- **A.** Tắt mặc định ở `single`; khai địa chỉ S3 thì bật. Không có S3 thì cả 90 ngày nằm trên ổ chính. Được: cài xong không cần kho đối tượng, bớt một thứ có thể chết. Mất: ổ chính phải đủ chỗ cho 90 ngày, không đủ thì bạn phải rút hạn tìm ngay.
- **B.** Bắt buộc, dùng luôn kho đối tượng của giai đoạn 2. Được: ổ chính cần ít chỗ hơn khoảng ba lần. Mất: kho đó là ổ cắm ngoài hay dịch vụ thuê thì lúc nó vắng mặt, tìm quá 30 ngày lỗi, và có thể cả bảng không lên (việc thử số 6).

➡️ **Đề nghị: A**, vì nơi nhỏ có ít log và một ổ. **Cái mất:** NFR-25 "tìm ngay 3 tháng" ở `single` phụ thuộc cỡ ổ, và trang sức khoẻ phải nói thẳng còn giữ được mấy ngày.

**G4-6. Ai xoá sự kiện hết hạn khỏi ClickHouse?** Hôm nay, và cả nháp giai đoạn 0, DDL giao cho TTL của ClickHouse (`expires_at DELETE`).

- **A.** Việc `vòng đời` trong `jobs`: kiểm bản kê, rồi `DROP PARTITION` theo ngày. Được: phần chưa xuất Parquet không bao giờ bị xoá; đồng hồ của một máy nhảy tới năm 2030 thì không mất gì; thử được bằng đồng hồ giả. Mất: `jobs` cần một tài khoản có quyền xoá; `jobs` dừng lâu thì đĩa đầy dần.
- **B.** Giữ TTL. Được: không viết gì, tự chạy. Mất: ClickHouse xoá theo giờ của chính nó, không biết dải nào đã vào bản lưu. Giờ sai là xoá sạch, và việc xoá đó không hoàn lại được.

➡️ **Đề nghị: A**, vì B là chỗ duy nhất trong hệ thống mà một đồng hồ sai xoá được dữ liệu. TTL vẫn dùng để **chuyển** sang lạnh, vì chuyển nhầm thì sửa được. **Cái mất:** thêm một tài khoản nguy hiểm; nó chỉ dùng cho việc này và có dòng kiểm toán. Bạn dùng hằng ngày từ 3B, nên có thể kéo riêng phần này về khối 2.3 nếu muốn yên tâm sớm.

**G4-7. "Giữ theo yêu cầu" giữ bằng cách nào?** Ví dụ: công văn yêu cầu giữ log từ 01/12 tới 07/12/2026 trong 24 tháng, trong khi bản lưu tự hết hạn sau 12 tháng bằng quy tắc của bucket, nơi siem-go không có quyền sửa.

- **A.** Chép các tệp của bảy ngày đó sang một bucket riêng không có quy tắc hết hạn. Được: chỉ cần đọc và ghi, chạy trên mọi kho đối tượng; so lại được băm. Mất: tốn chỗ gấp đôi cho phần bị giữ; ai cầm khoá quản trị của kho vẫn xoá được.
- **B.** Khoá tại chỗ bằng Object Lock (legal hold). Được: không chép; quản trị viên cũng không xoá được, nếu kho làm đúng. Bucket của 2.3 đã định tạo kèm khoá. Mất: tuỳ từng kho đối tượng; với SeaweedFS chưa thử.

➡️ **Đề nghị: A**, vì lời hứa giữ log không nên phụ thuộc một tính năng chưa kiểm. **Cái mất:** không chống được người có khoá quản trị. 1.0 chỉ hứa hai điều đã thử: khoá của siem-go không xoá được, và sửa một byte thì bị phát hiện. SeaweedFS thử đạt (việc số 10) thì ghi vào runbook như một lựa chọn. Khác ADR-0026 ("khoá tệp trong bucket lưu"), cần ADR mới.

**G4-8. Có dựng thử Kubernetes thật không, hay chọn máy ảo luôn?** Kế hoạch ghi "chọn sau khi đã dựng tay cả hai kiểu".

- **A.** Dựng thử có giới hạn: từng hệ một, một node, chỉ tới khi chạy xong bài giết tiến trình và điền đủ bảng ở 4.7. Được: ADR dựa trên số đo của cả hai. Mất: khoảng ba ticket và 6 GB image cho thứ có thể bỏ đi.
- **B.** Chọn máy ảo luôn, không dựng Kubernetes. Được: đỡ việc, bớt đĩa. Mất: khác kế hoạch; người dùng đã có Kubernetes thì ta không biết trả lời gì.
- **C.** Hỗ trợ cả hai. Được: hợp mọi nơi. Mất: hai bộ runbook, hai bộ đêm phá, một người làm. Không nuôi nổi trước 1.0.

➡️ **Đề nghị: A**. Tôi đoán máy ảo sẽ thắng, vì cài không cần mạng và ít thứ phải hiểu hơn, nhưng đoán thì chưa đủ để viết ADR. **Cái mất:** công dựng Kubernetes có thể bỏ đi. Dòng 7 của bảng tiêu chí chỉ bạn trả lời được: người sẽ cài siem-go có sẵn Kubernetes không?

### Vòng 2

**G4-9. Đang chạy `single`, muốn lên `cluster` thì đi đường nào?** Phụ thuộc G4-1.

- **A.** Dựng cụm mới trống, khôi phục PostgreSQL (giữ nguyên `install_id`), trỏ nguồn sang cụm mới, nạp lịch sử từ Parquet sau. Được: dùng lại 2.4 và 2.5, thứ được thử hằng tuần; máy cũ còn nguyên để quay về. Mất: lịch sử về dần, trong lúc đó tìm dữ liệu cũ bị thiếu và phải có cờ.
- **B.** Thêm bản sao vào hệ đang chạy. Được: không có lúc nào thiếu lịch sử. Mất: ba quy trình riêng (tăng bản sao topic, thêm bản sao kho, thêm bản dự phòng), mỗi cái một runbook và một bộ thử, làm trên bản dữ liệu duy nhất đang có.

➡️ **Đề nghị: A**. Khi đó giai đoạn 4 không phải viết đường chuyển nào; bộ cài ở 5.2 dùng lại lệnh khôi phục. **Cái mất:** bạn cần chỗ cho cả hai hệ trong lúc chuyển.

**G4-10. `flush.messages=1` vượt 50 ms trên máy này thì `cluster` bật hay tắt?** Phụ thuộc số đo ở 4.1. Dưới 50 ms thì ADR-0021 đã định: bật. Còn khi vượt, ba broker ở đây chung một ổ nên số đo xấu hơn ba máy thật.

- **A.** Tắt, đo lại ở giai đoạn 7. Được: nhận log nhanh. Mất: tới lúc đó, ba máy mất điện cùng lúc có thể mất vài giây đã trả 200. ADR-0021 đã nói rõ điều này nằm ngoài lời hứa.
- **B.** Bật bất kể số đo. Được: 200 nghĩa là đã nằm trên đĩa ở hai máy. Mất: mỗi yêu cầu chờ lâu hơn; bên gửi không gom lô có thể nghẽn.

➡️ **Đề nghị: A**, vì `cluster` chỉ được hứa với ba nguồn điện riêng. `single` luôn bật, không đổi. **Cái mất:** ba máy cắm chung một ổ điện thì cúp điện là có thể mất vài giây cuối; bộ cài phải hỏi câu "ba máy có chung nguồn điện không".

**G4-11. 28 đêm chạy trên nền nào?** Phụ thuộc G4-8 và kết quả 4.7.

- **A.** Chờ ADR nền xong rồi mới đếm, và đếm trên nền đã chọn. Được: 28 đêm nói đúng về thứ sẽ giao cho người dùng. Mất: đêm đầu tiên được tính muộn hơn. Nếu chọn Kubernetes thì cần thêm khoảng 2 GB RAM, tức 18 GB.
- **B.** Đếm ngay trên Compose, song song với 4.7. Được: bắt đầu sớm. Mất: nếu 4.7 chọn Kubernetes thì các đêm đó không nói gì về operator, phải đếm lại.

➡️ **Đề nghị: A**, nhưng vẫn **chạy** đêm từ sau 4.2 để tìm lỗi sớm, chỉ là chưa đếm. **Cái mất:** `v0.4.0` ra muộn hơn so với B nếu cuối cùng vẫn chọn máy ảo.

## 10. Được phép nói

Thêm vào các câu của giai đoạn trước:

> "Chạy tiếp khi một tiến trình của bất kỳ hệ nào chết. Chưa thử với ba máy thật."

Chỉ dùng sau khi đủ 28 đêm. Chưa được dùng chữ "HA", "sẵn sàng 99,9%" hay "chịu được mất một máy"; những câu đó thuộc giai đoạn 7 ([ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md)). "WORM" và "không ai xoá được" cũng chưa được dùng.
