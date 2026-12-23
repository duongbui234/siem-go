# Giai đoạn 7: Ba máy thật

**Trạng thái:** Nháp để grill (23/12/2026). Chưa có mã.

**Cần xong trước:** giai đoạn 6 (`v1.0.0` đã có tag) và tám điều kiện ở mục 3. **ADR:** [0020](../adr/0020-san-pham-ha-mot-to-chuc.md), [0021](../adr/0021-kafka-la-diem-ben.md), [0025](../adr/0025-clickhouse-hai-ban-sao.md), [0026](../adr/0026-tang-luu-tru-va-sao-luu.md), [0028](../adr/0028-postgresql-ba-may.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md). **Tag khi xong:** `v1.1.0`.

## 1. Xong thì bạn làm được gì

- Nói "chịu được mất một máy ở X EPS" (EPS là số dòng log mỗi giây) và trỏ tới biên bản có ngày, mã commit, số đo. Đây là lần đầu dùng được chữ **HA**.
- Biết ba con số mà lab trên một máy không cho được: cắt điện một máy thì bao lâu hệ chạy lại, UDP mất bao nhiêu gói, và mất cả ba máy thì bao lâu dựng lại.
- Biết giới hạn của ba máy: 10.000 EPS trong một giờ thì chịu được hay gãy ở đâu.
- Nếu làm khối 7.4: nói thêm "Sẵn sàng 99,9%".

Giai đoạn này không thêm tính năng. Nó tốn tiền thật, khoảng **145 USD** cho 7.1 đến 7.3 và **2.100 tới 4.700 USD** cho 7.4 (mục 5, "Tiền").

Kết quả trong mọi khối lệnh của tệp này là **dự kiến**, chưa chạy.

```sh
make cloud-up                    # 3 máy ở 3 khu vực, máy thứ tư tạo tải
#   khu vực                       3 khác nhau        đạt
#   trễ giữa hai máy xa nhất      1,1 ms             đạt (hạn 5 ms)
#   ghi đĩa có fsync, p99         3 ms               đạt (hạn 10 ms)
#   giờ tự xoá                    21:00 hôm nay      đã đặt trên cả 4 máy

make cloud-drill NAME=cut-each EPS=3000
#   cắt A   mất 0   chạy lại sau 52 giây   UDP mất 1.240 gói, 1 trong 3 nguồn
#   cắt B   mất 0   chạy lại sau 47 giây   UDP mất 1.105 gói, 1 trong 3 nguồn
#   cắt C   mất 0   chạy lại sau 14 giây   UDP mất 1.180 gói, 1 trong 3 nguồn

make cloud-down                  # xoá hết, rồi hỏi lại nhà cung cấp
#   còn sót: 0 tài nguyên
```

## 2. Hôm nay có gì

| Có trong mã | Còn thiếu |
|---|---|
| `cmd/loggen`, `internal/loggen`: bốn nguồn log, bốn kịch bản tấn công, `-seed`, `-rate`, tệp đáp án | Chỉ gửi qua **một** kết nối syslog TLS. HTTP tới ở 1.4, nhịp cố định ở 5.3, sổ các câu trả lời ở 4.6. UDP có đánh số gói thì chưa khối nào làm |
| `internal/loggen/generator.go`: phát mỗi 10 ms, chỉ bù tối đa 1 giây (`maxCatchUp`) | Bị chặn lâu hơn 1 giây thì phần còn lại không được sinh ra. Lúc cắt máy, tải tự tụt mà không ai thấy |
| `deploy/lab/compose.yaml`: ba broker Kafka có `broker.rack` riêng, ba bản sao | Cả ba chung một máy, một đĩa. Một ClickHouse, một PostgreSQL |
| `internal/platform/kafkax`: producer `acks=all` | Chưa từng chạy khi broker ở máy khác, có trễ mạng thật |
| `internal/ingest/gateway.go`: hạ `/readyz` khi Kafka nghẽn 30 giây (TD-19) | Sửa ở 0.6. Chưa sửa mà lên ba máy thì cả ba cùng rời cân bằng tải |
| Không có gì để dựng máy thuê, không có `install.profile` | Tới từ 0.5, 4.6, 4.7, 5.2 |

## 3. Làm và không làm

**Điều kiện để bắt đầu.** Thiếu một điều thì chưa thuê:

1. `v1.0.0` đã có tag, và có lý do cần chữ HA: một nơi định cài ba máy, hoặc bạn muốn nói câu đó (G7-1).
2. Bộ phá đêm của 4.6 đạt 28 đêm liền.
3. Kiểu `cluster` của 5.2 cài được bằng ba nhóm container, có mTLS (5.1).
4. Đã chọn nền triển khai (4.7) và quyết `flush.messages` (4.1).
5. Có số đo thật về EPS mỗi nhân CPU và byte mỗi sự kiện (5.3), thay cho phần "đoán" ở bảng cỡ máy.
6. **Tổng duyệt:** toàn bộ kịch bản của ngày thuê đã chạy trọn hai lần trên kiểu `lab`, không ai phải sửa tay.
7. Nhà cung cấp đã cấp đủ hạn mức. AWS cho tài khoản mới [5 vCPU loại Standard](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-instance-quotas.html), còn ta cần 28.
8. Bạn đã duyệt trần tiền (G7-5).

**Làm:**

- Dựng, kiểm và xoá ba máy bằng một lệnh; mọi máy có giờ tự xoá.
- Bộ tạo tải và bộ phá ở máy thứ tư, dùng lại `siem-chaos` của 4.6.
- Cắt máy, cắt mạng, mất đĩa, mất cả ba; biên bản cho từng bài, kể cả bài hỏng.

**Không làm:**

- Đưa log thật lên máy thuê. Chỉ dùng log sinh ra.
- Nhiều shard ClickHouse (chia dữ liệu ra nhiều cụm máy): xem lại sau khi biết số ở 10.000 EPS, theo ADR-0025.
- Hai vùng cùng chạy một lúc: ngoài phạm vi. Mất cả vùng thì dựng lại từ sao lưu.
- Sửa lỗi lớn khi máy đang tính tiền: chép hiện trường, xoá máy, sửa trong lab.

## 4. Đi theo một ví dụ

Tải 3.000 EPS, trong đó 300 gói UDP mỗi giây từ ba tường lửa giả. Máy A đang giữ PostgreSQL chính, một HAProxy, và là leader của một phần ba số partition. Lô `b-90412` có 100 dòng. Bộ cân bằng tải của nhà cung cấp, viết tắt là LB, đứng trước. Bộ tạo tải là `siem-chaos` ở máy thứ tư.

```text
10:00:00,90  siem-chaos gửi b-90412            → LB → HAProxy ở A → ingest ở A
10:00:00,95  ingest ở A ghi vào Kafka          → B và C đã có bản sao, A chưa kịp trả 200
10:00:01,00  cắt điện A                        → không có câu trả lời
             nhánh chạy: kết quả "unknown"     → giữ lô, gửi lại đúng mã, đúng từng byte
10:00:06     hết hạn chờ 5 giây, gửi lại       → LB vẫn chọn A, lại hết hạn
10:00:10     broker A hết phiên 9 giây         → B và C làm leader thay; ghi tiếp với hai bản
10:00:12     LB thấy A hỏng hai lần liền       → bỏ A
10:00:13     gửi lần ba                        → HAProxy ở B → ingest ở B → Kafka → 200
             lịch sử: b-90412, 100 dòng, "ok"  → từ đây lô này PHẢI có trong kho
10:00:40     PostgreSQL ở B lên làm chính      → đăng nhập lại được
10:00:41     quyền chạy của jobs ở A đã hết hạn → jobs ở B nhận được, vì PostgreSQL đã về; tính bù
10:00:46     nhóm Kafka chia lại partition     → normalizer, event-sink ở B nhận phần của A
10:00:53     đủ bốn dấu hiệu ở 7.2             → "chạy lại" = 52 giây, hạn 120
11:00:00     bật lại A                         → A chép bù; bấm giờ tới khi đủ ba bản sao

b-90412 nằm hai lần trong Kafka → cùng token, mã lô, số dòng → cùng 100 event_id
đếm trong kho theo event_id khác nhau          → 100, không phải 200
tường lửa 1 (LB ghim vào A)                    → mất khoảng 1.100 gói UDP
tường lửa 2, 3 (LB ghim vào B, C)              → mất 0 gói
```

- **Nhánh không chạy:** 503, vì vẫn còn hai broker theo kịp. Khoảng hở của luật, vì chậm chưa tới một phút. Khôi phục từ sao lưu, vì còn hai máy.
- **Vì sao một tường lửa mất hết còn hai cái kia không mất gì:** LB chia UDP theo địa chỉ và cổng của hai đầu. Tường lửa gửi từ một cổng cố định thì mọi gói của nó đi về một máy.
- Các mốc 9, 30 và 45 giây lấy từ cấu hình và ADR. Bài thử sinh ra để thay chúng bằng số đo.

## 5. Các lát, theo thứ tự làm

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| 7.1 | Dựng, kiểm, xoá máy; máy tạo tải và bộ đối chiếu | Điều kiện ở mục 3 | 2 |
| 7.2 | Cắt máy, cắt mạng, mất đĩa (**đợt thuê 1**) | 7.1 hai ticket đầu | 4 |
| 7.1 | Ba mốc tải (**nửa đầu đợt thuê 2**) | 7.2 đạt | 1 |
| 7.3 | Mất cả ba, dựng lại ở vùng khác (**nửa sau đợt thuê 2**) | 7.1 | 2 |
| 7.4 | Chạy ba tháng | 7.1–7.3 đạt, G7-1 | 3 |

Tổng 12 ticket. Cắt máy đi trước thử tải 24 giờ vì nó rẻ hơn và dễ lộ lỗi hơn: hỏng ở đợt 1 thì chưa tốn tiền đợt 2.

Kế hoạch cũ không ghi khái niệm Go cho giai đoạn 7. Các dòng "Bài học Go" dưới đây là đề nghị mới.

### Cỡ máy

Đĩa tính từ [kien-truc.md mục 6](../kien-truc.md#cỡ-máy), giữ đủ 72 giờ trong Kafka và 30 ngày nóng. CPU và RAM là **đoán**, sẽ thay bằng số đo ở 5.3.

| Tải đều | Kafka, mỗi máy | ClickHouse nóng, máy A và B | CPU, RAM mỗi máy | Ba máy mỗi giờ | Đĩa cả ba máy mỗi tháng |
|---|---|---|---|---|---|
| 1.000 EPS | 0,32 TB | 0,6 TB | 8 vCPU, 32 GB | 1,30 USD | 210 USD |
| 3.000 EPS | 0,97 TB | 1,85 TB | 8 vCPU, 32 GB | 1,30 USD | 640 USD |
| 10.000 EPS | 3,2 TB | 6 TB | 16 vCPU, 64 GB trở lên | 2,59 USD | 2.070 USD |

Giá là của AWS Singapore. Đợt thuê ngắn không cần đĩa cỡ này. Đợt 2 nhận khoảng 176 triệu sự kiện, tức 154 GB Kafka mỗi máy và 30 GB ClickHouse mỗi bản, nên mỗi máy thuê: 300 GB cho Kafka, 128 GB cho ClickHouse (A và B), 64 GB cho hệ điều hành và PostgreSQL, ba đĩa riêng.

### Tiền

Tra ngày 23/12/2026, giá theo giờ không cam kết, chưa thuế. Quy đổi 1 USD = 26.072 đồng.

| | [AWS Singapore](https://aws.amazon.com/ec2/pricing/on-demand/) | [Azure Southeast Asia](https://prices.azure.com/api/retail/prices) (Singapore) | [VNG Cloud TP.HCM](https://vngcloud.vn/product/vserver) |
|---|---|---|---|
| Máy 8 vCPU, 32 GB | 0,432 USD/giờ (m6a.2xlarge) | 0,432 USD/giờ (D8as_v5) | Từ 2.858.400 đồng; trang không ghi đơn vị thời gian, hiểu là một tháng |
| Đĩa mỗi GB-tháng | [0,096 USD](https://aws.amazon.com/ebs/pricing/) (gp3) | Khoảng 0,096 USD (Premium SSD v2) | Chưa biết |
| Dữ liệu giữa hai khu vực | 0,01 USD/GB, **tính cả hai chiều** | [Miễn phí](https://learn.microsoft.com/en-us/azure/reliability/availability-zones-overview) | Chưa biết |
| Ba khu vực | Có | Có | [Có](https://docs.greennode.ai/vn/gioi-thieu-chung/vng-regions-and-availability-zones), nhưng mỗi mạng riêng nằm trong một khu vực, phải nối ba mạng |
| Kho nói S3 | Có | [Không](https://learn.microsoft.com/en-us/answers/questions/1183760/s3-api-support-over-azure-blob-storage), phải thuê thêm ở nơi khác | Có, chỉ ở một trong ba khu vực |
| Cắt máy không qua tắt êm | [`--skip-os-shutdown`](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-stop-methods.html) | [`--skip-shutdown`](https://learn.microsoft.com/en-us/cli/azure/vm) | Chưa biết |
| Đợt 1 (13 giờ) | 32 USD | 23 USD | Chưa tính được |
| Đợt 2 (52 giờ) | 110 USD; 178 với máy 16 vCPU | 95 USD | Chưa tính được |
| **7.4**, 90 ngày ở 1.000 EPS, máy 8 vCPU | 4.700 USD (122 triệu đồng) | 4.000 USD (105 triệu đồng) | Riêng tiền máy khoảng 26 triệu đồng, nếu đúng là giá tháng |
| 7.4, máy 4 vCPU | 3.300 USD (86 triệu đồng) | 2.600 USD (68 triệu đồng) | Chưa tính được |

Google Cloud Singapore cùng tầm giá ([0,417 USD/giờ](https://cloud.google.com/products/compute/pricing/general-purpose) cho máy 8 vCPU, 32 GB); chưa tính trọn vì chưa chắc giá đĩa.

Tổng trước 7.4 ở AWS: thuê thử 1,3 + đợt 1 32 + đợt 2 110, khoảng **145 USD** (3,8 triệu đồng). Số này tính với dòng log 1 KB và có máy tạo tải.

### 7.1 Thử tải

**Việc:** thử tải 1.000 EPS đều 24 giờ, 3.000 EPS trong 1 giờ, 10.000 EPS trong 1 giờ. Mốc cuối để biết giới hạn, chưa phải lời hứa. Thêm hai việc bảng cũ không ghi:

- NFR-24 đòi chịu tải **khi đang thiếu một máy**: một giờ ở 3.000 EPS (trong 7.2) và một đêm ở 1.000 EPS với hai máy.
- Đo lại `flush.messages=1` trên ba đĩa thật, nếu 4.1 đã để nó tắt vì vượt 50 ms (G4-10).

**Chỗ chạm:** `deploy/cloud/` (mới, tệp OpenTofu), `Makefile`, `cmd/siem-chaos`, `internal/chaos`, `internal/loggen`.

**Hợp đồng:**

```text
make cloud-up [TTL=14h]      dựng, kiểm cổng 1, đặt giờ tự xoá; in tệp may.yaml cho siemctl install --profile cluster
make cloud-drill NAME=<bài> EPS=<số>
make cloud-down              xoá, rồi liệt kê lại theo nhãn; còn sót thì mã thoát 1
```

- **OpenTofu** dựng và xoá, vì [`tofu destroy`](https://opentofu.org/docs/cli/commands/destroy/) xoá đúng những thứ nó đã tạo.
- **Giờ tự xoá nằm trong từng máy,** là giờ tuyệt đối nên khởi động lại vẫn còn. Đặt [`InstanceInitiatedShutdownBehavior=terminate`](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_ChangingInstanceInitiatedShutdownBehavior.html) và đĩa xoá theo máy. Không dựa vào báo động tiền: AWS Budgets [cập nhật cách nhau 8–12 giờ](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html).
- **Cổng vào** chỉ mở cho máy tạo tải và người vận hành. Bạn mở tài khoản và giữ khoá đám mây; khoá không vào repo. Máy thứ tư chỉ có quyền dừng và bật ba máy mang nhãn của đợt này.
- **Kho đối tượng ở vùng khác** ngay từ đầu, để 7.3 đọc được.
- **Không bao giờ bỏ lô:** gửi lại cùng mã tới khi có 200, nên cuối bài tập đã gửi phải bằng tập trong kho. Khối 1.4 thoát sau 15 phút; ở đây hạn đó phải chỉnh được, tới 2 giờ.
- **Đối chiếu theo phút.** Đợt 2 có 176 triệu sự kiện, gấp 16 lần một đêm của 4.6. So số `event_id` khác nhau và XOR của chúng trong từng phút; phút nào lệch mới so từng mã. XOR (cộng bit không nhớ) thu cả tập thành một số, không phụ thuộc thứ tự.
- **UDP** ghi số thứ tự trong từng gói, để đếm được mất bao nhiêu và mất liền bao lâu.
- **Cỡ dòng** theo log thật đo ở 5.3; chưa có số thì 1 KB. Dòng `loggen` hôm nay chỉ 314 byte, dùng nguyên thì EPS đẹp giả. Biên bản ghi cả MB mỗi giây.

**Khi hỏng:** máy tạo tải không theo kịp nhịp thì lần đo bị loại, như 5.3. Dựng máy lỗi giữa chừng thì `cloud-down` vẫn xoá được phần đã dựng.

**Test:**

- `TestCompare_XORFindsOneMissing_INV01`: bỏ một `event_id` trong một triệu, đối chiếu chỉ ra đúng phút và đúng mã.
- `TestCluster_Load24h_1000EPS_NFR24`, `TestCluster_Load1h_10000EPS`, `TestCluster_SearchDuringLoad_NFR21`: chạy trên máy thuê, build tag `cluster`.
- Chạy lại ca nano số 8: dừng `event-sink` thì tuổi của bản ghi chưa vào kho phải tăng và có báo động.

**Bài học Go:** build tag để tách bài thử tốn tiền khỏi `make test`; gộp histogram của 60 goroutine rồi mới lấy p99, vì trung bình của các p99 là số vô nghĩa. Tag `cluster` giống một cấu hình Jest riêng cho e2e, nhưng tệp thiếu tag thì không được biên dịch.

**Xong khi:** biên bản có ba mốc tải, số thiếu 0 ở mốc 1.000 và 3.000, và `make cloud-down` in "còn sót: 0".

### 7.2 Cắt máy, cắt mạng

**Việc:** cắt từng máy lúc tải đỉnh; cắt hai máy; cắt mạng giữa các máy (F-19). Bốn ticket: kiểu phá cho máy thật và bốn dấu hiệu; cắt một và hai máy; cắt mạng, mất đĩa, mất điện cả ba; chạy đợt 1 và viết biên bản.

**Chỗ chạm:** `internal/chaos` (hiện thực mới của `Fault`), `deploy/cloud/`, `docs/van-hanh/bien-ban/`, [mo-hinh-de-doa.md](../mo-hinh-de-doa.md) (T-30: thêm một chặng LB của nhà cung cấp).

**Hợp đồng:** "chạy lại" là cả bốn dấu hiệu cùng đạt trong 120 giây, kể từ câu trả lời cuối cùng của máy bị cắt, đo ở máy thứ tư:

| Dấu hiệu | Đo bằng |
|---|---|
| Nhận log hết lỗi | 10 giây liền không 5xx, không lỗi kết nối |
| Tìm thấy sự kiện mới | Sự kiện thử của 2.6, gửi mỗi 10 giây |
| Luật ra cảnh báo | Sự kiện thử khớp một luật thử |
| Đăng nhập được | Một phiên mới qua API |

Ba kiểu phá, đều là `Fault` của 4.6:

| Kiểu | Làm bằng | Không dùng |
|---|---|---|
| Cắt điện | API của nhà cung cấp, bỏ bước tắt êm | `poweroff` trong máy: hệ điều hành ghi nốt bộ nhớ đệm nên không giống mất điện, lại kích hoạt tự xoá máy |
| Cắt mạng | `nft` trong từng máy, cả hai chiều, chừa cổng quản trị | Security group của AWS: đổi luật thì [kết nối đang mở vẫn chạy tiếp](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html) |
| Mất hẳn đĩa | Xoá máy và đĩa, dựng máy trống thay | Xoá thư mục dữ liệu: tiến trình còn giữ tệp mở |

**Một tiêu chí cũ phải đọc lại.** Kế hoạch cũ ghi "cắt hai máy: 503". ADR-0030 chỉ đặt HAProxy ở A và B. Cắt đúng cặp đó thì không còn ai trả lời, người gửi thấy lỗi kết nối chứ không thấy 503. Hai cặp còn lại thì có 503. Điều phải giữ ở **cả ba cặp** là không có 200 giả: mỗi lô đã `ok` đều tìm thấy sau khi bật máy lại. Xem G7-3.

**UDP khi địa chỉ đổi máy.** Nhiều đám mây chặn VRRP, giao thức keepalived dùng để chuyển địa chỉ ảo:

- [Azure không cho multicast và broadcast](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-faq).
- [Google Cloud bỏ qua gói ARP báo trước](https://docs.cloud.google.com/architecture/patterns-for-floating-ip-addresses-in-compute-engine).
- Ở AWS [mỗi subnet nằm trọn trong một khu vực](https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html), nên địa chỉ không sang khu vực khác được.

Vì vậy trên máy thuê, địa chỉ chung do LB của nhà cung cấp giữ (G7-4). LB của AWS [kiểm nhanh nhất 5 giây một lần, hỏng hai lần mới loại](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html), tức khoảng 10 giây, chậm hơn 3,6 giây của keepalived. Công bố hai số riêng: keepalived đo ở 3C.1, LB đo ở đây.

**Khi hỏng, và test của từng dòng:**

| Chuyện | Mong đợi | Test (tiền tố `TestCluster_`) |
|---|---|---|
| Mất một máy; riêng A tắt một giờ | Bốn dấu hiệu trong 120 giây, mất 0 | `CutEachHost_3000EPS_NFR22_NFR24_INV13` |
| Mất hai máy, ba cặp | Không 200 nào; bật lại một máy thì tự nhận tiếp | `CutTwoHosts_NoFalse200_INV01` |
| A đứt khỏi B và C | `ingest` ở A không trả 200; B và C chạy tiếp | `PartitionOneHost_INV14` |
| A không thấy B, C thấy cả hai | Không có hai PostgreSQL cùng nhận ghi | `PartialPartition_OnePrimary` |
| Rớt 5% gói | Chậm, không mất, không đổi leader liên tục | `PacketLoss5_INV01` |
| B mất hẳn đĩa | Người làm chỉ đọc runbook 4.3 mà dựng lại được | `LoseDiskB_Runbook` |
| Cả ba mất điện cùng lúc | Ngoài lời hứa: đếm và công bố. Bằng 0 nếu `flush.messages=1` đang bật | `AllPowerLoss` |
| Cả hai ClickHouse chết | Tìm kiếm trả lỗi, không trả bảng rỗng (ca nano số 12) | `SearchDuringOutage_INV06` |

Sau mỗi bài, bộ kiểm K1–K9 của 4.6 chấm. Hai ý của báo cáo AiSOC cũng được thử lại ở đây: đi qua đúng cửa mà người dùng dùng (ý 1), và consumer tự sống lại khi Kafka về sau nó (ý 4).

**Bài học Go:** một interface nhỏ có hai hiện thực, container và máy thật, để cùng một kịch bản chạy ở cả hai nơi. Kiểu của Go khớp interface chỉ vì đủ hàm, không cần `implements`. Thêm đồng hồ đơn điệu: không trừ giờ của hai máy khác nhau để ra một khoảng thời gian.

**Xong khi:** biên bản đợt 1 có đủ ba máy, ba cặp, ba bài mạng, bài mất đĩa, bài mất điện cả ba; dòng "Cắt từng máy" đạt; các dòng "một máy" ở [kien-truc.md mục 5](../kien-truc.md#5-khi-một-phần-chết) mang số đo thay cho dự đoán.

### Danh sách việc theo giờ, đợt 1

Trước đó thuê thử 3 giờ bằng bốn máy 2 vCPU (khoảng 1,3 USD) để sửa lỗi dựng máy. Đợt 1 bắt đầu buổi sáng, có người ngồi suốt.

| Giờ | Việc | Đi tiếp khi |
|---|---|---|
| 0–1 | Dựng 4 máy, đo trễ mạng, đo fsync, lệch đồng hồ | **Cổng 1:** ba khu vực khác nhau, trễ dưới 5 ms, fsync p99 dưới 10 ms |
| 1–2 | Cài kiểu `cluster`, `siemctl doctor`, `siemctl smoke`, F-14 | **Cổng 2:** xanh trong 60 phút |
| 2–3 | 3.000 EPS, không phá gì: nửa giờ tắt, nửa giờ bật `flush.messages=1` | Có số nền; thiếu 0. p99 thêm dưới 50 ms thì để bật từ đây |
| 3–4 | Cắt C 10 phút, bật lại, chờ đủ ba bản sao | Đủ bốn dấu hiệu, thiếu 0 |
| 4–6 | Cắt A, giữ tắt một giờ ở 3.000 EPS, bật lại | Như trên |
| 6–7 | Cắt B 10 phút, bật lại | Như trên |
| 7–9 | Cắt hai máy: A+B, A+C, B+C, mỗi cặp 5 phút | Không 200 giả |
| 9–10 | Ba bài cắt mạng | Một PostgreSQL chính, thiếu 0 |
| 10–11 | B mất cả đĩa, dựng máy trống thay | Đủ hai bản ClickHouse |
| 11–12 | Cắt điện cả ba, bật lại | Đếm được số mất |
| 12–13 | Đối chiếu, chép số đo ra ngoài, `make cloud-down` | Còn sót 0 |

### Danh sách việc theo giờ, đợt 2

Bắt đầu 14:00 để phần cần người rơi vào ban ngày.

| Giờ | Việc | Đi tiếp khi |
|---|---|---|
| 0–2 | Dựng, cài, hai cổng như đợt 1 | Như đợt 1 |
| 2–26 | 1.000 EPS đều 24 giờ | Thiếu 0; mọi mức của mục 6 kien-truc đạt |
| 26–27 | 10.000 EPS một giờ | Ghi số, kể cả khi gãy |
| 27–28 | Đo thời gian đuổi kịp; 20 câu tìm mẫu (NFR-21) | Hết phần chưa đọc |
| 28–42 | Tắt một máy, 1.000 EPS qua đêm (NFR-24) | Thiếu 0 |
| 42–43 | Ghi mốc bản lưu mới nhất, **xoá cả ba máy và đĩa** | Kho đối tượng còn nguyên |
| 43–51 | Dựng lại ở vùng khác, bấm giờ (7.3) | Hai mốc, dưới 8 giờ |
| 51–52 | So bản kê, viết biên bản, `make cloud-down` ở cả hai vùng | Còn sót 0 |

### Khi nào dừng để không đốt tiền

- Chạm trần tiền ở G7-5: xoá hết, kể cả khi bài đang dở.
- Cổng 1 không đạt: đổi loại máy một lần, vẫn không đạt thì xoá.
- Cổng 2 quá 60 phút: xoá, sửa trong lab.
- Mất một sự kiện đã 200: dừng bài, chép log, metric và lịch sử ra kho đối tượng, xoá máy. Tìm lỗi trên máy đang tính tiền tối đa 2 giờ, và chỉ khi lỗi không dựng lại được trong lab.
- 10.000 EPS gãy thì **không** dừng: ghi mức gãy rồi hạ tải.

### 7.3 Mất cả ba

**Việc:** mất cả ba: dựng lại từ sao lưu ở nơi khác, bấm giờ. Khác 5.4 ở ba điểm: ba máy thay vì một, vùng khác thay vì cùng máy, và kho đối tượng là kho thật.

**Chỗ chạm:** `siemctl restore` (kiểu `cluster`), `deploy/cloud/` (thêm vùng), runbook trong `docs/van-hanh/`.

**Hợp đồng:** dùng lại tám bước và hai mốc của 5.4. Mốc 1: nhận log và đăng nhập được. Mốc 2: tìm được dữ liệu cũ, luật chạy. Đồng hồ bắt đầu khi xoá máy, gồm cả thời gian thuê máy mới. Người dựng lại chỉ có gói khôi phục, kho đối tượng và runbook.

**Khi hỏng:** gói khôi phục nằm trên máy đã xoá thì không dựng lại được; bài này phải bắt được lỗi đó. Quá 8 giờ thì ghi "chưa đạt NFR-23", không kéo dài.

**Test:** `TestCluster_RebuildOtherRegion_NFR23`: mất tối đa một giờ, có khoảng hở đúng đoạn mất (INV-06), nguồn cũ gửi tiếp được, cảnh báo cũ không ra lần hai (INV-05).

**Nói thật về cỡ:** đợt 2 chỉ có khoảng 30 GB Parquet. 30 ngày ở 1.000 EPS là 440 GB, cần 55 GB mỗi giờ mới vừa 8 giờ. Biên bản ghi GB mỗi giờ. Bài với đủ 440 GB chỉ có ở lần diễn tập của 7.4.

**Bài học Go:** chép song song có giới hạn bằng `errgroup.SetLimit`, giống `p-limit` của Node, thêm việc một lỗi thì huỷ `context` của cả nhóm.

**Xong khi:** biên bản có hai mốc giờ, khoảng mất dưới một giờ, số sự kiện khớp bản kê.

### 7.4 Ba tháng

**Việc:** chạy liên tục ba tháng, diễn tập mỗi quý. Tốn tiền thuê suốt ba tháng; bỏ khối này thì bỏ luôn câu "99,9%".

**Chỗ chạm:** `deploy/cloud/` (bỏ giờ tự xoá, thêm báo động tiền), bảng số liệu của 2.6, `docs/van-hanh/`, `README.md`.

**Hợp đồng, luật của đồng hồ:**

- Cần **ba cửa sổ 28 ngày liền nhau** đều đạt. Thuê 92 ngày: đủ ba cửa sổ và thấy được lần xoá đầu tiên của dữ liệu quá ba tháng.
- Mọi phút hỏng đều tính, kể cả diễn tập và nâng phiên bản. Ngân sách là 40 phút mỗi cửa sổ.
- Mất một sự kiện đã 200: đồng hồ về 0. Hết ngân sách: cửa sổ đó hỏng, đếm lại từ cửa sổ sau.
- Đo từ **hai** chỗ: ở cân bằng tải, và từ một máy nhỏ ở nhà cung cấp khác, vì LB chết thì nó không tự báo.

| Mức | Cách có số trong ba tháng |
|---|---|
| NFR-03, 04, 19, 20, 27 | Sự kiện thử và số đo của 2.6, đọc theo cửa sổ |
| NFR-05 | Đối chiếu lịch sử mỗi ngày |
| NFR-13, 17 | Mỗi ngày một kịch bản tấn công, và một luật cố ý hỏng luôn bật |
| NFR-21 | 20 câu mẫu mỗi giờ |
| NFR-22, 24 | Mỗi tháng cắt một máy ở 3.000 EPS |
| NFR-23 | Khôi phục hằng tuần (F-18), và **một** lần diễn tập quý dựng lại cả hệ với đủ 30 ngày dữ liệu |
| NFR-25 | Thấy thật: ngày 30 chuyển sang tầng lạnh, sau ngày 90 xoá. Mức 12 và 24 tháng vẫn chỉ có test đồng hồ giả của 4.5 |
| NFR-26 | Ít nhất một lần nâng phiên bản và một lần đổi chứng chỉ |

**Khi hỏng:** nhà cung cấp hỏng cả khu vực thì vẫn tính vào ngân sách, vì người dùng không quan tâm lỗi của ai. Báo động gửi qua kênh của 2.8; không ai xem trong 24 giờ thì ghi vào biên bản như một chỗ hỏng.

**Test:** `TestBudget_WindowMath_NFR19`: cửa sổ 28 ngày với đồng hồ giả, diễn tập được tính, mất một sự kiện thì về 0. Phần còn lại là vận hành, bằng chứng là biên bản hằng tháng.

**Bài học Go:** `testing/synctest` cho phép chạy 92 ngày trong vài mili giây. Jest có `useFakeTimers`, nhưng `synctest` còn biết khi nào mọi goroutine đã đứng yên.

**Xong khi:** ba biên bản hằng tháng và một biên bản quý nằm trong repo, mọi dòng của bảng trên đạt; bảng tiêu chuẩn ở khối 6.7 đổi các điều 4.5.1, 4.5.2, 4.10.6.3 từ "chưa đạt" sang đúng mức đã đo.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số này từ đâu |
|---|---|---|---|
| Tiền cho 7.1–7.3 | 300 USD | Xoá hết | G7-5; gấp đôi ước tính, đủ làm lại một lần |
| Tuổi máy | 14 giờ (đợt 1), 54 giờ (đợt 2) | Máy tự xoá | Độ dài lịch cộng 1–2 giờ |
| Trễ mạng giữa hai máy | 5 ms | Không chạy tiếp | ADR-0030 nói "dưới vài ms"; số 5 là đoán |
| fsync p99 | 10 ms | Đổi loại đĩa | Đoán; 4.1 cho số thật |
| Thời gian chạy lại | 120 giây | Bài không đạt | NFR-22 |
| Ghi Kafka khi mất một máy | 2 bản sao | Mất thêm một: từ chối ghi | ADR-0021 |
| Giữ lô chưa 200 | 2 giờ | Thoát mã 1, bài không đạt | Dài hơn mọi lần cắt trong lịch |
| Đĩa Kafka mỗi máy | 300 GB, đầy 90% thì 503 | Hạ thời gian giữ cho riêng đợt thử | 154 GB dữ liệu ở đợt 2, cộng dư |
| Dựng lại | 8 giờ | Ghi "chưa đạt" | NFR-23 |
| Ngân sách lỗi | 40 phút mỗi 28 ngày | Cửa sổ hỏng | NFR-19 |

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Cắt từng máy lúc 3.000 EPS | `make cloud-drill NAME=cut-each EPS=3000` | 0 mất, bốn dấu hiệu trong 2 phút, cả ba máy | F-19, NFR-05, NFR-22, NFR-24, INV-01, INV-13 |
| 2 | Cắt hai máy, đủ ba cặp | `make cloud-drill NAME=cut-two` | Không có 200 giả nào; còn HAProxy thì 503 | F-19, INV-01 |
| 3 | 1.000 EPS đều 24 giờ, rồi 14 giờ thiếu một máy | Đợt 2 | 0 mất, NFR-03 và NFR-21 đạt | NFR-24, NFR-21 |
| 4 | 10.000 EPS một giờ | Đợt 2 | Có số: chịu được, hoặc gãy ở đâu | |
| 5 | Cắt mạng giữa các máy | `make cloud-drill NAME=partition` | 0 mất, một PostgreSQL chính | F-19, INV-14 |
| 6 | PostgreSQL chính chết khi đang ghi cảnh báo | Nằm trong bài 1 | Cảnh báo đã báo xong còn đủ; `ingest` vẫn 200 | F-19, INV-15 |
| 7 | UDP khi địa chỉ đổi máy | Nằm trong bài 1 | Có số gói mất, công bố kèm loại LB | F-19 |
| 8 | Mất cả ba, dựng lại ở vùng khác | Đợt 2, 7.3 | Mất tối đa 1 giờ, chạy lại trong 8 giờ, kèm số GB | NFR-23 |
| 9 | Ba tháng nằm trong mọi mức ở [kien-truc.md mục 6](../kien-truc.md#6-yêu-cầu-và-cách-đo) | 7.4 | Ba cửa sổ 28 ngày liền đạt | NFR-19 và cả bảng ở 7.4 |

Bài 1, 2, 9 là ba dòng "Thoát khi" của kế hoạch cũ. Bài 9 rơi sau `v1.1.0` nếu chọn G7-1 A.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| # | Câu hỏi | Cách thử | Đổi gì |
|---|---|---|---|
| 1 | Máy đích chết thì LB chuyển một luồng UDP **đang chạy** sau bao lâu? Tài liệu AWS không nói; [Azure nói có chuyển](https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-custom-probe-overview) | Trong 3 giờ thuê thử: hai máy, `nc -u`, cắt một | Không chuyển cho tới khi luồng im 120 giây: UDP vào thẳng LB không dùng được, tài liệu phải đòi relay |
| 2 | Cắt hai máy thì bao lâu có 503? KRaft mất đa số nên không ai rút hai broker chết khỏi danh sách theo kịp; dự đoán là chờ hết hạn, chưa kiểm | Lab ba broker, giết hai | Quá 30 giây: `ingest` tự đặt hạn ngắn hơn hạn chờ của người gửi |
| 3 | Đĩa mạng có đủ cho `flush.messages=1`? gp3 cho sẵn 3.000 lần ghi mỗi giây | `fio` trong thuê thử, rồi 3.000 EPS | Không đủ: mua thêm lần ghi, hoặc tắt và nói rõ mất điện cả ba thì mất vài giây |
| 4 | `--skip-os-shutdown` cắt nhanh cỡ nào, có thật sự không ghi nốt? | Ghi tệp liên tục không fsync, cắt, xem mất bao nhiêu | Vẫn ghi nốt: dùng `/proc/sysrq-trigger`, [khởi động lại không đồng bộ đĩa](https://docs.kernel.org/admin-guide/sysrq.html) |
| 5 | Một máy 4 vCPU gửi nổi 10.000 EPS qua HTTPS? | Gửi tới một máy chủ giả trên lab, ghim 4 luồng | Không: thêm một máy tạo tải, khoảng 0,2 USD mỗi giờ |
| 6 | Qua LB rồi HAProxy, `ingest` có thấy đúng địa chỉ người gửi không? AWS nói LB [giữ được địa chỉ nguồn](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html) | Trong 3 giờ thuê thử, gửi từ máy thứ tư | Sai: bật PROXY protocol ở LB, HAProxy đọc rồi ghi lại |
| 7 | Nạp Parquet từ vùng khác được bao nhiêu GB mỗi giờ? | Đo ở 5.4, rồi 7.3 | Dưới 55: nạp song song, hoặc sửa NFR-23 |

Rủi ro không thử trước được:

- **Ta cắt máy, không cắt khu vực.** Khi cắt máy A, mạng và LB ở khu vực của A vẫn sống. Mất cả khu vực có thể tệ hơn; biên bản phải ghi rõ giới hạn này.
- **Hai máy mất điện cùng lúc khi máy thứ ba đang chép bù** có thể mất vài giây log. Kafka chỉ hứa chịu [một lần tắt đột ngột](https://cwiki.apache.org/confluence/spaces/KAFKA/pages/263426970/KIP-966+Eligible+Leader+Replicas) khi đòi hai bản sao. Đây là lời hứa "mất một máy", không phải lỗi, nhưng tài liệu vận hành phải nói: đang chép bù thì đừng khởi động lại máy khác.
- **4.7 chọn Kubernetes** thì phần cài và phần cắt mạng đổi, thêm khoảng hai ticket.
- **Giá đổi.** Tra lại trong tuần thuê; lệch quá 20% thì xin duyệt lại trần.

## 9. Câu cần chốt khi grill

### Vòng 1

**G7-1. Làm khi nào, làm tới đâu?** 1.0 đã nói rõ nó chạy trên một máy, nên giai đoạn này không chặn ai dùng.

- **A.** Làm 7.1–7.3 ngay sau 1.0; 7.4 chờ tới khi có nơi cần con số 99,9%. `v1.1.0` ra sau 7.3. Được: lỗi chỉ lộ trên ba máy thật được tìm ra sớm, với khoảng 145 USD. Mất: dòng thoát thứ ba của kế hoạch cũ tách ra sau tag, chưa được nói "99,9%".
- **B.** Chờ có người định cài ba máy mới làm. Được: chưa tốn gì. Mất: người đó phải đợi, và kiểu `cluster` nằm chưa thử suốt thời gian ấy.
- **C.** Làm cả bốn khối liền nhau. Được: đủ cả hai câu. Mất: thêm khoảng 3.300–4.700 USD, và ba tháng phải giữ hệ thuê ổn định trong lúc vẫn muốn phát triển tiếp.

➡️ **Đề nghị: A**, vì phần rẻ tìm ra phần lớn lỗi, còn phần đắt chỉ mua một câu quảng bá. **Cái mất:** nói được HA mà chưa nói được 99,9%.

**G7-2. Thuê ở đâu?** Cần ba khu vực, kho nói S3, và lệnh cắt máy không tắt êm.

- **A.** AWS Singapore. Được: đủ cả ba thứ trong một nơi, giá đã tra. Mất: đắt hơn Azure khoảng 24 USD cho hai đợt; ở 7.4 đắt hơn khoảng 650 USD vì tính tiền dữ liệu giữa các khu vực.
- **B.** Azure Singapore. Được: rẻ hơn, dữ liệu giữa khu vực miễn phí. Mất: kho của Azure không nói S3, nên phải thuê kho ở nhà cung cấp thứ hai (thêm một tài khoản, một khoá).
- **C.** VNG Cloud TP.HCM. Được: dữ liệu ở trong nước, có thể rẻ hơn nhiều ở 7.4. Mất: ba mạng riêng phải nối với nhau, kho đối tượng chỉ ở một khu vực; giá giờ và lệnh cắt máy chưa biết, phải hỏi họ trước.

➡️ **Đề nghị: A** cho 7.1–7.3. Tới 7.4 thì hỏi lại, vì lúc đó chênh lệch mới đáng kể. **Cái mất:** khoảng 24 USD, và chưa có bằng chứng siem-go chạy tốt trên hạ tầng trong nước.

**G7-3. Máy C có chạy thêm HAProxy không?** ADR-0030 chỉ đặt ở A và B. Mất cả A và B thì không còn cửa vào, dù `ingest` ở C vẫn sống.

- **A.** Không, giữ ADR-0030. Đọc tiêu chí cũ thành "không 200 giả nào; còn HAProxy thì 503". Được: không đổi gì. Mất: khi mất đúng cặp A+B, người gửi thấy lỗi kết nối, không thấy `Retry-After`.
- **B.** Có, HAProxy ở cả ba máy. **Khác ADR-0030, cần ADR mới.** Được: mọi cặp đều ra 503. Mất: sửa bộ cài, sửa bài 3C.1, thêm một tiến trình; đổi lại chỉ một mã lỗi đẹp hơn, vì hệ vẫn không nhận log được.

➡️ **Đề nghị: A**, vì ở cả hai cách người gửi đều phải giữ log và gửi lại; bộ gửi có đệm coi lỗi kết nối giống 503. **Cái mất:** đúng một trong ba cặp máy không có câu trả lời tử tế.

### Vòng 2

**G7-4. Trên máy thuê, cái gì thay địa chỉ ảo?** (Sau G7-2.) VRRP không chạy giữa các khu vực, nên cặp HAProxy và keepalived không dùng nguyên được.

- **A.** LB của nhà cung cấp đứng trước hai HAProxy; UDP đi thẳng từ LB tới `ingest`, vì [HAProxy không chuyển gói UDP](https://docs.haproxy.org/3.2/intro.html). Được: cấu hình HAProxy đi kèm được thử thật, gồm phần loại riêng một `ingest` đang trả 503. Mất: thêm một chặng mạng; keepalived chỉ có số đo từ 3C, trên một máy.
- **B.** LB đứng thẳng trước ba `ingest`, bỏ HAProxy. Được: ít lớp, giống cách nhiều nơi trên đám mây sẽ làm. Mất: LB tầng 4 không thấy 503 nên không loại được một `ingest` hỏng riêng, trái một hành vi ADR-0029 đòi; nó cần tối thiểu 10 giây để loại máy, dài hơn khoảng chờ 6–10 giây lúc tắt êm; và HAProxy chưa hề được thử trên máy thật.
- **C.** keepalived gọi API của nhà cung cấp để đổi đường đi sang máy kia. Được: gần với kiểu cài tại chỗ nhất. Mất: máy phải giữ khoá đám mây, và đoạn mã chỉ đúng ở một nhà cung cấp.

➡️ **Đề nghị: A**, vì chỉ thay đúng phần đám mây không cho. **Cái mất:** câu công bố phải ghi hai số UDP riêng, và số keepalived chưa được đo giữa ba máy thật.

**G7-5. Một đợt hay hai đợt, trần bao nhiêu?** (Sau G7-1, G7-2.)

- **A.** Thuê thử 3 giờ, rồi hai đợt 13 và 52 giờ, trần **300 USD**. Được: lỗi nặng lộ ở đợt rẻ; trần đủ làm lại một lần. Mất: cài lại từ đầu hai lần, thêm khoảng 5 USD.
- **B.** Một đợt 65 giờ, trần 200 USD. Được: một lần chuẩn bị. Mất: hỏng ở giờ thứ 5 thì hoặc trả tiền trong lúc sửa, hoặc bỏ cả lịch phía sau.
- **C.** Chỉ đợt 1, trần 80 USD. Được: rẻ nhất mà vẫn có chữ HA ở 3.000 EPS. Mất: không có số 24 giờ, 10.000 EPS và dựng lại ở nơi khác, tức chưa xong 7.1 và 7.3.

➡️ **Đề nghị: A.** **Cái mất:** tối đa 300 USD (7,8 triệu đồng) kể cả khi kết quả là "chưa đạt". Quá trần thì dừng và hỏi lại bạn.

**G7-6. Nếu làm 7.4 thì chạy tải nào?** (Sau G7-1; giá ở AWS, 90 ngày.)

- **A.** 1.000 EPS, trên máy nhỏ nhất mà 7.1 cho thấy đủ. Được: đúng quy mô công bố; ba tháng chứng minh mọi mức. Mất: 3.300 USD với máy 4 vCPU, 4.700 USD nếu phải dùng 8 vCPU.
- **B.** 200 EPS, máy 4 vCPU. Được: 2.100 USD. Mất: câu 99,9% phải ghi "ở 200 EPS"; NFR-21 không được chứng minh, vì mức đó đòi 1.000 EPS.
- **C.** Không thuê: chờ một nơi cài thật và đo ở đó. Được: không tốn tiền, tải thật. Mất: không biết bao giờ có, và họ phải đồng ý công bố số đo.

➡️ **Đề nghị: A**, chỉ khi có nơi cần con số đó; chưa có thì là C. **Cái mất:** khoảng 86 triệu đồng cho một câu.

**G7-7. "Sẵn sàng 99,9%" nói về phần nào?** (Sau G7-1.) ADR-0030 ghi trống không. NFR-19 chỉ đo **nhận log**. PostgreSQL đổi máy thì đăng nhập lỗi 30–45 giây trong khi nhận log vẫn chạy.

- **A.** Ghi "**Nhận log** sẵn sàng 99,9%, đã đo ba tháng". Được: đúng thứ đã đo. Mất: câu hẹp hơn câu trong ADR-0030.
- **B.** Đo thêm web, tìm kiếm và luật với cùng mức, rồi giữ nguyên câu cũ. Được: câu rộng, người trực hiểu ngay. Mất: thêm ba mức phục vụ; mỗi lần PostgreSQL đổi máy ăn khoảng một phút của ngân sách 40 phút.

➡️ **Đề nghị: A**, vì mất log thì không lấy lại được, còn web chậm một phút thì tải lại trang. **Cái mất:** ai hỏi "web có 99,9% không" thì câu trả lời là "chưa hứa".

## 10. Được phép nói

Sau 7.1–7.3: "Chịu được mất một máy ở X EPS, đo ngày D, bản C." **Lần đầu được dùng chữ HA.**

- X là mức đã giữ được **khi đang thiếu một máy**, không phải mức 10.000 EPS chạy đủ ba máy. D, C lấy từ biên bản, và README trỏ thẳng tới biên bản đó.
- Đi kèm hai câu giới hạn: "UDP mất tới N gói khi địa chỉ đổi máy" và "đã thử cắt máy, chưa thử mất cả khu vực".
- Cờ `--accept-untested-cluster` của `siemctl install` (5.2) gỡ ở `v1.1.0`.

Sau khối 7.4 thêm: "Sẵn sàng 99,9%, đã đo ba tháng." Nói về phần nào thì theo G7-7. Bỏ khối 7.4 thì bỏ luôn câu này ([ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md)).
