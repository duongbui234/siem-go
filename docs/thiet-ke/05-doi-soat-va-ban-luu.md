# LLD 05. Đối soát, hàng đợi, kiểu một máy, bản lưu và khôi phục thử

**Trạng thái:** Đã duyệt (ddevtk, 25/12/2026), gồm mười chỗ ở mục 12.

**Thuộc giai đoạn:** [giai đoạn 2](../ke-hoach/giai-doan-2.md), nửa đầu: khối 2.1, 2.2, 2.10, 2.3, 2.4, 2.5. **Spec:** [.scratch/giai-doan-2/spec.md](../../.scratch/giai-doan-2/spec.md). **Ticket:** 01 tới 23 trong [.scratch/giai-doan-2/issues/](../../.scratch/giai-doan-2/issues/).

**Thay đổi 27/12/2026:** chỗ bản lưu bị phá được ghi vào bảng `archive_findings` và xác nhận bằng `siemctl archive ack`, trả TD-44 (ticket 41, mục 3.12, 4.1; [ADR-0045](../adr/0045-xac-nhan-da-xem-ban-luu-bi-pha.md)). Bản kê mất được nêu dưới tên của chính nó, và được xét cả khi tệp đã mất.

**Thay đổi 26/12/2026 (4):** phép đo hàng đợi nhớ các mẫu qua lần khởi động lại, trả TD-38 (ticket 26, mục 3.6). ddevtk chọn làm ngay, cùng ngày.

**Thay đổi 26/12/2026 (3):** nhịp xuất, nhịp đẩy WAL và cỡ của khôi phục thử thành cấu hình, vì tài khoản Backblaze không thẻ có giới hạn lượt gọi mỗi ngày (ticket 25, mục 3.11, 3.14, 3.16, 5; [số đếm](../nghien-cuu/2026-12-26-gioi-han-backblaze-khong-the.md)). ddevtk chọn cùng ngày: không thêm thẻ, chấp nhận mất tối đa khoảng 2 giờ log cuối và 5 phút PostgreSQL cuối khi hỏng máy.

**Thay đổi 26/12/2026 (2):** bucket của bản lưu có trần, chạm thì ngừng gửi chứ không vượt; kho PostgreSQL được đo và báo khi gần hết chỗ; bản cài hằng ngày bớt được unit không muốn thu và nhịp log giả lập (ticket 24, mục 3.8, 3.11, 3.14, 5). ddevtk duyệt cùng ngày.

**Thay đổi 26/12/2026:** đã thử Backblaze thật (ticket 15), giữ được bản gốc. Khoá của pgBackRest không cần quyền xoá phiên bản (mục 3.10, 3.14, 11).

**Thay đổi 25/12/2026 (4), khi viết mã:** `Bounds` trả được phần hỏi được kèm lỗi của phần hỏng (mục 3.1); `stop` của `lease.Keep` huỷ luôn `held`, và `lease.Lost` nói vì sao mất quyền (mục 3.2); `retention set` khai được lớp mới, và từ chối khi hạn đã bị người khác đổi trong lúc hỏi (mục 3.13); mỗi việc nền một goroutine, panic của một việc tính như một lần sập của riêng nó, yêu cầu mang giờ đặt (mục 3.2); `storage_classes` có cột `changed_at`, công thức hạn giữ thành gói `retention` (mục 3.13, 4.1); đối soát đếm bằng một câu nhận danh sách dải, thay cho `CountOutside` và tập bit, và có gói `platform/offsets` (mục 3.3); `ReadRange` nhận mã topic, đọc bù xong thì đếm lại bằng đúng bước so của mục 3.3, lô ghi bù tối đa 16 MiB (mục 3.1, 3.4); `lease.Do` chờ kết quả một yêu cầu (mục 3.2); `s3x` gửi cả tệp trong một yêu cầu, bắt buộc nêu phiên bản khi đọc, và coi danh sách phiên bản bị huỷ giữa chừng là lỗi; khai dở `archive.*` thì chỉ `jobs` và `archive status` thoát mã 2; thêm khoá `archive.ca_file` cho lab (mục 3.10, 5); `Fill` tách phần tính sang `backlog.go`, `Inspector` thêm `Sizes`, `RetentionBytes`, `Oldest`; phần đầu lấy cỡ trung bình của bản ghi vừa ghi khi nó lớn hơn số chia đều; một mẫu không bao giờ nhẹ hơn số byte tự ghi; ngưỡng 70% mở lại dưới 60% (mục 3.6, 5, 7, 9); chưa đọc hết topic lỗi thì chưa đọc bù và chưa gọi gì là `lost`, phần của dải nhờ kiểm mà Kafka không còn giữ là "không kiểm được", câu ghi lý do trừ phần đã có bằng `int8multirange`, và một lượt nhận tối đa 10.000 dải hết hạn mỗi partition (mục 3.4, 5); `*Trimmed` mang cả hai đầu quãng đã mất, và `ReadRange` không tự nhảy qua nó nữa (mục 3.1); báo cáo của việc nền đi vào `job_state` dưới dạng text để chạy được ở chế độ `exec` của pgx (mục 3.2); kiểu một máy: `siem-go` và `siemctl` chạy ở mạng của máy chủ vì `api` chỉ nghe loopback, Kafka có địa chỉ cố định trong mạng Compose và không mở cổng; bí mật vào container bằng tệp dưới `/run/secrets`, đọc qua `SIEM_SECRETS_DIR`, `siem-go` không cầm mật khẩu quản trị; thêm `compose.sh`, `up.sh`, `compose.env`; `siem-go` của kiểu cài khác `lab` từ chối mật khẩu công khai của repo; `make image-vuln` quét hai binary lấy ra từ image (mục 3.8, 5, 9, 10); mức đầy tính cả chỗ cửa nhận đã giữ, thay cho việc hỏi lại trước khi gửi, `normalizer` đọc tối đa 256 KiB mỗi partition một lần, `/readyz` có mục `paused` (mục 3.7); bản cài hằng ngày: ba nguồn thay vì hai, `releases/<phiên bản>` và `current` thay cho chạy thẳng từ cây mã, `ExecStop` dùng `stop` thay `down`, `make single-upgrade` cũng là lệnh đưa lên lần đầu, `loggen` ở image riêng, bật unit bằng đường dẫn đầy đủ của nó, và bộ đệm của Vector ở RAM thay vì 256 MB trên đĩa, vì bộ đệm đĩa làm con trỏ journald chạy trước câu 200 (mục 3.8); bài cắt điện: hai lớp ổ nền, sổ mang nguyên thân đã gửi, phép đối chứng đổi cấu hình Kafka lúc đang chạy, `up.sh` đòi Docker 28 (mục 3.9); xuất: đủ hay chưa xét bằng tập hợp, thêm `clickhouse.http_url`, độ trễ theo giờ đối soát của topic đang dùng, khoá nhận cả hai loại (mục 3.11, 7); tìm bản kê có sẵn khi số thế hệ của quyền chạy không liền, và kiểm bản kê trước khi nhận (mục 3.11); soát thấy cả bản kê mất, và đọc PostgreSQL trước khi liệt kê (mục 3.12); sao lưu: bật bằng tệp `pgbackrest.conf`, lệnh chạy trên máy chủ, canh WAL theo đoạn còn chờ chứ không theo tuổi (mục 3.14); phiếu có thêm vùng, khoá tải về là một khoá chỉ đọc cho cả hai bucket, và `storage.sh` khai chỗ lưu (mục 3.15); khôi phục thử: phần mất của sự kiện lấy từ giờ mọi partition đều đã xuất tới, tắt việc tự xoá dòng quá hạn ở kho tạm, một lượt mỗi lúc bằng khoá advisory, tên chỗ tạm theo mã bản cài (mục 3.16). Sau lượt soát mã cả nửa đầu: `reconcile run -mark-lost`, vì câu ở mục 3.4 và câu ở mục 3.11 nói ngược nhau về dải mà kho và Kafka cùng không còn (mục 3.4, 3.11); bản lưu vướng từ ngày đầu cũng có độ trễ và sự cố, bản kê gửi hai lần không phải là bị đè, `archive verify` thấy tệp bị che (mục 3.11, 3.12); ngày cũ không chiếm hết trần 3 GB (mục 3.16).

**Thay đổi 25/12/2026 (3):** ddevtk duyệt, và chọn viết ticket 16 tới 21 trên lab trước khi có tài khoản Backblaze (mục 11).

**Thay đổi 25/12/2026 (2):** chia lại thành 23 ticket, ddevtk duyệt cách chia cùng ngày. Bài cắt điện so sổ mà không nhờ đọc bù (mục 3.9).

**Thay đổi 25/12/2026:** bản đầu. Số đo ở [báo cáo khi viết LLD này](../nghien-cuu/2026-12-25-do-khi-viet-lld-05.md).

Đọc [kế hoạch giai đoạn 2](../ke-hoach/giai-doan-2.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**. Nửa sau (thông báo, báo động, nguồn im lặng, chuông canh) là LLD 06, viết khi nửa đầu gần xong.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL và SQL ở mục 3 và 4 chạy trên PostgreSQL 18.7 và ClickHouse 26.8.62.8; phần S3 chạy với SeaweedFS, và với Backblaze từ ngày 26/12/2026 (mục 3.10)
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.2, 3.9, 3.12). `T-34`, `T-39` sửa theo ADR-0042 và 0044, `T-45`, `T-46` mới, đều ở [mô hình đe doạ](../mo-hinh-de-doa.md)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt

## 1. Phạm vi

**Mục tiêu.** Mất dòng nào trong kho thì trong khoảng 5 phút siem-go tự biết và lấy lại từ Kafka. Hàng đợi sắp đầy thì ngừng nhận, không để Kafka xoá phần chưa đọc. Kiểu một máy cắt điện giữa chừng không mất log đã trả 200. Mọi sự kiện đã kiểm rời khỏi máy trong khoảng nửa giờ, đã mã hoá; mỗi tuần máy tự dựng lại từ bản lưu và so số.

**Liên quan.** INV-01, 05, 06, 07, 10, 11, 12, 14, 15; NFR-05, 23; F-13, 18, 20; T-11, 12, 17, 34, 39, 45, 46. Trả TD-32, TD-35.

**Không làm ở đây.** Gửi thông báo, bảng sự cố, dự báo đĩa, `smoke` (nửa sau). Che bí mật trong log (3B). Tìm bằng siem-go trong bản lưu, chặn xoá phần chưa xuất (4.5). Nhiều bản cùng ghi một topic (3C). Dựng lại thành hệ đang chạy (5.4).

**Chỗ LLD này thêm hoặc khác kế hoạch.** Mục 12 nói cái mất.

| Chỗ | Vì sao |
|---|---|
| Bảng `reconcile_excused` thay cho cột `lost` | "Thiếu có lý do" phải nhớ lại được. Không nhớ thì 5 dòng trong topic lỗi bị coi là thiếu ở mọi lượt suốt 6 ngày, và bản kê không có gì để ghi vào `excused` |
| Topic lỗi đọc tiếp từ chỗ đã đọc, có bảng `reconcile_dlq` | Kế hoạch đọc lại từ giờ của dải mỗi lượt, tối đa 100.000 bản ghi. Quá số đó thì không bao giờ đọc tới cuối |
| `verified_time` là giờ lượt kiểm, không phải giờ Kafka của offset | Partition không có log mới thì giờ Kafka đứng yên và trông như đối soát bị chậm |
| `reconcile run` và `ack` chỉ ghi yêu cầu vào PostgreSQL, `jobs` làm | Nếu không, `siemctl` cũng phải cầm mật khẩu Kafka và mật khẩu ghi kho |
| Mức đầy **luôn** cộng phần tiến trình tự ghi từ lần đo cuối | Bản cài khai 1 EPS chỉ có 16 MB mỗi partition; một đợt lũ giữa hai lần đo vượt qua 10% dự trữ. Vậy "mất số đo" (ADR-0042) không còn là một chế độ riêng |
| So `retention.ms` phải hiểu `-1` ở cả hai phía | Mã hiện có coi 7 ngày là "mạnh hơn" `-1`, nên `migrate up` sẽ không đổi gì và bước kiểm cho qua |
| Kiểu một máy fsync **mọi** topic, kể cả `__consumer_offsets` | Cắt điện mà mất mốc đọc thì hai nhóm đọc lại từ mốc cũ, và mọi dòng đọc lại nằm hai lần trong kho |
| Phiếu khôi phục có thêm khoá truy cập chỉ đọc | Bài thoát số 9 đòi dựng lại chỉ với phiếu. Có khoá giải mã mà không có khoá tải về thì không dựng được |
| Gói mới `recovery` | Gọi pgBackRest, phiếu và khôi phục thử không thuộc `archive`, và không nên nằm trong `siemctl` |
| Bài cắt điện không nhờ đọc bù | Kế hoạch so sổ sau khi đối soát chạy. Đọc bù thì che mất lỗi fsync của ClickHouse, đúng thứ bài này phải bắt |
| 23 ticket, kế hoạch dự kiến 18 | Tách phần dọn mã, phần thử Backblaze và phần làm lại sau khi chết ra riêng, để mỗi ticket tự chạy thử được |

## 2. Chạy thử khi xong

```sh
make lab-up && make migrate && make build && make run        # lab có thêm SeaweedFS ở cổng 8334

bin/siemctl reconcile status
# events.norm: 12 partition, đã kiểm tới 2026-12-25T07:26:09Z, đang thiếu 0, có lý do 0      đã chạy

# xoá nhầm một khối, rồi chờ lượt kế
clickhouse-client … -q "ALTER TABLE siem.events DROP PART '…'"
bin/siemctl reconcile run      # … đang thiếu 0 … Thiếu 66, đã bù 66 từ Kafka.                  đã chạy

# kho mất trắng, Kafka cũng đã xoá một đoạn chưa kiểm, và có ba bản ghi hỏng
bin/siemctl reconcile status   #   có lý do: mất hẳn 60, kho từ chối (bản gốc ở topic lỗi) 3    đã chạy
                               #   partition 11 mất hẳn [157, 217), 60 sự kiện
bin/siemctl reconcile ack      # Đã xác nhận 60 sự kiện mất hẳn ở 1 dải: …                      đã chạy

curl -s 127.0.0.1:9464/metrics | grep siem_queue_
# siem_queue_fill_ratio{topic="events.norm"} 0, siem_queue_stopped{topic="events.norm"} 0, …        đã chạy

bin/siemctl archive status -config deploy/lab/siem.yaml                                      # đã chạy
# Bản lưu: bucket siem-go-archive ở localhost:8334 dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất 365 ngày.
bin/siemctl archive verify events/dt=2026-12-26/p=3/0b9d6c1e-0-70000.parquet.age

make powercut ROUNDS=20 SEED=7

# kiểu một máy, ở thư mục nào ngoài cây mã cũng được
deploy/single/setup.sh $HOME/siem-go-single
make single-up SINGLE_DIR=$HOME/siem-go-single
# up: siem-go đang chạy, nhưng chưa có nguồn log nào … Tạo nguồn đầu tiên:                       đã chạy
make single-check
# ok    sau down và up: 3 sự kiện cũ vẫn còn … single-check: đạt, đã dọn sạch                    đã chạy

# bản cài hằng ngày
make single-daily-check
# ok    bật lại: kho có đủ 250 dòng, journald có 250, không trùng … đạt, đã dọn sạch           đã chạy
sudo install -d -o "$USER" -g "$USER" /etc/siem-go
make single-setup && make single-upgrade
sudo systemctl enable --now /etc/siem-go/siem-go.service
# tắt máy, bật lại: journald 7.929 dòng, kho 7.929, thiếu 0, thừa 0                              đã chạy
sudo siemctl backup kit                                      # in phiếu, cất ra ngoài máy
sudo siemctl backup kit check
sudo siemctl restore verify
```

Dòng nào có chữ "đã chạy" là kết quả thật; các dòng khác chưa chạy được, ticket nào xong thì sửa dòng của nó.

## 3. Thiết kế

### 3.1 `kafkax`: bản ghi có tên riêng, hỏi offset, đọc một dải

```go
// Record là tên khác của kgo.Record, không phải kiểu mới: gán qua lại không cần đổi. Nhờ nó, ngoài
// errclass không gói nào phải import franz-go (TD-35).
type Record = kgo.Record

// Inspector hỏi Kafka về offset và dung lượng. Không đọc bản ghi, không vào nhóm nào.
func NewInspector(cfg Config) (*Inspector, error)
func (i *Inspector) Bounds(ctx context.Context, topic string, since time.Time) (Bounds, error)
func (i *Inspector) Committed(ctx context.Context, group, topic string) (map[int32]int64, error)
func (i *Inspector) Sizes(ctx context.Context, topic string) (Sizes, error) // DescribeLogDirs
func (i *Inspector) RetentionBytes(ctx context.Context, topic string) (int64, error) // số đang có hiệu lực
func (i *Inspector) Oldest(ctx context.Context, topic string) (map[int32]time.Time, error) // giờ bản ghi cũ nhất

type Bounds struct {
	TopicID           [16]byte
	Start, Since, End map[int32]int64 // Since: offset đầu tiên có giờ Kafka từ since trở đi; since zero thì nil
}

type Sizes struct {
	Bytes  map[int32]int64 // cỡ bản của leader: mỗi bản sao tự xoá đoạn cũ vào lúc riêng
	Leader map[int32]int32
	Usable int64 // ổ ít chỗ nhất; -1 khi broker không nói
}

// Slice là một dải offset của một partition, kèm mã topic lúc quyết định đọc: topic bị tạo lại giữa
// chừng thì ReadRange trả ErrTopicRecreated, thay vì đưa ra bản ghi khác dưới cùng số offset.
type Slice struct {
	Topic     string
	TopicID   [16]byte
	Partition int32
	offsets.Range
}

// ReadRange đọc đúng dải của s bằng client riêng, đóng khi vòng range kết thúc bằng bất cứ cách nào.
// 30 giây không có bản ghi nào thì là lỗi. Kafka đã xoá phần đầu, trước hay trong lúc đọc, thì lỗi
// là *Trimmed, mang quãng đã mất [From, Start), và vòng lặp đi tiếp từ Start.
func ReadRange(ctx context.Context, cfg Config, s Slice) iter.Seq2[*Record, error]
type Trimmed struct { Topic string; Partition int32; From, Start int64 }
```

Client của `ReadRange` không được tự nhảy khi offset không còn (`NoResetOffset`): Kafka trả `OFFSET_OUT_OF_RANGE`, `ReadRange` hỏi offset đầu còn giữ rồi mới đi tiếp. Dải nằm quá cuối topic là lỗi thường, không phải "đã hết dải". Nhờ vậy vòng kết thúc mà không có lỗi nào khác `*Trimmed` nghĩa là đã đi hết dải: offset vắng mặt ngoài quãng của `*Trimmed` đúng là không có bản ghi. `Trimmed` mang cả `From`, chỗ đã đọc tới. Chỉ có `Start` thì một offset không có bản ghi mà vòng lặp đã đi qua, rồi Kafka mới xoá, trông giống hệt một offset đã mất.

Partition nào không hỏi được thì `Bounds` bỏ nó khỏi kết quả và trả kèm lỗi: số đo dùng phần có được, đối soát bỏ cả lượt. `RegisterLag` bỏ client riêng, nhận thêm tên topic và hỏi qua `Inspector`; tên metric và nhãn giữ nguyên. Nhờ vậy đối soát và phép đo hàng đợi không phải chờ nhau.

Luật `depguard` mới: chỉ `platform/kafkax`, `platform/errclass` và mã test được import `franz-go`. Tệp nào đang viết `kgo.Record` thì đổi thành `kafkax.Record`; không đổi hành vi nào.

### 3.2 `lease`: quyền chạy và vòng việc nền

Gói mới, tách từ `detect`. Phần chung của hai bên chỉ có bốn thứ; câu nhận quyền của luật giữ nguyên trong `detect` vì nó còn mang luật nghi, phiên bản luật và mốc.

```go
func Owner(instance string) string          // tên giữ quyền; instance rỗng thì ngẫu nhiên
func Backoff(crashes int) time.Duration     // 0; 5 phút; 30 phút; 6 giờ (ADR-0041)
var ErrLost, ErrExpired error

// Keep gia hạn mỗi 10 giây tới khi stop. ctx trả về bị huỷ với ErrLost khi quyền sang bản khác, với
// ErrExpired khi 25 giây không gia hạn được.
// stop dừng gia hạn và huỷ held; câu ghi cuối chạy sau đó, bằng ctx gốc.
func Keep(ctx context.Context, acquired time.Time, renew func(context.Context) (bool, error)) (held context.Context, stop func())
func Lost(held context.Context) error // ErrLost, ErrExpired, hay nil khi held bị huỷ vì lý do khác
```

Vòng việc nền chạy các việc trong bảng `job_state` (mục 4.1):

```go
type Job struct {
	Name    string        // 'reconcile', 'archive'…
	Period  time.Duration // chu kỳ mong đợi
	Retry   time.Duration // chờ bao lâu sau một lần lỗi
	Run     func(ctx context.Context, h *Held) (Outcome, error)
	Observe func(Status) // số đo riêng của việc, gọi mỗi nhịp ở mọi bản, kể cả bản không giữ quyền
}
type Held struct { Request json.RawMessage } // yêu cầu do siemctl đặt, thường là rỗng
// Tx mở một giao dịch mà câu đầu tiên là khoá dòng việc và so thế hệ. Mất quyền thì ErrLost, chưa
// ghi gì (INV-14). Mọi lần ghi trạng thái của một việc đi qua đây.
func (h *Held) Tx(ctx context.Context, f func(pgx.Tx) error) error

type Outcome struct {
	Report   any       // báo cáo riêng của việc
	Problems []Problem // sự cố đang đúng; siemctl in ra, nửa sau biến thành thông báo
	Again    bool      // còn việc dở: chạy tiếp ngay
}
type Problem struct { Key string; Urgent bool; Text string }

// siemctl đặt yêu cầu và đọc trạng thái; việc chưa từng đăng ký thì ErrUnknownJob.
func Ask(ctx context.Context, db DB, job string, request any) error
func ReadStatus(ctx context.Context, db DB, job string) (Status, error)
```

```text
nhịp 5 giây của bản "lab", việc "reconcile" đến hạn
nhận quyền              → thế hệ 5, started_at = 10:15:00
Keep                    → gia hạn 10:15:10, 10:15:20 …
Run trả về không lỗi    → last_ok_at, detail, next_run_at = +5 phút, started_at = NULL
Run trả về lỗi          → last_error = loại lỗi, next_run_at = +Retry; last_ok_at đứng yên
tiến trình chết giữa    → quyền hết hạn sau 30 giây; bản khác nhận, crashes 0 → 1, chạy lại ngay
```

- **`last_error` chỉ là loại lỗi**, như `rule_state` (T-17): loại do chính kho nói (`network`…), không thì `unavailable`, `error`, `lost_lease`, `panic`, `crash`.
- **Mỗi việc một goroutine**, và bên trong nó mọi thứ tuần tự: một lượt xuất bù kéo cả giờ không được chặn đối soát 5 phút một lượt. Một goroutine riêng đọc tuổi lần chạy tốt của mọi việc, nên việc bị kẹt vẫn thấy trên metric.
- **Panic của một việc** được bắt ngay ở vòng: các luật và việc khác chạy tiếp. Dấu "đang chạy" được giữ lại, nên việc đó lùi đúng như khi cả tiến trình sập. Log ghi kiểu và stack, không ghi giá trị của panic.
- **Tắt êm:** việc đang chạy bị huỷ, nhả quyền và hẹn chạy ngay, không đếm là lỗi hay sập. Kết quả ghi hụt vì PostgreSQL chết thì giữ lại và ghi ở nhịp sau.
- **Yêu cầu** mang thêm khoá `asked_at` do PostgreSQL đặt. Lúc nhả quyền, việc chỉ xoá đúng yêu cầu nó đã nhận; yêu cầu đặt trong lúc đang chạy, kể cả giống hệt nội dung, được giữ và chạy ngay sau đó. Lần chạy lỗi thì yêu cầu còn nguyên.
- **Việc của máy, không phải của `jobs`** (sao lưu, kiểm phiếu, khôi phục thử) cũng có dòng trong `job_state`, do `siemctl` ghi bằng `lease.Record`. Vòng việc nền không nhận chúng. Nửa sau canh "quá hạn" trên cùng một bảng cho mọi việc.
- **`jobs` có thêm hai mật khẩu và một phụ thuộc:** tài khoản ghi của ClickHouse (`sink.clickhouse_*`), khoá S3, và Kafka. Vì vậy nó vào danh sách topic của Guard: topic sai cấu hình thì `jobs` thoát, việc trước đây không xảy ra. Kafka **chết** thì luật vẫn chạy như cũ, vì chỉ client Kafka chờ Guard.
- **TD-32:** `jobs` báo `siem_dependency_up{dependency="clickhouse"}` theo kết quả thật của mỗi lần đọc kho, từ luật lẫn từ việc nền.

### 3.3 Một lượt đối soát

Việc `reconcile`, chu kỳ 5 phút, lỗi thì thử lại sau 1 phút. `internal/reconcile` khai ba interface nhỏ; `app` đưa hiện thực vào.

```go
// platform/offsets: Range là [From, To); Set là các dải rời nhau, chỉ tạo được qua NewSet, có Minus và
// Within. Dải chồng nhau không bao giờ bị cộng độ dài hai lần.
type Kafka interface { /* Bounds, Committed của kafkax.Inspector, và kafkax.ReadRange */ }
type Replica interface {
	// Đếm bao nhiêu offset của mỗi tập có trong kho. Tập = dải phải kiểm trừ phần có lý do.
	CountOffsets(ctx context.Context, topicID [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error)
	// Những offset của want không có trong kho, từ thấp lên; dừng sau 32 khúc phải mở.
	MissingOffsets(ctx context.Context, topicID [16]byte, partition int32, want offsets.Set) (offsets.Set, error)
}
type Refiller interface { // sink/writer: giải mã, ghi kho, bản hỏng vào topic lỗi
	Refill(ctx context.Context, topicID [16]byte, partition int32, refill uint32, recs []*kafkax.Record) error
}
```

Với mỗi partition:

```text
partition 3, lượt 10:15
Committed(event-sink)                       → 18.450.000        đích của lượt này
Bounds: Start 14.100.000, Since(6 ngày)     → 9.800.000
verified_to trong PostgreSQL                → 18.420.000
đầu dải = min(verified_to, max(Start, Since)) → 14.100.000
phần có lý do trong dải                     → {[15.000.000, 15.000.005)} = 5
tập phải có = dải trừ phần có lý do         → {[14.100.000, 15.000.000), [15.000.005, 18.450.000)} = 4.349.995
CountOffsets trên tập đó                    → 4.349.895         thiếu 100 → mục 3.4
```

- **Nhóm chưa chốt offset nào** ở partition đó: bỏ qua partition, không phải thiếu; `status` nêu tên nó nếu Kafka đang có bản ghi ở đó. Nhóm bị đặt lại offset thì mốc không lùi, phần đã kiểm vẫn được đếm.
- **Chưa có dòng trạng thái:** `first_offset = verified_to = Start`. Phần Kafka đã xoá trước lần chạy đầu không kiểm được, và không bị coi là mất.
- **Mọi partition đếm chung một câu**, dù có phần có lý do hay không.
- **Đủ rồi** thì ghi `verified_to = 18.450.000`, `verified_time` = giờ bắt đầu lượt. Mốc không bao giờ lùi. Còn thiếu thì mốc đi tới chỗ thiếu đầu tiên phía trên nó; chỗ thiếu phía dưới không kéo mốc lùi.
- **Kho trả số không thể đúng** (đếm được nhiều hơn số có thể có, hay nói thiếu mà không chỉ ra được chỗ nào) thì cả lượt là lỗi `ErrCountMismatch`, mốc đứng yên.
- **Quá 300 triệu offset một lượt:** phần chưa kiểm trước, rồi 200 triệu mới nhất, rồi một lát của phần còn lại, nhớ chỗ dừng ở `sweep_to`. Hạn mức chia cho các partition theo nhu cầu, partition cần ít được đủ. Báo cáo ghi một vòng mất bao lâu.
- **Quá 10.000 dải có lý do ở một partition:** lượt đó chỉ kiểm phần mới của nó, và nếu ngay phần mới cũng quá thì tới dải thứ 10.001; mốc vẫn đi tiếp, kèm sự cố gấp `reconcile-excused-<partition>`.

```sql
-- Phần chung của mọi câu: các dòng có offset nằm trong danh sách dải p, f, e.
FROM siem.events ASOF JOIN (SELECT arrayJoin(arrayZip({p}, {f}, {e})) AS r, r.1 AS partition, r.2 AS first, r.3 AS past) AS wanted
  ON events.partition = wanted.partition AND events.offset >= wanted.first          -- dải gần nhất phía trước
WHERE topic_id = {t:UUID} AND offset >= {min} AND offset < {max}                     -- cho idx_offset cắt
  AND offset < wanted.past                                                           -- chưa qua đuôi dải đó

SELECT partition, groupBitmap(offset) … GROUP BY partition                           -- CountOffsets
SELECT intDiv(offset, 65536) AS c, groupBitmap(offset) … GROUP BY c                  -- MissingOffsets, bước 1
SELECT DISTINCT offset … ORDER BY offset                                             -- bước 2, chỉ các khúc thiếu một phần
```

**Vì sao `ASOF JOIN` thay cho tập bit.** Bản đầu của LLD dựng mỗi dải có lý do thành tập bit rồi trừ. Một dải `lost` có thể dài hàng chục triệu offset, và tập bit tốn bộ nhớ theo độ dài đó. Danh sách dải thì chỉ tốn theo số dải. Đo ngày 25/12/2026 với 30 triệu dòng: lọc thường 0,33–0,36 giây, `ASOF JOIN` với 12 dải 0,30–0,36 giây, với 120.000 dải 0,35 giây.

**Vì sao trừ bằng tập hợp chứ không trừ số.** Lấy độ dài trừ 5 rồi so với số đếm là sai khi một trong năm dòng đó lại có trong kho (nâng phiên bản, dòng từng bị từ chối nay nhận được): nó che đúng một dòng thiếu thật.

**Giá, đã đo:** bảng đủ cột, 30 triệu offset mất 0,7–0,8 giây, 0,9–1,2 giây khi đang có người ghi nặng, đọc 26 byte mỗi dòng, 32 MiB bộ nhớ. Suy ra 72 giờ ở 1.000 EPS là khoảng 6–10 giây mỗi lượt, dưới mức 30 giây phải đổi thiết kế. Kho 90 ngày không làm chậm: soi chỉ số của 940.000 khối con mất dưới 20 ms.

### 3.4 Thiếu thì làm gì

```text
thiếu ở partition 3                          → [18.390.000, 18.390.100)
1. đọc tiếp topic lỗi từ chỗ đã đọc          → 3 thư mới, không thư nào ở dải này; Tx: 3 dòng "dead_letter" + chỗ đọc
   chưa đọc hết topic lỗi?                   → không          còn thì dừng ở đây, Again; chưa kết luận gì
2. dưới offset đầu Kafka còn giữ?            → không          nhánh "lost" KHÔNG chạy
3. Tx: refills 0 → 1                         → commit TRƯỚC khi ghi kho
4. ReadRange, từng bản ghi:
     expires_at đã qua                       → không ghi, gom vào "expired"
     offset nhảy qua                         → "no_record"
     Kafka vừa xoá trước chỗ đọc tới         → quãng chưa kịp đọc là "lost"
     còn lại                                 → Refill(refill = 1), lô như event-sink
5. đếm lại những dải vừa thiếu               → đủ → xong
                                             → còn thiếu → đọc topic lỗi lần nữa, vì kho có thể vừa từ chối
                                             → vẫn thiếu → giữ, sự cố "reconcile-stuck" từ lượt thứ hai
6. Tx: phần có lý do, verified_to, detail
```

| Lý do | Nghĩa | Ai đóng |
|---|---|---|
| `dead_letter` | Kho từ chối, bản gốc ở `events.norm.dlq` | Không cần |
| `expired` | Đã quá `expires_at` của chính nó | Không cần |
| `no_record` | Kafka không có bản ghi ở offset đó | Không cần, có đếm |
| `lost` | Kafka đã xoá, kho không có | Người gõ `reconcile ack`; tới lúc đó là sự cố gấp |

- **Ghi mọi thư lỗi đọc được,** kể cả thư chưa ai hỏi tới. Chỉ ghi thư đang thiếu thì mốc đọc đi qua những thư của offset chưa chốt, và lượt sau không tìm lại được. Thư và chỗ đã đọc nằm trong một giao dịch có kiểm thế hệ. Thư không giải mã được, của bản cài khác, hay không chỉ tới bản ghi nào thì bỏ qua và đếm trong log: dòng nó nói tới vẫn bị coi là thiếu, tức sai về phía báo thừa.
- **Chưa đọc hết topic lỗi thì chưa đọc bù và chưa gọi gì là `lost`.** Cứ đọc bù thì mỗi dòng kho từ chối lại sinh một thư mới: một triệu dòng như vậy làm topic lỗi dài ra nhanh hơn 100.000 thư một lượt. `event-sink` ghi thư trước khi chốt offset, nên đọc tới cuối topic lỗi là đủ thư của mọi offset đang xét.
- **`lost` chỉ ở phần lượt nào cũng xét.** Dải người vận hành nhờ kiểm được cắt ở offset đầu Kafka còn giữ. Dưới đó, kho có thể đã xoá dòng đúng hạn, và không còn bản ghi gốc để biết; `status` nói bao nhiêu sự kiện "không kiểm được". Riêng khi người vận hành thêm `-mark-lost` thì phần nào của dải mà kho cũng không có sẽ được ghi là `lost`, với sự cố và `ack` như mọi chỗ mất khác. Nói quá phần mất thì an toàn hơn nói thiếu, và chỉ con người mới biết dải đó cũ tới đâu. Không có cách này thì bản lưu đứng mãi trước một dải như vậy (mục 3.11).
- **Các dải ghi vào không chồng nhau.** Câu ghi trừ phần đã có trong bảng bằng `int8multirange`, rồi mới chèn. Khoá chính là đầu dải và `siem_app` không sửa được dòng cũ, nên chèn thẳng `[10, 20)` khi đã có `[10, 11)` thì hoặc lỗi, hoặc mất chín offset. Đo với 1 triệu dải sẵn có trong một partition: thêm 100.000 dải rời mất 2,4 giây.
- **Sự cố `reconcile-lost`** đứng ở mọi lượt tới khi có người gõ `ack`, kể cả phần của topic đã bị tạo lại. Dòng log ERROR thì chỉ một lần cho mỗi chỗ mất.
- **`expired` là cần cả khi có trần 6 ngày.** Kho hỏng 8 ngày rồi sống lại: bản ghi thô vừa được chuẩn hoá nên giờ Kafka là hôm nay, nhưng `received_at` là 8 ngày trước và lớp 7 ngày đã hết hạn. ClickHouse vẫn nhận dòng đó, rồi xoá nó khi gộp khối.
- **Token.** Dải của lô, `refill` lấy từ PostgreSQL. Trong một lượt, gửi lại cùng token nên không trùng; lượt sau là số khác nên Keeper không bỏ nhầm. Đo ngày 25/12/2026: `DROP PART`, `DETACH PART` và `TRUNCATE` xoá luôn token của khối; dòng mất vì `DELETE` thì Keeper còn nhớ, và chỉ số `refill` cứu được.
- **Đếm lại** là gọi lại nguyên bước so của mục 3.3 cho những dải đang thiếu, không phải một phép tính riêng: cùng một đường kiểm mâu thuẫn, và mốc luôn tính từ kết quả sau cùng.
- **Hai chỗ thiếu cách nhau dưới 10.000 offset** được đọc trong một lần, phần nằm giữa bỏ qua. Mở một client Kafka đắt hơn đọc thừa vài nghìn bản ghi.
- **Lô ghi bù:** 50.000 dòng như `event-sink`, nhưng 16 MiB thay vì 64, vì `jobs` còn chạy luật: bốn partition cùng lúc giữ tối đa 64 MiB. Kho không nhận một lô trong 1 phút thì cả lượt là lỗi, thử lại sau 1 phút.
- **Sự cố chỉ từ lượt thứ hai:** chỗ mà lượt này đã thử bù không được và báo cáo lượt trước cũng nêu.
- **Trần một lượt:** 5 triệu offset đọc bù, 10.000 dải hết hạn mỗi partition, 100.000 thư lỗi, 4 partition cùng lúc. Chạm thì `Again`: lượt kế chạy ngay, luật xen vào được. Chỉ khi lượt này có lấy lại được gì, tìm ra lý do nào, hay còn thư lỗi chưa đọc; không thì mỗi lượt lại đọc đúng phần không cứu được, liên tục.
- **Vì sao đếm dải hết hạn.** Sau một lần kho hỏng dài, dòng của lớp 7 ngày nằm xen kẽ dòng của lớp dài hơn, mỗi dòng thành một dải. Đo ngày 25/12/2026: `CountOffsets` nhận 1 triệu dải trong 6,3 giây, và bị từ chối ở 2,5 triệu dải (`TOO_LARGE_ARRAY_SIZE`); PostgreSQL thêm 2,5 triệu dải vào một bảng tạm mất 21 giây, gần hết 25 giây của quyền chạy. Không có trần thì lượt nào cũng lỗi ở cùng một chỗ và mốc đứng yên mãi.
- **Dòng bù vào có `ingest_time` mới** nên luật tính lại đúng cửa sổ bị chạm (INV-07), khoá cảnh báo chặn cảnh báo thứ hai (INV-05).

`siemctl`:

| Lệnh | Việc |
|---|---|
| `reconcile status` | Mốc, đang thiếu, có lý do theo loại, mất hẳn chưa xác nhận kèm dải (tối đa 20), thời gian một lượt |
| `reconcile run [-partition 3 -from … -to … [-mark-lost]]` | Ghi `request`, đặt `next_run_at = now()`, chờ và in kết quả. Có dải thì kiểm cả phần cũ hơn 6 ngày. `-mark-lost`: xem mục 3.4. Yêu cầu bị một yêu cầu khác thay thì nói vậy và thoát mã 1. Không bản `jobs` nào nhận trong 30 giây, hay lượt đó lỗi, thì mã thoát 1 |
| `reconcile ack` | Đặt `acked_at` cho mọi dòng `lost`, và in đúng những dải vừa đóng. `siemctl` tự ghi bằng tài khoản quản trị, câu SQL nằm trong gói `reconcile`: `siem_app` không sửa được bảng này. Sự cố đóng ở lượt kế |

### 3.5 Hai topic chính không xoá theo giờ

`TopicSpec.Retention = kafkax.Forever` cho `ingest.raw` và `events.norm`, ra `retention.ms=-1`. Hai chỗ so sánh phải sửa cùng lúc:

```text
topic đang có 604.800.000 (7 ngày), spec cần -1
stronger hôm nay: h == -1 || h > w   → 604.800.000 > -1 → true   "mạnh hơn, giữ nguyên"   SAI
stronger mới:     h == -1 || (w != -1 && h > w) → false          → migrate up đổi, Guard từ chối
```

Bản cài đã có thì phải chạy `siemctl migrate up` trước khi chạy bản mới; quên thì tiến trình thoát và câu lỗi nói đúng lệnh đó. Kết quả thật trên lab ngày 25/12/2026:

```text
$ siem-go -target=all …        # chưa migrate, mã thoát 1
siem-go: topic guard: topic ingest.raw: retention.ms is 604800000, need -1 (no limit); siemctl migrate up fixes it
$ siemctl migrate up
kafka topic ingest.raw: set retention.ms=-1 (was 604800000)
```

Bản cũ chạy cạnh topic đã đổi thì vẫn được: nó coi `-1` là mạnh hơn 7 ngày. Vậy thứ tự nâng cấp là `migrate up` trước, tiến trình sau.

### 3.6 `Fill`: đo phần chưa đọc

```go
type FillConfig struct {
	Kafka   Config
	Topic   string
	Readers []string // nhóm phải đọc xong thì mới tính là đã đọc; matcher không nằm ở đây
	Disk    bool     // canh cả chỗ trống của ổ; chỉ ingest bật
	Dir     string   // giữ mẫu đo qua lần khởi động lại; rỗng là không giữ
}
func NewFill(cfg FillConfig, log *slog.Logger, reg prometheus.Registerer) (*Fill, error)
func (f *Fill) Run(ctx context.Context) error        // đo mỗi 10 giây tới khi ctx huỷ; mở và đóng kết nối của nó
func (f *Fill) Open() (ok bool, why string)          // không chặn, không cấp phát; gọi ở mỗi yêu cầu
func (f *Fill) Wait(ctx context.Context) error       // chặn tới khi Open
func (f *Fill) Hook() ProducerOption                 // đếm byte tiến trình này ghi, theo partition
```

Phần tính nằm riêng ở `backlog.go`: hàm thuần, không hỏi Kafka, không đọc đồng hồ. `fill.go` hỏi Kafka, đếm, log và phơi số đo.

Kafka không nói một offset nằm ở byte thứ mấy. Vì vậy cứ 10 giây ghi một mẫu `(offset cuối, byte thêm từ mẫu trước)` cho mỗi partition:

```text
partition 3 của events.norm, retention.bytes = 108 MB, event-sink đã chốt tới 200.000

mẫu      offset cuối   thêm
10:00    190.000       —
10:10    210.000       2 MB      ← chứa offset 200.000: tính CẢ mẫu, làm tròn lên
…        …             …
11:40    500.000       1 MB
chưa đọc = tổng "thêm" từ mẫu 10:10          → 60 MB
tiến trình này ghi từ lần đo cuối            → 0,4 MB
đang nằm trong bộ đệm producer, chia 12      → 0,1 MB
đầy = 60,5 / 108                             → 56% → log WARN "quá 50%"
```

- **Thứ tự hỏi:** chụp bộ đếm byte tự ghi, hỏi offset nhóm đã chốt, hỏi cỡ, rồi mới hỏi offset cuối. Mọi thứ tiến trình này ghi hay nhóm đọc thêm giữa hai câu chỉ làm con số dư, không làm nó thiếu.
- **Một mẫu không bao giờ nhẹ hơn số byte tự ghi giữa hai lần đo.** Cỡ mà leader báo gồm cả lô chưa đủ bản sao, còn offset cuối thì chưa. Nhóm đọc tới đúng offset cuối đó thì mẫu bị bỏ, kéo theo cỡ của lô. Đo trên lab lúc ghi dồn: 108 trong 256 lần hỏi, cỡ gồm bản ghi nằm ngoài offset cuối, nhiều nhất 1,0 MB, tức 6% của một partition 16 MB.
- **Nhóm đọc dừng giữa một mẫu thì phần dư đứng yên** tới khi nó đọc tiếp, và nhiều nhất bằng 10 giây ghi. Dư là đóng cửa sớm, không mất log. Chỉ đáng kể khi 10 giây ghi gần bằng cả partition: với partition 6 MB của bài thử, cửa đóng ở "89%" lúc phần chưa đọc thật là 35% (đo 27/12/2026).
- **Kafka vừa xoá một đoạn giữa hai mẫu** (offset đầu nhảy, leader đổi, hay cỡ tụt): hiệu hai cỡ không còn là phần thêm. Lấy số lớn nhất trong ba: hiệu đó; số bản ghi mới nhân byte mỗi bản ghi, lớn nhất trong 10 mẫu gần nhất; và byte tự ghi. Mẫu ngay sau đó cũng tính vậy, vì offset đầu có thể nhảy trước, cỡ tụt sau.
- **Chưa có mẫu tới offset đã chốt** (vừa khởi động): phần trước mẫu đầu tiên chia đều cỡ đang có theo số bản ghi, và dừng ở 70% thay vì 90%. Đã ghi từ 100 bản ghi thì lấy cỡ trung bình của chúng nếu lớn hơn số chia đều: phần chưa đọc là phần mới nhất, nên giống bản ghi vừa ghi hơn là giống trung bình. Chưa đo được đủ mọi partition lần nào thì chưa nhận.
- **Không đo được:** không có nhánh riêng. Lần đo cuối cộng byte tự ghi cứ tăng tới 90% rồi dừng, đúng ADR-0042. Quá 5 phút thì log ERROR và `siem_queue_measure_age_seconds` cho thấy.
- **Đo được một phần:** một broker từ chối kết nối thì chỉ các partition nó dẫn đầu giữ số cũ, còn lại lấy số mới. Broker đó đang giữ nhóm đọc, hay treo mà không từ chối (ăn hết hạn 5 giây), thì cả lần đo hỏng.
- **Byte tự ghi** lấy ở hook `OnProduceBatchWritten` của `franz-go`: số sau nén, cộng 61 byte phần đầu mỗi lô mà hook không tính. Đo trên lab: 31.598 và 1.530.145 byte, đều khớp từng byte với cỡ Kafka báo.
- **Dừng ở 90%, mở lại dưới 80%;** ngưỡng 70% thì mở lại dưới 60%. Mẫu cũ hơn offset đã chốt thì bỏ; quá 4.096 mẫu một partition thì gộp hai mẫu kề nhau, tổng vẫn đúng.
- **Đĩa** (`UsableBytes` trong cùng câu trả lời): dưới 15 GB log ERROR, dưới 5 GB `Open` trả `false`, mở lại từ 6 GB. Câu trả lời thiếu broker chỉ được làm số này nhỏ đi. Chỉ `ingest` dừng vì đĩa: `normalizer` và `event-sink` dừng theo thì phần đã nhận không bao giờ vào kho để được dọn.
- **Dự báo:** lấy tốc độ tăng của một giờ qua; 41% lên 56% thì chạm 90% sau 2 giờ 16 phút. Không có dự báo khi 5 phút gần nhất không tăng, khi chưa đủ 5 phút quá khứ, hay khi còn hơn 30 ngày.

**Vì sao 90% là đủ xa.** Kafka chỉ xoá một đoạn khi phần còn lại vẫn từ `retention.bytes` trở lên, nên phần chưa đọc còn dưới 100% là chưa bị đụng. 10% còn lại trả cho sai số một mẫu và phần chưa kịp tính.

**Đã đối chiếu với Kafka thật** ngày 25/12/2026, một partition 16 MB trong 11 phút. Nhóm đọc dừng ở offset 142.504 rồi bản ghi to gấp mười tiếp tục tới; người ghi bị chặn lúc `Fill` nói 90,3%, và phần chưa đọc thật là 90,2%. Kafka chỉ dọn 5 phút một lần, nên topic lên tới 34 MB rồi bị cắt còn 18 MB trong lúc cửa đang đóng: offset đầu nhảy tới 127.370, chưa chạm phần chưa đọc.

**Nhớ qua lần khởi động lại** (ticket 26, trả TD-38). Mỗi phút, và một lần lúc tắt êm, `Fill` ghi các mẫu ra `queue-<topic>.json` trong `state_dir`. Lần đo đầu tiên sau khi bật lại nối vào đó: phần ghi thêm là hiệu hai cỡ, cộng trả phần Kafka đã xoá trong quãng giữa. Tệp vắng, hỏng, của topic khác, hay Kafka đã xoá quá cả chỗ nhớ tới thì phép đo chia đều như trên. Không xét tuổi của tệp: tắt máy qua đêm giữa lúc đang ứ là đúng ca cần nó nhất. Đo trên Kafka thật với phần chưa đọc 50%: bật lại không có tệp thì nói 0,1%, có thì nói 54,5%.

Còn hở: máy mất `state_dir` (đổi máy, container không gắn volume) giữa lúc đang ứ. Phần chưa đọc nặng hơn phần đã đọc trên khoảng hai lần, *và* bản ghi mới lại nhẹ và tới dồn, thì con số có thể thiếu quá 30 điểm tới khi nhóm đọc đi qua lần đo đầu tiên.

### 3.7 Hai người ghi dừng

- **HTTP:** sau khi biết nguồn và đã giữ chỗ, trước khi đọc thân: `Open()` sai thì 503, `Retry-After: 30`, thân lỗi `unavailable`, log lý do. Trả 503 trước khi đọc nên không tốn băng thông của lô sẽ bị bỏ.
- **Chỗ đã giữ được tính ngay** (`Fill.CountHeld`): mức đầy gồm mọi byte cửa nhận đã hứa mà Kafka chưa xác nhận, kể cả thân còn đang đọc. Không có nó thì hai mươi yêu cầu cùng hỏi một lúc đều nghe "còn chỗ" rồi cùng gửi: 64 MiB chia 12 là 35% của một partition 16 MB. Vì vậy không phải hỏi `Open` lần nữa trước khi gửi, và lô đã được nhận thì đi tới cùng. Cái mất: phần giữ chỗ chưa nén, nên lúc rất nhiều yêu cầu cùng tới ở bản cài nhỏ thì 503 sớm hơn cần thiết.
- **Syslog TLS:** `Wait` trước mỗi lần đọc socket. Kết nối mới vẫn bắt tay, nhưng chưa đọc. Người gửi thấy TCP nghẽn. Kết nối đã nằm chờ ở lần đọc từ trước thì nhận nốt đúng một khung: giữ khung đó lại thì lúc tắt sẽ mất.
- **`normalizer`:** `Wait` trước mỗi `Poll`, lúc không cầm lô nào và rebalance đang được phép. Vừa cầm lô vừa chờ thì một bản đang chờ giữ cả nhóm không chia lại được. Lô đã đọc thì ghi nốt, nên một lần đọc bị hạ xuống 256 KiB mỗi partition: với mặc định 1 MiB và dòng log ngắn, bản cài khai 1 EPS có thể vượt 16% trong một lần, quá phần dự trữ 10%.
- Topic lỗi không bị canh: chúng nhỏ, có hạn giờ, và dừng ở đó là dừng cả đường chính.

`/readyz` của `ingest` là 503 tới khi có lần đo đầu tiên. Sau đó hàng đợi đầy **không** làm `/readyz` đỏ: mọi bản `ingest` cùng đầy, bỏ hết chúng khỏi cân bằng tải thì người gửi nhận lỗi kết nối thay vì `Retry-After`. Thân của nó thì nói, ở mục `paused`. Thật, từ bài thử với ClickHouse chết:

```text
200 {"status":"ready",…,"dependencies":{"clickhouse":"down",…},
     "paused":{"ingest":"kafka queue ingest.raw is 90% full","normalizer":"kafka queue events.norm is 91% full"}}
```

**Lũ dồn làm dừng sớm.** Mẫu đo cách nhau 10 giây và mẫu chứa chỗ đang đọc được tính cả. Bài thử đổ đầy `ingest.raw` trong vài giây, nên cửa đóng khi phần chưa đọc thật mới 34 tới 49%. Sai về phía an toàn; ở tải thường một mẫu nhỏ hơn nhiều.

### 3.8 Kiểu một máy

`deploy/single/`:

| Tệp | Việc |
|---|---|
| `compose.yaml` | `kafka`, `clickhouse`, `postgres`, `siem-go`; `siemctl` chỉ chạy khi được gọi; hồ sơ `hang-ngay` thêm `vector`, `loggen` |
| `setup.sh <thư mục>` | Sinh mã bản cài, mật khẩu ngẫu nhiên, CA và chứng chỉ, `siem.yaml`, `secrets.env` (0600), `compose.env`. Chạy lại thì không ghi đè; mất khoá của cửa nhận thì cấp lại cả cặp; `ca.key` được phép cất đi chỗ khác. Từ chối thư mục nằm trong cây mã |
| `compose.sh <thư mục> …` | `docker compose` của đúng bản cài đó. Mọi thứ khác gọi qua nó |
| `up.sh <thư mục>` | Ba kho khoẻ → `siemctl migrate up` → `siem-go` → chờ sẵn sàng. `make single-up` dựng image rồi gọi nó |
| `setup.sh --hang-ngay <thư mục>` | Như trên, thêm hồ sơ `hang-ngay`, `siem-go.service` và lệnh `siemctl` của đúng bản cài đó. `make single-setup` gọi nó |
| `siem-go.service` | Unit systemd: bật máy thì `compose.sh … up`, tắt máy thì `compose.sh … stop` |
| `vector.yaml` | Journald của máy, gửi HTTP tới `ingest`. Kiểm bằng `make vector-test` |

`Dockerfile` ở gốc repo: dựng tĩnh với `CGO_ENABLED=0`, rồi chép `siem-go`, `siemctl` và `content/rules` vào `scratch` cùng chứng chỉ gốc. Chạy bằng uid 65532. Mã commit đi vào bằng `-ldflags`, hiện ở `siem_build_info`: `.git` không vào image nên Go không tự ghi được.

- **Kafka:** một broker, `log.flush.interval.messages=1` ở mức broker, nên mọi topic kể cả `__consumer_offsets` được fsync. Hai topic chính vẫn mang `flush.messages=1` của riêng chúng vì Guard kiểm cái đó. Đo: p99 của Ack ở 1.000 EPS từ 7 ms lên 13 ms, ở 5.000 EPS từ 7 ms lên 27 ms.
- **ClickHouse, PostgreSQL:** cùng image và cấu hình với lab. PostgreSQL dùng image của mục 3.14 từ ticket 19; `max_connections=100`, trong khi `siem-go -target=all` cần tối đa 25 (ba pool 8 và một kết nối của bản chụp nguồn).
- **Mạng:** `siem-go` và `siemctl` chạy ở **mạng của máy chủ**, đúng cách 3B.10 đã định, và tự nghe ở 127.0.0.1. Lý do: `api` chưa có TLS nên chỉ chịu nghe loopback (T-25), mà cổng Docker chuyển vào container không tới được loopback của container. Được thêm: `siemctl` trong container và `siemctl` trên máy chủ dùng chung một `siem.yaml`. Cái mất: tiến trình `siem-go` bị chiếm thì tới được mọi cổng loopback của máy, như khi chạy bằng `make run`.
- **Cổng**, đều ở 127.0.0.1, lệch khỏi lab và `make run`: `ingest` 8445, syslog TLS 6515, `api` 8087, quản trị 9465, PostgreSQL 5434, ClickHouse 8125 và 19002. Kafka không mở cổng nào; nó có một địa chỉ cố định, 10.91.84.10, trong mạng Compose. Trùng mạng nhà thì đổi `SINGLE_NET`. Cửa `ingest` nghe trên mạng thật là việc của 3B.10.
- **Bí mật** vào container bằng tệp 0400 của uid 65532 dưới `/run/secrets`, vì `docker inspect` in ra biến môi trường. Compose chép tệp vào lúc tạo container (`secrets` lấy từ môi trường của lệnh `compose`); gắn thẳng tệp 0600 của người cài thì uid 65532 không đọc được. `SIEM_SECRETS_DIR` cho `siem-go` và `siemctl` đọc: tệp `SIEM_X` là giá trị của biến `SIEM_X`; một tên có ở cả hai nơi là lỗi. `siem-go` không được đưa mật khẩu quản trị nào, chỉ `siemctl` có. `siemctl` in token mới ra stdout, nên container của nó tắt log của Docker.
- **Mật khẩu công khai của repo** làm `siem-go` không khởi động khi kiểu cài khác `lab`; mật khẩu quản trị của `siemctl` thì chưa kiểm. `compose.sh` xoá mọi biến `SIEM_*`, `SINGLE_*`, `COMPOSE_*` của shell trước khi gọi Compose, vì Compose cho shell thắng tệp: shell còn giữ `make lab-env` thì bản cài thật nhận mật khẩu lab.
- **Chưa có nguồn nào** thì `/readyz` là 503, đúng T-33. `up.sh` nói lệnh phải gõ tiếp thay vì đứng chờ.
- **Container nào cũng `restart: always`,** vì sau khi có điện lại không có ai gõ lệnh. Log container xoay vòng ở 5 tệp 20 MB.

**Bản cài hằng ngày**, `design_eps: 10`, ở `/etc/siem-go`. Bốn lệnh, hai lệnh `sudo` do ddevtk gõ:

```sh
sudo install -d -o "$USER" -g "$USER" /etc/siem-go
make single-setup                                               # cấu hình, mật khẩu, chứng chỉ, unit
make single-upgrade                                             # dựng image, áp lược đồ, ba nguồn, chạy
sudo systemctl enable --now /etc/siem-go/siem-go.service        # từ đây tự lên cùng máy
```

- **Ba nguồn,** không phải hai: `laptop` (parser `syslog5424`), `laptop-ssh` (parser `sshd`) và `gia-lap` (`sshd`). Một nguồn chỉ có một parser, và luật dò mật khẩu cần parser `sshd`; gộp vào `laptop` thì đăng nhập sai vào chính máy này không bao giờ thành cảnh báo. `up.sh` tạo nguồn và token đúng một lần, token vào `tokens.env` (0600), tới container bằng tệp như mọi bí mật khác.
- **Vector** đọc `/var/log/journal`, dựng lại từng mục thành một dòng RFC 5424 bọc trong JSON kèm tên unit. Chia luồng theo tên chương trình journald ghi, không dò chữ trong dòng. Bỏ qua unit `docker`, `containerd`, `siem-go`: không bỏ thì log của siem-go quay lại chính nó. Máy nào có unit ghi quá nhiều mà không ai cần tìm thì khai thêm ở `SINGLE_JOURNAL_EXCLUDE` của `compose.env`; cái mất là siem-go không tìm được log của unit đó. Máy của ddevtk khai `warp-svc.service`, vì riêng nó chiếm 58% dung lượng gửi đi (ticket 24). Là root nhưng không có quyền năng nào, vì tệp của journald chỉ root và nhóm `systemd-journal` đọc được.
- **Không mất khi siem-go nghỉ.** Bật xác nhận đầu cuối: con trỏ đọc journald chỉ tiến khi siem-go trả 200. Thứ giữ log trong lúc chờ là chính journald, và giới hạn là hạn giữ của nó. Bộ đệm của Vector nằm trong RAM, không trên đĩa như bản đã duyệt: với bộ đệm trên đĩa thì con trỏ tiến ngay khi log vào bộ đệm, mà bộ đệm chỉ fsync mỗi nửa giây, nên mất điện là mất phần đó. Đo: siem-go trả 503 mãi, sau 13 giây con trỏ vẫn chạy với bộ đệm đĩa, và đứng yên với bộ đệm RAM.
- **Phần ghi lúc tắt máy,** sau khi Vector đã dừng, được đọc ở lần bật sau. Phải thêm `--merge` cho `journalctl`: bản 250 tới 257 của systemd tự bỏ qua lần bật máy trước khi có `--follow`, không báo gì.
- **Có thể trùng.** Vector không đặt được mã lô riêng cho từng lần gửi, nên một lô đã nhận mà câu 200 bị lạc thì gửi lại và thành hai bản. Bộ gửi của siem-go (`loggen`) thì có mã lô nên không bị.
- **401 thì mất:** Vector coi 401 là lỗi không tự hết và bỏ lô đó. Token mới có hiệu lực sau tối đa 10 giây (T-31), nên `up.sh` chờ cửa nhận ra cả ba token rồi mới bật Vector. Thu hồi token của `laptop` khi Vector còn chạy là mất log từ lúc đó.
- **`loggen`** một sự kiện mỗi giây vào `gia-lap` (`SINGLE_LOGGEN_RATE` đổi được, máy của ddevtk dùng 0,1), một kịch bản tấn công mỗi 6 giờ, nên luật và cảnh báo cũng chạy mỗi ngày. Nó ở image riêng, `siem-go-loggen`: image của siem-go vẫn chỉ có hai binary.
- **`make single-upgrade`:** cây làm việc phải sạch và đúng bằng `origin/main`. Dựng image mang mã commit, chép tệp triển khai vào `releases/<phiên bản>`, chạy `siemctl migrate up` bằng image mới, rồi mới đổi `current` và chạy lại. Hỏng ở `migrate` thì bản cũ vẫn chạy, và khởi động lại máy vẫn lên bản cũ. Bản đang chạy không đọc gì từ cây mã, nên sửa mã giữa chừng không đụng tới nó. Giữ ba bản triển khai gần nhất.
- **Hạn tắt lồng nhau:** `siem-go` tự cho mình 30 giây, Docker chờ nó 40, ba kho 60, Vector và `loggen` 30; cộng lại nhiều nhất 130 giây, và systemd chờ 240.
- **Log thật chưa được che** (T-39, tới 3B): dòng `sudo` trong journald có nguyên câu lệnh, kể cả mật khẩu gõ trên dòng lệnh. Nó nằm trong kho 90 ngày và trong Kafka tới khi đủ dung lượng, ai đọc được kho thì thấy.

### 3.9 Cắt điện

`test/powercut/`, tag `powercut`, chạy bằng `make powercut ROUNDS=20 SEED=7`. Cần `/dev/kvm`; thiếu thì in "KHÔNG CHẠY" và thoát lỗi như `make e2e`.

```text
ổ nền, một lần      ảnh Debian 13 ghim SHA-512 → cloud-init cài Docker → kéo image Kafka, ClickHouse → tắt êm    giữ ở ~/.cache
mỗi lượt            phủ lên ổ nền → nạp image siem-go, PostgreSQL → setup.sh, up.sh, hai nguồn → tắt êm → ready.qcow2
mỗi vòng            đĩa phủ mới trên ready.qcow2 → bật → chờ /readyz
                    loggen -ledger so.jsonl gửi từ NGOÀI máy ảo, 200 EPS, có một kịch bản dò mật khẩu
                    sau t giây, t lấy từ (hạt giống, số vòng), 10 tới 40  → SIGKILL tiến trình QEMU
                    bật lại đúng đĩa đó → chờ /readyz → chờ hai nhóm đọc hết phần còn lại
                    so sổ với kho, không nhờ đọc bù
```

- **Sổ:** `loggen -ledger` ghi một dòng cho mỗi lô **sau khi** nhận 200, `Sync` rồi mới gửi lô kế. Dòng gồm mã lô, số dòng log và nguyên thân đã gửi, vì công thức `event_id` băm cả nội dung. Bài thử tính lại `event_id` bằng `ids.HTTPEventID`, nên so được từng sự kiện, không chỉ so số lượng.
- **Đạt:** mọi `event_id` trong sổ có trong kho; kịch bản ra đúng một cảnh báo; từ lúc bật lại, đối soát không phải đọc bù dòng nào. Dòng nằm trong kho hai lần thì chỉ in ra, không tính là hỏng: `normalizer` chốt mốc Kafka vài giây một lần, nên phần sau mốc được xử lý lại.
- **Kết quả ngày 25/12/2026, hạt giống 7:** 20/20 vòng đạt, 111.049 dòng đã nhận 200, mất 0, đọc bù 0, 211 dòng nằm hai lần; lên lại sau 22 tới 62 giây.
- **Không nhờ đọc bù.** Mất một khối trong ClickHouse mà Kafka còn giữ thì đối soát lấy lại được, nên so sổ sau đó sẽ xanh dù fsync hỏng. Vì vậy bài đọc `siem_reconcile_refilled_total` sau một lượt đối soát được nhờ chạy ngay, và đòi nó bằng 0.
- **Phép đối chứng** là một vòng riêng chạy trước: khi siem-go đã sẵn sàng thì đổi `log.flush.interval.messages` của broker và bỏ `flush.messages` ở hai topic, lúc Kafka đang chạy; `Guard` chỉ kiểm lúc khởi động nên không cản. Phải mất. Chạy ba lượt ngày 25/12/2026: mất 164 trên 3.337, 576 trên 3.369, 288 trên 3.367 dòng đã nhận 200. Cú cắt có thể rơi đúng lúc kho vừa đuổi kịp, nên thử tối đa ba vòng. Bản thử ngày 25/12/2026 mất **sạch** ở mọi vòng đã so sổ ([mục 4 của báo cáo](../nghien-cuu/2026-12-25-do-khi-viet-lld-05.md#4-cắt-điện)), nên một vòng là đủ.
- **Ổ của máy ảo:** `cache=writeback`, không `unsafe`, không `-snapshot`; bài thử đọc lại dòng lệnh QEMU và từ chối hai chữ đó.
- Không chạy trong CI: một vòng 2 tới 6 phút tuỳ máy bận, và ổ nền tải khoảng 1 GB. `VMS=2` máy ảo chạy cùng lúc.
- **Docker trong máy ảo** lấy từ kho của Docker, ghim phiên bản. Bản 26 của chính Debian 13 không đưa được bí mật vào image không có shell, nên `up.sh` từ chối Docker dưới 28.

Bản thử đó cũng cho thấy ClickHouse **không có** fsync thì không mở nổi bảng sau khi có điện lại, còn cấu hình của ADR-0037 giữ đủ mọi khối, kể cả dòng nằm trong mảnh đã gộp.

### 3.10 `s3x`: phần S3 dùng chung

```go
package s3x // nơi duy nhất import minio-go

func New(cfg Config) (*Client, error) // luôn TLS; có CAFile thì CHỈ tin CA trong tệp, chỉ lab dùng
func (c *Client) Check(ctx context.Context) error // có phiên bản, có khoá chống xoá, hạn mặc định ≥ 365 ngày
func (c *Client) Put(ctx context.Context, key string, f io.ReadSeeker, size int64) (version string, err error)
func (c *Client) Get(ctx context.Context, key, version string) (io.ReadCloser, error)
func (c *Client) Versions(ctx context.Context, prefix string) iter.Seq2[Version, error]

var ErrUnprotected error // bucket nối được mà không giữ được T-34: phải có người sửa
type Error struct{ … }   // kho từ chối hay không tới được: Op, Status, Code; errclass.Of xếp nhóm được
```

Không có hàm xoá: `jobs` không cần, và không có thì không gọi nhầm được (`TestClient_NoDelete_T34` đỏ khi ai thêm). `Check` sai là **không xuất** và mở sự cố gấp: xuất vào một bucket không khoá là hứa T-34 mà không giữ được.

| Chỗ | Cách làm | Vì sao |
|---|---|---|
| `Check` | Nêu mọi chỗ thiếu một lượt. `ErrUnprotected` khác với "không hỏi được" (`*Error`) | Lỗi đầu cần người sửa bucket, lỗi sau thường tự hết. Nhận cả khoá compliance, vì nó chặt hơn |
| `Put` | Một yêu cầu cho cả tệp, không chia phần. Trần của S3 là 5 GiB, tệp thật khoảng 50 MB | Chết giữa lúc gửi nhiều phần là để lại những phần không ai thấy mà vẫn tính tiền, và khoá của `jobs` không dọn được. Cái mất: đứt mạng thì gửi lại từ đầu tệp |
| | `Content-MD5` đi kèm | Ghi vào bucket có khoá chống xoá thì [S3 đòi một mã kiểm](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html): cái này, hoặc kiểu mới hơn mà không phải nhà nào cũng nhận |
| | `size` khác phần còn lại của `f` thì từ chối trước khi gửi | Quên tua tệp tạm về đầu là gửi lên một tệp rỗng |
| | Kho không trả mã phiên bản thì là `ErrUnprotected` | Lần ghi sau sẽ đè mất tệp |
| `Get` | Bắt buộc có `version` | Bỏ trống là đọc bản mới nhất, tức bản mà kẻ cầm khoá vừa ghi đè |
| `Versions` | `ctx` huỷ giữa hai trang thì vòng kết thúc bằng lỗi | `minio-go` im lặng ở chỗ này, và mục 3.12 coi tệp không thấy là tệp đã mất. Cùng tên thì mới trước cũ sau; xếp theo thứ tự này, không theo giờ, vì SeaweedFS chỉ giữ tới giây |
| Lỗi | Từ phản hồi của kho chỉ giữ mã lỗi S3 và mã HTTP. Kho nói 200 mà thân không đọc được thì chỉ nói kiểu lỗi | Câu trả lời "sai chữ ký" của S3 chép lại cả mã khoá (T-11), và bộ đọc XML dán chữ của máy chủ vào câu lỗi |
| | Kho hỏng hay quá tải, mạng đứt, bị huỷ: Transient. Sai khoá, thiếu quyền, sai chứng chỉ, nhầm cổng, HTTP 501: Bug | Nhóm sau chờ bao lâu cũng không hết |
| Hạn | `s3x` không tự đặt; mọi lời gọi phải mang `ctx` có hạn | Kho từ chối kết nối thì thư viện bỏ cuộc sau 3–6 giây. Kho nhận kết nối rồi im lặng thì mỗi lần thử chờ một phút, 10 lần; đang gửi hay tải thân thì không có hạn nào |

Khoá của `jobs` cần thêm quyền **đọc cấu hình** của bucket: `GetBucketVersioning` và `GetBucketObjectLockConfiguration`. Thiếu quyền thứ hai thì `Check` báo `AccessDenied`, không bao giờ báo "dùng được".

```yaml
clickhouse:
  http_url: http://127.0.0.1:8124      # mới, chỉ jobs dùng, để lấy Parquet
archive:                               # trống endpoint thì không xuất, `archive status` nói "chưa bật"
  endpoint: s3.eu-central-003.backblazeb2.com
  region: eu-central-003
  bucket: siem-go-archive
  access_key: …
  # secret_key đi bằng SIEM_ARCHIVE_SECRET_KEY
  recipient: age1…                     # khoá công khai; khoá đọc không bao giờ nằm trong tệp này
  ca_file: …                           # chỉ lab: CA tự ký
  max_bytes: 9000000000                # trần của cả bucket; trống là không có (mục 3.11)
  every: 2h                            # khoảng cách giữa hai lượt gửi; trống là 30 phút
```

Khai một khoá `archive.*` thì phải khai hết, trừ `ca_file`, `max_bytes` và `every`. Khai dở thì `jobs` và `siemctl archive status` thoát mã 2, nêu mọi khoá còn thiếu. Lệnh khác không đòi: `siemctl query` đọc cùng tệp cấu hình mà không phải cầm khoá của bản lưu. Khoá riêng dán nhầm vào `recipient` bị từ chối mà không chép lại.

`siemctl archive status` hỏi bucket bằng đúng khoá của `jobs`: mã 0 là dùng được hoặc chưa bật, mã 1 là không dùng được hoặc chưa kiểm được, kèm lý do. Nó chỉ đọc cấu hình, **không thử ghi**: một tệp thử sẽ nằm đó đủ 12 tháng. Khoá thiếu quyền ghi vì vậy chỉ lộ ra ở lần xuất đầu.

Lab thêm SeaweedFS ở cổng 8334, TLS bằng CA lab, ba khoá như thật: chủ, `jobs`, pgBackRest (`deploy/lab/seaweedfs/s3.json`). `scripts/lab-s3.sh setup`, do `make lab-up` gọi, tạo hai bucket: `siem-go-archive` khoá governance 365 ngày, và `siem-go-pg` giữ phiên bản cũ 30 ngày. Mỗi khoá chỉ vào được bucket của nó. Cửa của filer và volume chỉ nghe bên trong container: chúng không hỏi khoá nào, nên mở ra là có đường xoá không qua khoá chống xoá. Số liệu mà SeaweedFS mặc định gửi về nhà làm ra nó đã tắt.

**Đã thử trên SeaweedFS 4.59, bằng khoá của `jobs`** (`TestS3_OriginalSurvives_T34`): ghi đè hay xoá xong thì phiên bản gốc vẫn tải về được; xoá đúng phiên bản, xoá theo lô, đòi bỏ qua governance, hay rút ngắn hạn khoá đều bị từ chối. Cũng khoá đó, trên một bucket giữ phiên bản mà **không** khoá, thì xoá được đúng phiên bản gốc (`TestS3_UnlockedOriginalDies_T34`): ở SeaweedFS quyền ghi gồm cả quyền xoá, và thứ giữ bản gốc là khoá chống xoá chứ không phải quyền của khoá.

**Đã thử trên Backblaze ngày 26/12/2026** ([báo cáo](../nghien-cuu/2026-12-26-thu-backblaze.md)): cùng bài, cùng kết quả. Ở đó khoá không có `deleteFiles` nên bị từ chối ngay ở quyền, trước cả khoá chống xoá. Quyền cần có, khai bằng `b2_create_key` vì trang web của họ không cho chọn từng quyền:

| Khoá | Quyền |
|---|---|
| `jobs`, vào bucket sự kiện | `listBuckets`, `readBuckets`, `listFiles`, `readFiles`, `writeFiles`, `readBucketRetentions`, `readFileRetentions` |
| pgBackRest, vào bucket PostgreSQL | `listBuckets`, `readBuckets`, `listFiles`, `readFiles`, `writeFiles` |
| Tải về, vào cả hai | như khoá của `jobs`, bỏ `writeFiles` |

Bucket sự kiện còn cần một quy tắc tự xoá: ẩn sau 365 ngày kể từ lúc gửi, xoá 1 ngày sau khi ẩn. siem-go không xoá gì ở đó (ADR-0044), và việc soát chỉ nhìn 364 ngày gần nhất. `Check` không kiểm quy tắc này: thiếu nó thì tốn tiền chứ không mất log.

Bài đó chạy được với một bucket ngoài lab chỉ bằng cấu hình: khai `SIEM_TEST_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_ACCESS_KEY`, `_SECRET_KEY`. Nó để lại hai phiên bản và một dấu xoá vài chục byte, không dọn được trong 12 tháng.

### 3.11 Xuất một dải

Việc `archive`, mặc định 30 phút một lượt (`archive.every`, 5 phút tới 12 giờ), lỗi thì thử lại sau 5 phút. Bản lưu trễ hơn khoảng cách đó 90 phút là sự cố nhẹ, trễ 24 giờ là gấp. Mỗi lượt gửi ít nhất một tệp cho mỗi partition có gì mới, và đọc lại từng tệp, nên số lượt gọi kho tỉ lệ với số lượt xuất; máy của ddevtk dùng 2 giờ. Từng partition một, từng dải tối đa 500.000 offset.

```text
partition 3, đã xuất tới 18.380.000, verified_to 18.450.000
1. chọn dải                              → [18.380.000, 18.450.000)
2. hỏi tóm tắt                           → 70.000 dòng, 70.000 event_id, min/max của time, ingest_time, received_at
3. dòng + phần có lý do = độ dài dải?    → 70.000 + 0 = 70.000 → được
                                           thiếu mà không có lý do → bỏ dải này, chờ đối soát
4. ClickHouse → sha256 → age → sha256 → tệp tạm 0600 trong state_dir/archive
5. result_rows trong X-ClickHouse-Summary → 70.000, khớp bước 2
   cỡ tệp + bản kê có quá archive.max_bytes? → quá thì dừng cả lượt, chưa gửi gì
6. Put                                   → phiên bản 670b97c0…
7. Get đúng phiên bản đó, băm lại        → khớp sha256_stored
8. Put bản kê                            → từ đây tệp là "trọn"
9. Held.Tx: INSERT archive_files         → rồi xoá tệp tạm
```

```sql
SELECT * FROM siem.events
WHERE topic_id = {t:UUID} AND partition = {p:UInt16} AND offset >= {f:UInt64} AND offset < {e:UInt64}
ORDER BY offset, ingest_time LIMIT 1 BY offset FORMAT Parquet
-- wait_end_of_query=1, max_result_rows=0, output_format_parquet_compression_method=zstd
```

- **`max_result_rows=0` là bắt buộc.** Hồ sơ đọc chặn 200.000 dòng, và câu xuất 500.000 dòng lỗi 396 nếu không bỏ (đã thử bằng đúng tài khoản `siem_reader`).
- **`wait_end_of_query=1`:** đã thử `KILL QUERY` giữa chừng, câu trả về là 500. Không có tuỳ chọn này thì là 200 với tệp cụt.
- **Giá:** 500.000 dòng ra 49 MB trong 2 giây; `age` thêm 0,4 giây và 12 KB. Chỉ `storage/chquery` nói HTTP với ClickHouse (F-02).

| Chết ở bước | Lần sau |
|---|---|
| 4, 5 | Tệp tạm bị dọn lúc bắt đầu lượt; làm lại từ đầu |
| 6, 7 | Có phiên bản mà không có bản kê: mồ côi. Ghi phiên bản mới, bản kê trỏ vào phiên bản mới |
| 8 | Thấy bản kê: tải tệp, băm, khớp thì chỉ ghi `archive_files` |
| 9 | Xong rồi |

Vì `age` mã hoá ra byte khác nhau mỗi lần, làm lại không bao giờ cho "đúng tệp cũ". Đó là lý do nhận ra việc đã xong bằng **bản kê**, không bằng băm.

- **Tìm bản kê có sẵn** chỉ khi có lý do để ngờ, tức là lần chạy liền trước không phải lượt tốt của chính tiến trình này: so số thế hệ của quyền chạy (`Held.Epoch`). Điều kiện đó gồm cả tiến trình vừa khởi động, lượt trước lỗi hay bị ngắt, bản `jobs` khác vừa chạy, và PostgreSQL vừa quay về hôm qua. Khi đó liệt kê từ một ngày trước dòng sớm nhất chưa xuất tới hôm nay, mỗi ngày một lần.
- **Không tin bản kê tìm thấy:** phải đúng mã bản cài, topic, partition, đầu dải; số dòng và số `event_id` phải bằng số kho đang có; tệp phải tải về được và khớp băm. Sai thì log ERROR và xuất lại. Tên có nhiều phiên bản thì đọc phiên bản đầu tiên.
- **Tên:** `events/dt=2026-12-23/p=3/0b9d6c1e-18380000-18450000.parquet.age`, bản kê cùng tên, đuôi `.json`. `dt` là ngày `received_at` nhỏ nhất của dải.
- **Bản kê** như ở kế hoạch, thêm `version_id`, `bytes`, và `excused` là danh sách `{from, to, reason}`. Nó không mã hoá, và không chứa gì từ nội dung log. `schema` là số migration ClickHouse mới nhất đổi cột của `events`. Một dòng có lý do mà vẫn có trong kho thì vẫn nằm trong `excused`, nên `rows` cộng độ dài `excused` không nhỏ hơn độ dài dải, nhưng có thể lớn hơn.
- **Đủ hay chưa** (bước 3) xét bằng tập hợp: mọi offset của dải, trừ phần có lý do, phải có trong kho. Trừ số lượng thì một dòng có lý do mà vẫn có mặt sẽ che đúng một dòng thiếu thật.
- **Đã xuất tới giờ nào:** giờ đối soát sớm nhất trong các partition của topic đang dùng, khi mọi partition đã đuổi kịp. Còn dải vướng thì giữ giờ của lượt trước. Topic đã bị xoá vẫn được xuất nhưng không tính vào độ trễ, vì không ai đối soát nó nữa.
- **Dải vướng mãi** (kho xoá theo hạn trước khi kịp xuất) thì câu báo sự cố nêu sẵn lệnh `siemctl reconcile run -partition … -from … -to …`, phủ hết phần chưa xuất của partition: Kafka còn giữ thì đối soát ghi lý do, và lượt sau xuất được. Kafka cũng không còn thì phải thêm `-mark-lost`. Bật bản lưu trên một bản cài đã chạy lâu hơn hạn giữ log là gặp ngay ca này, mỗi partition một lệnh.
- **Chưa từng xuất hết lần nào** thì báo cáo giữ giờ bắt đầu vướng, và độ trễ tính từ giờ đó. Nếu không, bản lưu vướng từ ngày đầu không có con số nào để gọi là trễ, và không ai được báo.
- **Dải vướng của topic đã bị xoá** hiện ở `archive status` nhưng không làm trễ topic đang dùng: không còn gì để đối soát nó.
- **Trần của bucket** (`archive.max_bytes`, 0 là không có). Hỏi **trước khi gửi**, vì tệp đã gửi bị khoá 365 ngày, không ai trong hệ xoá được. Tệp kế tiếp sẽ quá trần thì dừng cả lượt, mở sự cố gấp `archive-full`; từ 90% thì báo trước bằng `archive-nearly-full`.
  - **Đếm thứ đang nằm trên kho,** mọi phiên bản của cả bucket, không đếm `archive_files`: lần gửi đứt giữa chừng để lại một tệp mà PostgreSQL không biết, vẫn bị khoá và vẫn tính tiền. Không đếm được thì không gửi.
  - Liệt kê cả bucket khi có lý do để ngờ (cùng điều kiện với việc tìm bản kê), khi lần đếm trước đã 24 giờ, và ở mọi lượt trong lúc đang đầy. Còn lại thì cộng dồn những gì chính tiến trình này gửi, tính cả lần gửi hỏng. Một năm là 420.000 tên, nên không liệt kê mỗi lượt.
  - **Cái mất khi chạm trần:** log mới không còn bản sao ngoài máy, và hết hạn giữ log thì kho xoá cả phần chưa gửi (TD-36). Không tự xoá tệp cũ để lấy chỗ: khoá của `jobs` cố ý không có quyền đó (T-34).
  - Hai chỗ hở nhỏ: thư viện S3 tự gửi lại một tệp mà kho đã nhận thì bản thừa chỉ được thấy ở lần đếm sau, tối đa 24 giờ; và chỉ một bản `jobs` xuất mỗi lúc. Vì vậy đặt trần thấp hơn mức thật sự không được vượt.
- **Khoá:** `recipient` nhận cả X25519 (`age1…`) lẫn khoá hậu lượng tử (`age1pq1…`). Bản cài thật dùng khoá hậu lượng tử (ddevtk, 26/12/2026): log chép trộm hôm nay thì sau này cũng khó mở. Khoá đọc trên phiếu dài 77 ký tự, X25519 là 74, nên gõ tay như nhau; phần dài là khoá công khai trong `siem.yaml`, 1.959 ký tự.

### 3.12 Soát bản lưu và T-34

Việc `archive-audit`, mỗi 24 giờ, lỗi thì thử lại sau 1 giờ: đọc `archive_files` của 364 ngày gần nhất, rồi `Versions("events/")` và so. Thứ tự đó để tệp vừa được xuất giữa hai lần đọc không thành "đã mất". Danh sách đứt giữa chừng là lỗi của lượt, không phải kết luận.

| Thấy | Thì |
|---|---|
| Phiên bản đã ghi, hay bản kê, không còn | Sự cố gấp `archive-missing` |
| Phiên bản mới nhất khác phiên bản đã ghi, hoặc là dấu xoá | Sự cố gấp `archive-tampered` |
| Bản kê có hơn một phiên bản, nội dung khác nhau hay có dấu xoá | Sự cố gấp `archive-tampered`; phiên bản **đầu tiên** là bản đúng |
| Bản kê có nhiều phiên bản giống hệt nhau | Mồ côi: mạng đứt lúc kho vừa nhận xong thì `minio-go` gửi lại. Coi là bị đè thì một sự cố giả đứng đó đủ 12 tháng |
| Bản kê chỉ còn dấu xoá | Đã mất: sự cố gấp `archive-missing` |
| Phiên bản cũ hơn phiên bản đã ghi | Mồ côi của mục 3.11, chỉ đếm |

Mỗi loại một sự cố, nêu số chỗ **chưa ai xác nhận**. Tệp và bản kê của nó là hai chỗ riêng, dưới hai tên: mất cả hai thì đếm hai.

**Xác nhận đã xem** ([ADR-0045](../adr/0045-xac-nhan-da-xem-ban-luu-bi-pha.md)). Tệp mất thì không trở lại, phiên bản đè lên thì bị khoá 12 tháng, nên không có xác nhận thì sự cố đứng mở và lần phá sau không có tin.

- Khoá của một chỗ là (tên, loại, phiên bản đang che). Đè lần nữa lên đúng tệp đó ra phiên bản mới, nên là một chỗ mới.
- Lượt soát, trong một `Held.Tx`: xoá dòng không còn lệch, thêm dòng mới, đếm dòng chưa xác nhận. Chỉ dòng vừa thêm vào log ERROR, tối đa 20 dòng một lượt.
- `siemctl archive ack` in 20 chỗ đầu và tổng số, đòi gõ lại tổng số, ghi `acked_at` cho **đúng danh sách đã đọc**, rồi nhờ `jobs` soát lại ngay (`lease.Do`) và nêu chỗ mới nếu có. Không có terminal thì mã 2, không có cờ trả lời thay. Không soát lại được thì mã 1, và câu lỗi nói lời xác nhận đã được ghi.
- `siemctl archive status` đọc thẳng từ bảng: chưa xác nhận đứng trước, đã xác nhận ghi "(đã xem)". Tên và lý do do `jobs` ghi nên được thoát ký tự điều khiển.
- Cột `why` không có trong bảng của ADR: "bị đè" và "bị ẩn" cùng là `tampered`, và người đọc cần biết là cái nào.

`siemctl archive verify <tên>` tải đúng phiên bản, băm, so, rồi so bản kê đầu tiên với dòng trong PostgreSQL. Bản gốc còn nguyên mà bị một phiên bản mới hơn hay một dấu xoá che thì cũng là lệch, với câu nói riêng. `-all` làm hết, bốn tệp cùng lúc. Tệp lệch không làm dừng các tệp sau. Mã thoát 1 khi có tệp lệch hay có tệp chưa kiểm được. Lệnh này không giải mã nên không cần khoá đọc.

### 3.13 Hạn giữ log

```text
$ siemctl retention show
LỚP   KHAI      LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG
0     90 ngày   90 ngày            có

$ siemctl retention set 0 30
Rút lớp 0 từ 90 xuống 30 ngày. Chỉ áp cho log nhận từ bây giờ; log cũ giữ hạn cũ.
Gõ lại số ngày để xác nhận: 30
Đã ghi. Các tiến trình nhận hạn mới trong 10 giây.
```

- Ghi `storage_classes` và tăng số phiên bản trong cùng giao dịch, qua `source.Store`; `normalizer` nhận trong 10 giây như mọi thay đổi nguồn. Không có terminal thì phải truyền `-confirm 30`. Kéo dài không hỏi.
- Câu ghi so cả số ngày cũ đã cho người vận hành xem: ai đó đổi nó trong lúc đang hỏi thì từ chối, không áp lời xác nhận "từ 90 xuống 30" lên một con số khác. Lớp chưa khai thì `set` khai nó và không hỏi, vì chưa có log nào của nó.
- "Log mới nhất giữ" đọc từ dòng có `received_at` lớn nhất của từng lớp, đếm theo ngày UTC. Giờ nhận lớn nhất lấy từ chỉ mục min-max của phân vùng nên không quét bảng: đo với 6 triệu dòng, 27 part, câu chỉ mở 3 part và mất 8 ms.
- Việc `retention-check`, mỗi 24 giờ (**ca nano số 6**): với từng lớp, so số ngày khai với `expires_at − received_at` của dòng mới nhất, và so `TTL` của bảng với `TTL expires_at`. Lệch thì sự cố gấp. Dòng nhận trước lúc đổi hạn cộng 1 giờ thì chưa xét, theo cột `storage_classes.changed_at`; sửa tay bằng SQL không đặt cột đó nên bị bắt ngay.
- `show` tự so tại chỗ và in từng dòng `LỆCH`, thay vì chờ kết quả hằng ngày: vừa sửa xong mà còn thấy sự cố của hôm qua thì không ai tin lệnh này nữa. Dòng cuối nói lần kiểm hằng ngày gần nhất, để thấy việc nền có còn sống không.
- Công thức hạn giữ (`Policy`) và phép so nằm ở gói `retention`, tầng dưới cùng, để `normalize`, `source`, `storage` cùng dùng mà không gói nào import gói nào.

### 3.14 Sao lưu PostgreSQL

`deploy/postgres/Dockerfile`: image PostgreSQL của lab thêm gói `pgbackrest` 2.60 của Alpine. Cấu hình đã chạy thử, sao lưu ba lần, bỏ bản quá hạn, rồi quay về đúng giữa hai câu lệnh:

```ini
[global]
repo1-type=s3
repo1-s3-uri-style=path
repo1-cipher-type=aes-256-cbc
repo1-retention-full=14
repo1-bundle=y
compress-type=zst
start-fast=y
# bucket, endpoint, khoá và repo1-cipher-pass ở /etc/pgbackrest/conf.d/secret.conf, 0400, uid 70
[siem]
pg1-path=/var/lib/postgresql/18/docker
pg1-user=siem_admin                  # image này không có role postgres
pg1-database=siem
```

PostgreSQL chạy với `archive_mode=on`, `archive_timeout=60` (`SINGLE_WAL_SECONDS` ở `compose.env`, tối đa 300; mỗi đoạn là ba lượt gọi kho), `archive_command='pgbackrest --stanza=siem archive-push %p'`. Lab giữ `archive_mode=off`, trừ bài thử.

- **Bật bằng một tệp:** thư mục cài có `pgbackrest.conf` thì `compose.sh` đưa nó vào container và đặt `archive_mode=on`; không có thì mọi thứ như trước. Nội dung tệp đổi thì nhãn của container đổi, nên `up.sh` tạo lại PostgreSQL. Image là `siem-go-postgres`, dựng từ `deploy/postgres`, tên theo nội dung thư mục đó: lên bản mới của siem-go không khởi động lại PostgreSQL.
- `siemctl backup run` chạy **trên máy chủ**, không trong container: `up.sh` lấy binary ra từ image, và `deploy/single/siemctl.sh` chọn chỗ chạy cho từng lệnh. Nó gọi `stanza-create`, `backup --type=full` rồi `info --output=json` bằng `docker exec`, và ghi dòng `backup` của `job_state` kể cả khi hỏng. `info` thoát 0 cả khi không nối được kho, nên phải đọc mã trạng thái trong JSON.
- Khai `recovery.postgres_container` trong `siem.yaml`; `setup.sh` điền sẵn.
- `siem-go-backup.timer` gọi `backup run` mỗi ngày lúc 02:30, `Persistent=true`. Không nằm trong `jobs`: việc này cần đọc thẳng thư mục dữ liệu.
- Việc `wal-check` của `jobs`, mỗi phút: đọc `pg_stat_archiver` (role `siem_app` đọc được). Có đoạn đã đóng mà chưa ra được, và lần đẩy cuối quá 10 phút, là sự cố nhẹ; quá 1 giờ là gấp. "Có đoạn chưa ra" xét bằng số thứ tự đoạn hoặc lần đẩy hỏng gần nhất, không bằng tuổi: database không ai ghi thì lần đẩy cuối già đi mãi mà không có gì sai. Việc này cũng báo khi bản đầy đủ gần nhất quá 49 giờ.
- **Bản dựng lại** (`deploy/single/verify.compose.yaml`) phải có `max_connections` bằng bản thật trở lên, không thì PostgreSQL dừng giữa lúc phát lại WAL.
- `siemctl backup status`: bản đầy đủ gần nhất, tuổi của WAL cuối, lần kiểm phiếu cuối. Sao lưu đã chạy mà 49 giờ chưa ra bản nào cũng là sự cố, không chỉ khi bản cũ quá tuổi.
- **Dung lượng:** `backup run` cộng mọi phiên bản trong bucket này bằng khoá chỉ đọc của phiếu, và `backup status` in ra. Từ 80% của `recovery.max_bytes` là sự cố nhẹ. siem-go không tự chặn phần này: ngừng gửi thì WAL dồn lại tới khi đầy ổ đĩa của PostgreSQL. Đo ngày 26/12/2026: mỗi bản đầy đủ 5 MB, WAL khoảng 3 KB mỗi phút.
- **Bucket riêng, khoá riêng.** pgBackRest phải tự xoá bản quá hạn nên khoá của nó xoá được theo tên; bucket giữ phiên bản cũ 30 ngày để kẻ cầm khoá đó không xoá được bản trước. Khoá không được có quyền xoá đúng phiên bản (`deleteFiles` ở Backblaze): có thì 30 ngày đó không giữ được gì. Đã thử, pgBackRest bỏ bản quá hạn mà không cần quyền này.
- Bí mật vào container bằng tệp, không bằng biến môi trường: `docker inspect` in ra biến môi trường.

### 3.15 Phiếu khôi phục

```text
$ sudo siemctl backup kit
PHIẾU KHÔI PHỤC siem-go · 26/12/2026 · mã bản cài 6f1c…

  1  chỗ lưu                s3.eu-central-003.backblazeb2.com
     vùng                   eu-central-003
  2  bucket sự kiện         siem-go-archive
     bucket PostgreSQL      siem-go-pg
  3  khoá tải về, mã        0035f1…                    (chỉ đọc, vào cả hai bucket)
     khoá tải về, bí mật    K003…
  4  khoá đọc sự kiện       AGE-SECRET-KEY-PQ-1…
  5  khoá đọc PostgreSQL    …
  6  khoá bản cài           …
  7  bản siem-go            v0.2.0

In ra giấy hoặc cất vào trình quản lý mật khẩu. Không để trên máy này…
Cất xong thì chạy: siemctl backup kit check
```

- Chỉ in ra terminal; đầu ra không phải terminal thì từ chối, trừ khi có `-force`. Không ghi gì vào log. Thiếu một mục thì từ chối in: phiếu thiếu không dựng lại được gì.
- **Khoá nằm ở đâu trên máy:** `pgbackrest.conf` và `recovery.env` của thư mục cài, 0600. `recovery.env` không vào container nào. `deploy/single/storage.sh` hỏi chỗ lưu và ba khoá của nhà cho thuê, sinh hai khoá mã hoá, ghi cả bốn tệp, và từ chối chạy lần hai: khai đè là đổi khoá giữa chừng.
- `kit check` hỏi mục 3 tới 6, không hiện chữ gõ vào. Rồi, **chỉ bằng thứ vừa gõ**: mở dấu của khoá bản cài ở PostgreSQL; tải bản kê và tệp mới nhất, giải mã, so `sha256_plain`; chạy `pgbackrest info` với khoá vừa gõ. Đạt thì ghi dòng `kit-check` của `job_state`, chu kỳ 90 ngày.
- Sai thì nói mục nào sai và không chép lại thứ đã gõ. Khoá PostgreSQL sai không báo là "sai khoá": AES-CBC giải ra byte ngẫu nhiên và pgBackRest than tệp sai dạng, nên siem-go đổi loại lỗi đó thành "mục 5". Chưa có gì trên kho để thử cũng không phải là đạt.
- Chưa đạt lần nào, hay quá 90 ngày, thì `backup status` nói ở dòng đầu, và có một sự cố nhẹ `kit-unchecked` mở cho tới lần kiểm đạt kế.
- Mục 6, khoá bản cài, có từ ticket 30. Lần kiểm đạt ghi lại số mục, nên phiếu in từ trước đó bị nhắc là đã cũ.
- **Mật khẩu PostgreSQL của các target (`siem_app`, `siem_api`) không lên phiếu**, dù ADR-0046 đoán là `siem_api` sẽ cần. Dựng lại trên máy mới thì `setup.sh` sinh mật khẩu mới và `siemctl migrate up` đặt lại cho từng role, nên mất mật khẩu cũ không mất gì. Phiếu chỉ giữ thứ không sinh lại được.
- **Dựng lại xong thì xem lại người dùng:** `siemctl user list`. Bản sao lưu trả sổ người về đúng lúc nó được chụp, nên người bị khoá **sau** lúc đó sẽ vào lại được (khoá lại bằng `siemctl user disable`), và mật khẩu đổi sau lúc đó quay về mật khẩu cũ (LLD 07 mục 6).

### 3.16 Khôi phục thử hằng tuần

`siemctl restore verify`, chạy bằng root trên máy chủ, timer Chủ nhật 03:00, `Persistent=true`. `deploy/single/verify.compose.yaml` là một dự án Compose riêng, mạng riêng, volume riêng, không cổng nào trùng bản đang chạy.

```text
0. đĩa trống ≥ 8 GB                         → không đủ: "không chạy", thoát 3
1. pgBackRest restore vào volume trống      → bật với archive_mode=off
   install_id đúng                          → giờ của WAL cuối = phần mất của PostgreSQL
2. liệt kê bản kê 7 ngày gần nhất           → các dải nối nhau, chỗ hở phải nằm trong "excused"
   cộng một ngày cũ lấy ngẫu nhiên          → tối đa 3 GB, quá thì lấy mẫu và nói rõ
                                              recovery.verify_days, recovery.verify_files đổi được cả hai
3. từng tệp: tải, băm, giải mã, băm         → khớp bản kê
4. bảng dựng bằng migration thật            → nạp Parquet, đếm dòng và event_id → khớp bản kê
5. archive_files của PostgreSQL vừa khôi phục → mọi dòng của nó có trên kho đối tượng, đúng phiên bản
6. phần mất của sự kiện = bây giờ − exported_to của việc xuất, đọc ở PostgreSQL vừa khôi phục
7. ghi job_state của bản đang chạy; xoá hai kho tạm, kể cả khi hỏng giữa chừng
```

- **Phần mất không lấy từ tệp mới nhất.** Một partition kẹt cả tuần sẽ bị tệp mới của partition khác che. `exported_to` là giờ mà mọi partition đều đã xuất tới. Chưa có nó thì lệnh nói "chưa biết".
- **Kho tạm không tự xoá dòng quá hạn** (`SYSTEM STOP TTL MERGES`). Bản lưu giữ một năm, còn kho chỉ giữ tới `expires_at`: để yên thì tệp cũ vừa nạp xong đã mất dòng.
- **Quá 3 GB thì bỏ phần giữa.** Ngày cũ được tối đa một phần ba, hay phần mà các ngày gần không dùng tới; còn lại lấy từ tệp mới nhất lùi về. Chung một trần thì ở khoảng 350 EPS trở lên riêng ngày cũ đã hết 3 GB, và chữ "đạt" không nói gì về những phút cuối.
- **Trần theo số tệp** (`recovery.verify_files`) chia như trần theo dung lượng. Bản kê thì vẫn đọc hết trong khoảng `recovery.verify_days`, vì phải biết các dải có nối nhau không. Máy của ddevtk: 3 ngày, 500 tệp, khoảng 1.250 lượt đọc mỗi tuần thay vì 9.200. Cái mất: tệp từ ngày thứ tư trở đi chỉ được mở thử khi trúng "ngày cũ"; việc soát mỗi ngày vẫn thấy tệp nào mất hay bị đè.
- **Chỗ hở ở bước 2 được bỏ qua khi có tệp ở ngày khác lấp đúng chỗ đó.** Một dải toàn phần thiếu có lý do không có giờ nhận nào, nên tệp của nó mang ngày xuất.
- **Mỗi lúc một lượt,** bằng khoá advisory trên PostgreSQL của bản cài: lượt sau dọn chỗ tạm trước khi bắt đầu, nên sẽ xoá kho của lượt đang chạy. Tên dự án tạm có tám ký tự đầu của mã bản cài, nên hai bản cài trên một máy không đụng nhau.
- Hai bucket đều vào bằng khoá chỉ đọc của phiếu. Mật khẩu của ClickHouse tạm là ngẫu nhiên cho mỗi lượt.
- Quá tám ngày chưa có lần đạt là sự cố gấp; việc `wal-check` của `jobs` nhìn hộ, như với bản đầy đủ (mục 3.14).
- **Bật timer phải `systemctl link` tệp `.service` trước.** Unit nằm ngoài thư mục của systemd, và timer không tìm ra nó thì không chạy.
- **`archive_mode=off` ở bản khôi phục là bắt buộc.** Nếu không, nó đẩy WAL của mình vào đúng kho sao lưu của bản thật.
- **Bước 4 dùng `chmigrate`,** không chép DDL: Parquet cũ nạp vào lược đồ mới cũng là thứ cần thử. Cột mới thiếu trong tệp cũ thì lấy mặc định.
- Dọn dẹp dùng `context.WithoutCancel` có hạn riêng. Lần trước chết giữa chừng thì lần này xoá dự án tạm cũ trước khi bắt đầu.
- Thoát 0 là đạt, 1 là không đạt kèm bước và tên tệp, 3 là không chạy.

## 4. Dữ liệu

### 4.1 PostgreSQL

Đã chạy trên 18.7, hai lần liên tiếp không lỗi. `00005_viec_nen.sql` (ticket 04), `00006_doi_soat.sql` (05), `00007_ban_luu.sql` (16).

```sql
CREATE TABLE IF NOT EXISTS siem.job_state (
    job           text PRIMARY KEY CHECK (job ~ '^[a-z][a-z-]{1,31}$'),
    period        interval    NOT NULL CHECK (period > interval '0'),
    next_run_at   timestamptz NOT NULL DEFAULT now(),
    lease_owner   text,
    lease_until   timestamptz,
    lease_epoch   bigint      NOT NULL DEFAULT 0,
    started_at    timestamptz,                 -- khác NULL mà quyền đã hết hạn: lần trước sập
    crashes       smallint    NOT NULL DEFAULT 0,
    last_ok_at    timestamptz,
    last_error    text,                        -- chỉ loại lỗi (T-17)
    request       jsonb,                       -- siemctl đặt, lần chạy kế đọc rồi xoá
    detail        jsonb       NOT NULL DEFAULT '{}',
    registered_at timestamptz NOT NULL DEFAULT now()   -- "chưa chạy lần nào" tính từ đây
);
ALTER TABLE siem.storage_classes ADD COLUMN IF NOT EXISTS changed_at timestamptz NOT NULL DEFAULT now(); -- mục 3.13
CREATE TABLE IF NOT EXISTS siem.reconcile_state (
    topic_id      uuid    NOT NULL,
    partition     integer NOT NULL CHECK (partition >= 0),
    first_offset  bigint  NOT NULL CHECK (first_offset >= 0),            -- bản lưu bắt đầu từ đây
    verified_to   bigint  NOT NULL CHECK (verified_to >= first_offset),
    verified_time timestamptz,
    sweep_to      bigint,                                                -- NULL: quay vòng từ đầu
    refills       bigint  NOT NULL DEFAULT 0 CHECK (refills BETWEEN 0 AND 4294967295),
    PRIMARY KEY (topic_id, partition)
);
CREATE TABLE IF NOT EXISTS siem.reconcile_excused (
    topic_id    uuid        NOT NULL,
    partition   integer     NOT NULL,
    from_offset bigint      NOT NULL,
    to_offset   bigint      NOT NULL CHECK (to_offset > from_offset),
    reason      text        NOT NULL CHECK (reason IN ('dead_letter', 'expired', 'no_record', 'lost')),
    noted_at    timestamptz NOT NULL DEFAULT now(),
    acked_at    timestamptz,                   -- chỉ cho 'lost'
    PRIMARY KEY (topic_id, partition, from_offset)
);
CREATE TABLE IF NOT EXISTS siem.reconcile_dlq (
    topic_id uuid NOT NULL, partition integer NOT NULL, read_to bigint NOT NULL,
    PRIMARY KEY (topic_id, partition)
);
CREATE TABLE IF NOT EXISTS siem.archive_files (
    topic_id      uuid        NOT NULL,
    partition     integer     NOT NULL,
    from_offset   bigint      NOT NULL,
    to_offset     bigint      NOT NULL CHECK (to_offset > from_offset),
    key           text        NOT NULL UNIQUE,
    version_id    text        NOT NULL,
    row_count     bigint      NOT NULL,
    bytes         bigint      NOT NULL,
    sha256_plain  bytea       NOT NULL CHECK (octet_length(sha256_plain) = 32),
    sha256_stored bytea       NOT NULL CHECK (octet_length(sha256_stored) = 32),
    min_time      timestamptz,                 -- NULL khi cả dải là phần có lý do
    max_time      timestamptz,
    uploaded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (topic_id, partition, from_offset)
);
CREATE TABLE IF NOT EXISTS siem.archive_findings (  -- 00015, ADR-0045
    file_key   text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('missing', 'tampered')),
    version_id text        NOT NULL,             -- rỗng khi missing
    why        text        NOT NULL,
    found_at   timestamptz NOT NULL DEFAULT now(),
    acked_at   timestamptz,
    PRIMARY KEY (file_key, kind, version_id)
);
REVOKE INSERT, UPDATE ON siem.archive_findings FROM siem_app;
GRANT INSERT (file_key, kind, version_id, why) ON siem.archive_findings TO siem_app;
REVOKE DELETE ON siem.job_state, siem.reconcile_state, siem.reconcile_dlq FROM siem_app;
REVOKE UPDATE, DELETE ON siem.reconcile_excused, siem.archive_files FROM siem_app;
```

Lược đồ không cấm các dải trong `reconcile_excused` chồng nhau; câu ghi giữ điều đó (mục 3.4). Go vẫn hợp chúng lại trước khi dùng, không bao giờ cộng độ dài. Tìm phần `lost` chưa xác nhận là đọc cả bảng, mỗi lượt một lần: 78 ms với 1 triệu dòng, nên chưa cần chỉ mục.

Nhận quyền, cho mỗi việc:

```sql
UPDATE siem.job_state j
SET lease_owner = $1, lease_until = now() + interval '30 seconds', lease_epoch = j.lease_epoch + 1,
    started_at = now(), crashes = j.crashes + (j.started_at IS NOT NULL)::int
FROM (
    SELECT job FROM siem.job_state
    WHERE job = ANY($2) AND (next_run_at <= now() OR next_run_at > now() + period + interval '1 minute') -- xa hơn thế: đồng hồ vừa bị chỉnh lùi
      AND (lease_until IS NULL OR lease_until < now())
      AND (started_at IS NULL OR started_at > now() OR started_at + CASE crashes WHEN 0 THEN interval '0' WHEN 1 THEN interval '5 minutes'
                                              WHEN 2 THEN interval '30 minutes' ELSE interval '6 hours' END <= now())
    ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED
) due
WHERE j.job = due.job
RETURNING j.job, j.lease_epoch, j.crashes, j.request;
```

### 4.2 ClickHouse và Kafka

Không migration ClickHouse nào. Kafka: `retention.ms=-1` cho hai topic chính, qua `siemctl migrate up`.

## 5. Trần

| Trần | Giá trị | Chạm thì | Số từ đâu |
|---|---|---|---|
| Offset một lượt đối soát | 300 triệu | Phần mới trước, phần cũ quay vòng | ADR-0043; khoảng 7–12 giây suy từ số đo |
| Dải có lý do mỗi partition | 10.000 | Partition đó chỉ kiểm phần mới, sự cố gấp | Đoán; 1 triệu offset dựng tập hợp mất 12 ms |
| Dải hết hạn tìm ra trong một lượt, mỗi partition | 10.000 | Lượt kế chạy ngay | Đo: kho từ chối câu đếm có 2,5 triệu dải |
| Đọc bù một lượt; partition cùng lúc | 5 triệu offset; 4 | Lượt kế chạy ngay | Đoán |
| Kết nối PostgreSQL mỗi pool | 8 | Câu kế chờ | Mặc định của pgx là số nhân CPU: máy 64 nhân vượt trần 100 của PostgreSQL |
| Thư lỗi đọc mỗi lượt | 100.000, hai lần đọc cộng lại | Chưa đọc bù; lượt kế chạy ngay | Kế hoạch |
| Mức đầy | 90%, mở lại dưới 80%; chưa đủ mẫu thì 70%, mở lại dưới 60% | 503, ngừng đọc | ADR-0021, 0042 |
| Đĩa trống | 15 GB báo; 5 GB dừng nhận, 6 GB mở lại | 503 | G2-4 |
| Mẫu mỗi partition | 4.096 | Gộp hai mẫu kề | Tính: khoảng 100 KB mỗi partition |
| Một tệp Parquet | 500.000 offset | Tệp kế | Đo: 49 MB |
| Tệp tạm | 1 tệp mỗi lúc | | |
| Bucket của bản lưu | `archive.max_bytes`, mặc định không có; bản cài hằng ngày 9 GB | Ngừng gửi sự kiện, sự cố gấp; báo trước từ 90% | 10 GB miễn phí của Backblaze, chừa 1 GB cho PostgreSQL (ddevtk, 26/12/2026) |
| Kho của pgBackRest | `recovery.max_bytes`, mặc định không có; bản cài hằng ngày 1 GB | Chỉ báo, từ 80% | Đo 5 MB mỗi ngày, giữ 44 ngày: khoảng nửa GB cả WAL |
| Một lần gửi lên S3 | 5 GiB; thư viện thử tối đa 10 lần | Lỗi, lượt sau gửi lại | S3; đo: bỏ cuộc sau 3–6 giây khi kho từ chối kết nối, còn kho im lặng thì mỗi phút mới thử một lần |
| Lượt gọi kho | Backblaze không thẻ: mỗi ngày 2.500 đọc, 2.500 liệt kê, 1 GB tải về | Kho từ chối tới 0 giờ GMT; WAL và sự kiện chờ rồi gửi tiếp | Trang Caps & Alerts; siem-go dùng khoảng 480 lượt đọc ngày thường, 1.700 ngày khôi phục thử |
| Khôi phục thử | 3 GB Parquet; cần 8 GB trống; 2 giờ | Lấy mẫu; "không chạy"; không đạt | Kế hoạch; 2 giờ là đoán |
| RAM của kiểu một máy | Kafka 1 GB, ClickHouse 3 GB, PostgreSQL 512 MB, `siem-go` 1 GB | Container bị giết rồi tự bật lại; ClickHouse từ chối câu vượt trần trước | Đo lúc gần như không tải: 416, 224, 37, 9 MB; ở 1.000 EPS trong một phút: 461 (cao nhất 604), 302, 55, 90 MB. `siemctl` cũng có trần 1 GB. Một câu tìm ở đây dùng tối đa khoảng 2,7 GB, không phải 4 GB như ở lab |
| Máy ảo cắt điện | 4 GB RAM, 4 nhân, 12 GB đĩa | Bài từ chối chạy khi máy còn dưới 5 GB RAM | Đo khi đủ bốn container: 1,3–1,5 GB trong máy ảo, QEMU giữ 2,7–2,8 GB |

Trần là hằng trong mã, chưa phải cấu hình, trừ những trần do nhà cho thuê đặt ra: `archive.max_bytes`, `recovery.max_bytes`, `recovery.verify_files`.

## 6. Khi lỗi

| Tình huống | Người dùng thấy | Bên trong |
|---|---|---|
| ClickHouse chết | Không gì mới; hàng đợi tăng | `reconcile`, `archive` lỗi, thử lại; mốc đứng yên. Hàng đợi 90% thì `normalizer` rồi `ingest` dừng |
| Kafka chết | 503 như giai đoạn 1 | Đối soát lỗi, giữ mốc. Luật và `archive` vẫn chạy |
| Kafka ghi được mà hỏi số đo lỗi | Không gì trong nhiều giờ | Mức đầy tăng theo byte tự ghi; log ERROR sau 5 phút |
| PostgreSQL chết | Vẫn 200 | Không việc nền nào chạy; `Fill` không cần PostgreSQL (INV-15) |
| PostgreSQL quay về hôm qua | Không gì | Kiểm lại từ mốc cũ; bản kê có sẵn được nhận lại |
| Kafka xoá phần kho đang thiếu | `status` nói mất hẳn, ở dải nào | Sự cố gấp tới khi `ack`; mốc vẫn đi tiếp. Phần đã kiểm xong từ trước mà cả hai nơi cùng mất thì đối soát không thấy (ADR-0043), chỉ còn trong bản lưu |
| Topic lỗi không đọc được | Không gì | Lượt có chỗ thiếu thì lỗi, thử lại sau 1 phút; mốc đứng yên |
| Chết giữa đọc bù | Không gì | Lượt sau dùng số kế tiếp; tệ nhất là dòng trùng, `event_id` như cũ |
| Topic bị tạo lại | Tiến trình thoát, khởi động lại | Mã topic mới là dòng trạng thái mới; tên tệp có mã topic nên không đè |
| Kho đối tượng chết | `archive status`: "chưa kiểm được", kèm lý do | Dải dồn lại, xuất bù theo thứ tự; trễ 2 giờ sự cố nhẹ, 24 giờ gấp |
| Bucket không có khoá chống xoá | `archive status` nói rõ | Không xuất, sự cố gấp |
| Xuất trễ hơn hạn giữ log | | Kho tự xoá phần chưa xuất. Lỗ này còn tới 4.5; hạn tối thiểu 7 ngày và báo ở 24 giờ là hai thứ chặn |
| Đĩa còn dưới 5 GB | 503 | Phần đã nhận vẫn vào kho |
| Mất điện kiểu một máy | Dừng tới khi có điện | Tự bật lại; không mất gì đã 200; có thể có dòng trùng |

## 7. Quan sát

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `siem_job_runs_total` | `job`, `result` = `ok`, `error`, `lost_lease`, `panic` | Một lượt bị ngắt vì tắt thì không đếm |
| `siem_job_run_seconds` | `job` | histogram |
| `siem_job_last_ok_age_seconds` | `job` | Đọc từ `job_state` ở mỗi nhịp |
| `siem_reconcile_missing_offsets` | | Đang thiếu, sau lượt cuối; mọi bản `jobs` đọc lại từ `job_state` mỗi 5 giây. `NaN` khi chưa lượt nào xong |
| `siem_reconcile_refilled_total`, `siem_reconcile_excused_total` | `reason` ở cái sau | Đếm của riêng tiến trình này. Cái sau có đủ bốn `reason` từ lúc khởi động, ở số 0 |
| `siem_queue_fill_ratio` | `topic` | Của partition đầy nhất, tính lúc Prometheus hỏi nên gồm cả phần vừa tự ghi. Vắng trước lần đo đầu tiên |
| `siem_queue_stopped` | `topic` | 1 khi người ghi phải dừng, kể cả khi chưa đo được lần nào |
| `siem_queue_held_hours` | `topic` | Tuổi của bản ghi cũ nhất, ở partition giữ được ít giờ nhất |
| `siem_queue_measure_age_seconds` | `topic` | Tuổi của số đo cũ nhất đang dùng; chưa đo được lần nào thì tính từ lúc khởi động |
| `siem_queue_stop_in_seconds` | `topic` | Không có giá trị khi hàng đợi đang giảm |
| `siem_disk_usable_bytes` | | Ổ ít chỗ nhất của Kafka. `NaN` tới lần đo đầu tiên. Hai target chung tiến trình dùng chung một số |
| `siem_archive_exported_rows_total` | | Đếm của riêng tiến trình này; mỗi sự kiện một lần, sau khi tệp đã được ghi nhận |
| `siem_archive_lag_seconds` | | Mọi sự kiện vào kho trước ngần ấy giây đều có trong bản lưu. Đọc lại từ `job_state` nên kho đối tượng chết thì vẫn tăng. Chưa xuất hết lần nào thì tính từ lúc bắt đầu vướng, chưa lượt nào tốt thì từ lúc việc được đăng ký; `NaN` khi chưa có gì để xuất |

Log: mỗi lần đọc bù INFO kèm partition, dải, số dòng; `lost` là ERROR; hàng đợi qua 50, 80, 90% là WARN, ERROR, ERROR, mỗi mức một lần, xuống hẳn 10 điểm rồi lên lại mới log nữa. Không log nội dung bản ghi, khoá, hay URL đã ký.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `platform/kafkax`, mọi chỗ dùng `kgo`, `.golangci.yml` | `Record`, `Inspector`, luật `depguard` (TD-35) | 01 |
| `internal/lease` (mới), `detect` | Tách quyền chạy | 02 |
| `source`, `siemctl`, `storage` | `retention show`, `set` | 03 |
| `lease`, `app`, `00005` | Vòng việc nền, việc `retention-check`, TD-32 | 04 |
| `internal/reconcile` (mới), `kafkax`, `storage`, `siemctl`, `00006` | Đếm, tìm chỗ thiếu, mốc | 05 |
| `reconcile`, `kafkax`, `sink/writer`, `siemctl` | Đọc bù; `writer` nhận số lần đọc bù làm tham số thay cho hằng 0 | 06 |
| `reconcile`, `siemctl` | Topic lỗi, quá hạn, mất hẳn, `ack` | 07 |
| `kafkax`, `siemctl` | Bỏ hạn giờ, sửa so sánh `-1` | 08 |
| `kafkax/fill.go` (mới), `ingest`, `normalize`, `app` | Đo, ước tính, số đo ở hai target | 09 |
| `ingest`, `normalize`, `app` | Hai người ghi dừng | 10 |
| `Dockerfile`, `deploy/single`, gói `config` ở gốc repo (mới); `platform/config`, `app`, `siemctl` | Image, kiểu một máy, bí mật bằng tệp, từ chối mật khẩu công khai | 11 |
| `deploy/single`, `Makefile` | Bản cài hằng ngày | 12 |
| `test/powercut` (mới), `loggen` | Cắt điện, sổ | 13 |
| `platform/s3x` (mới), `config`, `siemctl`, lab | S3, SeaweedFS, `archive status` | 14 |
| | Thử Backblaze thật | 15 |
| `internal/archive` (mới), `storage/chquery`, `00007` | Xuất | 16 |
| `archive` | Làm lại sau khi chết, nhận bản kê có sẵn | 17 |
| `archive`, `siemctl` | Soát, `verify`, T-34 | 18 |
| `deploy/postgres` (mới), `internal/recovery` (mới), `siemctl` | Sao lưu PostgreSQL | 19 |
| `recovery`, `siemctl` | Phiếu | 20 |
| `recovery`, `deploy/single` | Khôi phục thử | 21 |
| `deploy/single` | Bật tất cả trên bản cài hằng ngày, hai timer | 22 |
| Tài liệu | Đóng nửa đầu | 23 |

Cây xanh sau mỗi ticket. Thư viện mới: [`filippo.io/age`](https://pkg.go.dev/filippo.io/age) (BSD-3) và [`minio-go/v7`](https://pkg.go.dev/github.com/minio/minio-go/v7) (Apache-2.0). Mật mã thì không tự viết; ký yêu cầu S3 cũng vậy. Ticket 20 thêm [`golang.org/x/term`](https://pkg.go.dev/golang.org/x/term) của nhóm Go, để gõ khoá mà không hiện chữ.

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Ranh giới `franz-go` | `make lint`; `scripts/lint-proof.sh` thêm một ca phải đỏ | 01 |
| Quyền chạy | `TestKeep_Synctest`; `TestRunner_KilledMidRun_INV14`; `TestRunner_CrashBackoff`; `TestHeld_StaleEpochWritesNothing_INV14`; bài cũ của `detect` vẫn xanh | 02, 04 |
| Kho chết thấy được | `TestJobs_ClickHouseDependency_TD32` | 04 |
| Đếm | `TestCount_OverlapDoesNotHideLoss`: 5 dòng có lý do, một dòng trong đó lại có trong kho, thêm một dòng thiếu thật; `TestReconcile_BlindCounter` | 05 |
| Đọc bù | `TestReconcile_DropPart_INV12` (F-13), trước và sau mốc; `TestReconcile_KillEveryStep_INV12`; `TestReconcile_DLQIsReason`, lượt sau không hỏi lại; `TestReconcile_ExpiredIsNotMissing`; `TestReconcile_ExpiredScattered`, quá trần dải thì đi tiếp ở lượt kế; `TestReconcile_LateNormalizedAlreadyExpired`; `TestReconcile_KafkaAlreadyDeleted_INV06`; `TestReconcile_ReasonAndMarkTogether`: lý do không ghi được thì mốc không đi qua phần mất; `TestReconcile_StaleOwner_INV14`; `TestReconcile_RefillTriggersRule_INV07` | 06, 07 |
| Đọc một dải | `TestReadRange_TrimmedHead`, `TestReadRange_StopsAtEnd`, `TestReadRange_DoesNotMoveGroup` | 06, 07 |
| Topic | `TestTopics_NoTimeRetention_INV01`: topic cũ 7 ngày bị `migrate up` đổi, và bị Guard từ chối nếu chưa đổi | 08 |
| Mức đầy | `TestFill_NewRecordsTenTimesBigger_INV01`; `TestFill_SegmentDeletedBetweenSamples`; `TestFill_FloodOnSmallInstall_INV01`; `TestFill_BlindEstimateStops_INV01`; `TestFill_BlindShortOutage`; `TestFill_ForecastText`; `TestFill_UnreplicatedBatch_INV01`. Các bài có chữ INV-01 và bài mất số đo ngắn chạy trên một Kafka giả xoá đoạn theo đúng luật của Kafka, với đồng hồ giả. `TestFill_RandomHistory_INV01`: lịch sử ngẫu nhiên, con số không bao giờ thấp hơn sự thật. Trên Kafka thật: `TestFill_OwnBytesMatchKafka`, `TestFill_StopsRealWriter_INV01`, `TestInspector_OneBrokerRefuses`, `TestFill_PostgresDown_INV15`; bài cuối còn canh chỗ ghép của hai target | 09 |
| Dừng ghi | `TestQueue_StopsBothWriters_INV01`; `TestQueue_ResumeBelow80`; `TestQueue_StopsOnLowDisk_INV10`; `TestQueue_WaitingDoesNotBlockRebalance` | 10 |
| Kiểu một máy | `scripts/single-check.sh`: dựng, gửi, tìm thấy, dừng, bật lại, rồi `storage.sh`, sao lưu, xuất, in phiếu, khôi phục thử với một SeaweedFS riêng; dự án Compose, cổng và mạng riêng; có job CI riêng. `scripts/single-config-check.sh` trong `make check`: `docker compose config`, cổng so với `plan.md`, image so với lab, bí mật nào vào container nào, `setup.sh` khi `openssl` hỏng hay khi mất khoá; không cần Docker daemon. `TestGuard_SingleNeedsFlush_INV01`; `TestWithSecretFiles_T11`; `TestLoad_PublicSecretsRefused_T11`; `make image-vuln` | 11 |
| Cắt điện | `TestPowerCut_SingleNode_INV01`, `TestPowerCut_ControlLoses` | 13 |
| S3 | `TestCheck_RefusesUnlockedBucket_T34`; `TestS3_OriginalSurvives_T34` trên SeaweedFS; `TestS3_UnlockedOriginalDies_T34`; `TestPut_ResendsWholeFile`, `TestPut_LargeFile`, `TestVersions_Incomplete`; `TestErrors_NoKeys_T11`, `TestErrors_UnreadableAnswer_T11`; `TestArchiveStatus_Bucket_T34` | 14; trên Backblaze ở 15 |
| Giới hạn lượt gọi | `TestVerify_FileLimit_F18`; hai ca "xuất hai giờ một lượt" của `TestProblems` | 25 |
| Trần của bucket | `TestArchive_StopsAtLimit`; `TestArchive_LimitCountsLostUploads`; `TestArchive_LimitUnknownUsage`; `TestBudget_Take`, `TestBudget_Refresh`; `TestBackupProblems_RepoSize`, `TestRepoBytes` | 24 |
| Xuất | `TestArchive_RoundTrip`; `TestArchive_KillEveryStep_INV12`; `TestArchive_QueryKilledMidway`; `TestArchive_ShortRangeNotExported`; `TestArchive_PostgresRestoredToYesterday`; `TestArchive_TopicRecreatedSameDay`; `TestArchive_CiphertextOnly_T34`; `TestArchive_StuckFromTheStart`; `TestArchive_OldTopicStuck`; `TestReconcile_MarkLost` | 16, 17 |
| Soát | `TestArchive_FlipOneByte_T34`; `TestArchive_HiddenFileOpensIssue_T34`; `TestArchive_OriginalSurvives_T34`; `TestArchive_ManifestSentTwice` | 18 |
| Xác nhận chỗ bị phá | `TestArchiveAck_NewDamageReopens_T34`; `TestArchiveAck_AppCannotAck_T46`; `TestArchiveAck_OnlyWhatWasShown`; `TestArchiveAck_SettledDamageCloses`; `TestArchiveAck_NeedsConfirm`; `TestArchiveAck_AuditsAgain` | 41 |
| Hạn giữ | `TestRetention_ShortenNeedsConfirm_Nano6`; `TestRetention_DailyDrift_Nano6` | 03, 04 |
| Sao lưu | `TestBackup_PointInTime`; `TestBackup_StoreDown` | 19 |
| Phiếu | `TestKit_WrongKeyFails`, `TestKit_NeverLogged_T11`; `TestBackup_KitIsEnough` | 20 |
| Khôi phục thử | `TestRestoreVerify_OK_F18`, `_MissingFile_`, `_FlippedByte_`, `_GapInRange_`; `TestRestoreVerify_NeverTouchesLive`; `TestRestoreVerify_DoesNotPushWAL`; `TestRestoreVerify_KilledMidway`; `TestVerify_NoRoom`; `TestVerify_ChoosesFiles_F18`; `TestVerify_BigOldDayLeavesRoom_F18` | 21 |

Bài cần Docker riêng (19 tới 21) mang tag `recovery` và chạy bằng `make recovery-test`, có job CI riêng như `make e2e`.

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| Đối soát đếm bằng số dòng | Gửi lại sau khi chết tạo dòng trùng: thừa một, thiếu một thì tổng vẫn đúng |
| Chỉ ghi số lượng phần có lý do | Không biết dòng nào thì không trừ đúng được, và bản kê không ghi được |
| `siemctl reconcile run` tự làm việc | Thêm một chỗ cầm mật khẩu Kafka và mật khẩu ghi kho |
| Mỗi partition một quyền chạy | Mười hai dòng, mười hai lần gia hạn, để tiết kiệm vài giây |
| `detect` dùng luôn `job_state` | Luật nhiều và có mốc riêng; gộp lại thì một bảng mang hai nghĩa |
| Tính mức đầy bằng số bản ghi | Bản ghi to nhỏ chênh nhau trăm lần; Kafka xoá theo byte |
| Hỏi Kafka ở mỗi yêu cầu HTTP | Thêm một lượt mạng cho mỗi lô, và Kafka chậm thì cửa nhận chậm theo |
| `siem-go` ở mạng riêng của Compose, mở cổng bằng Docker | `api` chỉ nghe loopback, nên cổng 8087 không tới được. Nới luật đó hay đặt thêm một chương trình chuyển tiếp là bỏ T-25 trước khi có TLS cho `api` (3A.6) |
| Đọc bí mật từ biến môi trường của container | `docker inspect` in ra hết |
| `kill -9` tiến trình thay cho cắt điện | Hệ điều hành vẫn ghi nốt bộ nhớ đệm; bài luôn xanh |
| Go tự viết Parquet | ClickHouse làm được trong một câu; thêm một bộ mã hoá phải tự chứng minh |
| ClickHouse ghi thẳng S3 | ADR-0044 |
| `aws-sdk-go-v2` | Kéo hơn chục mô-đun; bản mới tự thêm kiểu mã kiểm mà không phải nhà nào cũng nhận. `minio-go` đủ phần chung đang cần |
| Ghi tệp chưa mã hoá ra đĩa rồi mới mã hoá | Tiến trình chết là để lại log gốc trong thư mục tạm |
| Khôi phục thử trong `jobs` | Phải đưa quyền điều khiển Docker, tức quyền root, cho tiến trình nhận dữ liệu từ ngoài |
| Bản khôi phục chạy cạnh bản thật trong cùng PostgreSQL | Một câu nhầm database là ghi vào dữ liệu thật |

## 11. Nợ và việc còn mở

- **Backblaze: đã thử ngày 26/12/2026, đạt** (ticket 15, [báo cáo](../nghien-cuu/2026-12-26-thu-backblaze.md)). Bản cài hằng ngày gửi ra đó từ cùng ngày; một lượt khôi phục thử 435.940 sự kiện, 36 MB, mất 1 phút 21 giây. Chưa thử: quy tắc 30 ngày có xoá thật không, tệp hết hạn 365 ngày, tệp đủ 500.000 offset.
- **TD-36, sinh ở ticket 16:** kho tự xoá phần chưa xuất khi hết hạn. Trả ở 4.5.
- **TD-37, sinh ở ticket 09:** mức đầy chỉ cộng byte của chính tiến trình này. Trả ở 3C, khi có nhiều bản cùng ghi. Đã vào [sổ nợ](../no-ky-thuat.md).
- `siem_queue_*` chưa ai canh, sự cố chưa gửi cho ai: nửa sau.
- Đo khi có số thật: đọc bù cả một ngày; thời gian và phần mất của một lần khôi phục thử.

## 12. Cần ddevtk xem

Các chỗ dưới đây người viết tự chọn, hoặc khác điều đã duyệt trước đó.

| # | Chỗ | Được | Cái mất |
|---|---|---|---|
| A | `reconcile_excused` ghi từng dải "thiếu có lý do" | Không hỏi lại một dòng hỏng 1.700 lần trong 6 ngày; bản kê nói được vì sao thiếu | Kẻ chiếm được `jobs` ghi lý do giả để giấu chỗ mất (T-46). Chỉ thấy qua số đếm ở `reconcile status` |
| B | `jobs` cầm thêm mật khẩu ghi kho và khoá S3; topic sai cấu hình thì `jobs` thoát | Không thêm target mới | Chiếm được `jobs` là ghi được sự kiện giả vào kho. Bản lưu vẫn không đọc và không xoá được |
| C | Hàng đợi đầy **không** làm `/readyz` đỏ | Người gửi nhận 503 kèm giờ thử lại, không phải lỗi kết nối | Ai chỉ nhìn `/readyz` thì không biết đang ngừng nhận |
| D | Kiểu một máy fsync cả topic nội bộ | Cắt điện thì mốc đọc còn nguyên | Mỗi lần chốt offset là một lần ghi đĩa |
| E | Đĩa dưới 5 GB chỉ dừng `ingest` | Phần đã nhận vẫn vào kho | Phần đang chờ trong Kafka vẫn làm đĩa đầy thêm một ít |
| F | Phiếu có cả khoá tải về | Một tờ là đủ để dựng lại | **Ai nhặt được phiếu thì đọc được mọi log, từ bất cứ đâu.** Không có khoá đó thì họ còn phải vào tài khoản Backblaze |
| G | Chết giữa lúc gửi thì để lại một phiên bản mồ côi | Không bao giờ ghi đè lên tệp đã trọn | Mỗi lần khoảng 50 MB, nằm đủ 12 tháng vì đã bị khoá |
| H | `restore verify` và `backup` chạy bằng root trên máy chủ | `jobs` không phải cầm quyền Docker | Thêm hai timer systemd ngoài Compose |
| I | Bài cắt điện không chạy trong CI | Mỗi lượt đủ 20 vòng mất hơn 20 phút, và cần KVM | Hỏng fsync thì chỉ thấy khi có người gõ `make powercut`; bắt buộc chạy trước mỗi tag |
| J | Thêm ba thư viện: `age`, `minio-go`, `x/term` | Không tự viết mật mã | Thêm nguồn phụ thuộc phải canh lỗ hổng, nhất là `minio-go` |
