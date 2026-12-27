# Kế hoạch chi tiết từng giai đoạn

**Trạng thái:** Sẵn sàng để grill (23/12/2026). Hướng đi và phạm vi đã duyệt; chi tiết trong thư mục này thì chốt dần qua từng lần grill.

Giai đoạn 0 đã được soát riêng và sửa theo bản soát. Giai đoạn 1 đến 7 mới viết một lượt và khớp tên với nhau, **chưa** soát kỹ; mỗi tệp được soát và sửa ngay trước khi grill nó, vì lúc đó đã có mã thật của giai đoạn trước để so.

Mỗi giai đoạn một tệp. Tệp đó là nơi duy nhất ghi khối việc, bài thử để thoát và câu được phép nói của giai đoạn ấy; [plan.md](../plan.md) chỉ giữ bức tranh chung.

## 1. Đọc tệp nào

| Giai đoạn | Xong thì có gì | Tệp |
|---|---|---|
| 0 | Hợp đồng dữ liệu chốt, sửa sau không phải viết lại dữ liệu | [giai-doan-0.md](giai-doan-0.md) |
| 1 | Một dòng log đi hết đường, ra đúng một cảnh báo | [giai-doan-1.md](giai-doan-1.md) |
| 2 | Tự biết mình thiếu gì, khôi phục được | [giai-doan-2.md](giai-doan-2.md) |
| 3A | Web, người dùng, tìm kiếm, vòng đời luật | [giai-doan-3a.md](giai-doan-3a.md) |
| 3B | Luật, parser, GeoIP, IP xấu, dashboard đi kèm; cài bằng một lệnh | [giai-doan-3b.md](giai-doan-3b.md) |
| 3C | Phần Go chạy nhiều bản | [giai-doan-3c.md](giai-doan-3c.md) |
| 4 | Kafka, ClickHouse, PostgreSQL chạy nhiều bản | [giai-doan-4.md](giai-doan-4.md) |
| 5 | Khoá kín, cài không cần mạng, biết giới hạn | [giai-doan-5.md](giai-doan-5.md) |
| 6 | Bản 1.0 | [giai-doan-6.md](giai-doan-6.md) |
| 7 | Ba máy thật, sau 1.0 | [giai-doan-7.md](giai-doan-7.md) |

## 2. Cách grill

1. Đọc mục 1 và mục 4 của tệp: xong thì làm được gì, và một ví dụ đi hết đường.
2. Mở mục 9, "Câu cần chốt". Mỗi câu có mã (`G1-3` là câu 3 của giai đoạn 1), các lựa chọn, đề nghị và cái mất. Trả lời "đồng ý" là nhận đề nghị.
3. Câu chia theo vòng. Vòng 2 chỉ hỏi được khi vòng 1 đã chốt.
4. Chốt xong một giai đoạn thì tôi viết spec và **mọi** ticket của riêng giai đoạn đó trong một lượt, rồi làm. LLD viết ngay trước đợt dùng nó và không chờ duyệt (ddevtk, 27/12/2026); chỗ nào cần ADR hay yếu hơn điều đã chốt thì tôi hỏi riêng.
5. Điều chốt khi grill mà khác ADR đã duyệt thì viết ADR mới bổ sung hoặc thay thế.

Đề nghị grill và làm xen kẽ: grill 0, làm 0, grill 1, làm 1. Các tệp sau sẽ sai ở vài chỗ khi tệp trước có mã thật, và sửa chúng lúc đó rẻ hơn grill hai lần.

## 3. Hợp đồng dùng chung

Thứ nhiều giai đoạn cùng dựa vào. Cột "Tạo ở" là khối sinh ra nó; đổi sau khối đó thì phải chuyển dữ liệu hoặc phá tệp của người dùng. Tên ở đây là tên dùng trong mọi tệp của thư mục này.

### 3.1 Định danh

Công thức ở [ADR-0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md) và [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md). Gói `internal/ids`, hàm thuần, không trả lỗi vì mọi giá trị đều băm được.

| Tên | Dạng | Tạo ở |
|---|---|---|
| `install_id` | UUID, sinh lúc cài; cấu hình `install.id` và bảng `siem.install` phải khớp | 0.1 |
| `event_id` | 16 byte; hàm riêng cho HTTP, syslog, connector, sự kiện con khi parser tách dòng, dòng kiểm toán; sự kiện của tín hiệu dùng chính `signal_id` | Công thức ở 0.2; dùng ở 1.3, 3B.2, 6.3 |
| `signal_id` | 16 byte | 0.2 công thức; 3A.5 dùng |
| `alert_id` | 32 byte, viết ra 64 ký tự hex | 0.2 công thức; 1.7 dùng |
| Token khối ghi | Chuỗi hex, có `topic_id` và số lần đọc bù | 0.4 |

Hàm tính khoá tín hiệu và cảnh báo nhận `install_id` và **danh sách** một hoặc hai trường thực thể (tên, giá trị), tự xếp theo tên trường. Đảo thứ tự khai trong tệp luật thì khoá không đổi.

### 3.2 Kiểu cài

Cấu hình `install.profile`: `single` (một máy), `lab` (ba bản trên một máy, để thử logic), `cluster` (ba máy). Tạo ở 0.1, kiểm topic theo nó ở 0.5. Mọi chỗ in ra "kiểu cài" dùng đúng ba chữ này. `install.design_eps` và `install.design_log_bytes` là tải thiết kế, dùng để tính Kafka giữ bao nhiêu (0.5); cả hai không có mặc định. `install.accept_ids` là các mã bản cài lạ được cho qua (0.1).

### 3.3 Kafka

Năm topic và số partition theo [ADR-0021](../adr/0021-kafka-la-diem-ben.md): `ingest.raw`, `events.norm`, `alert`, `ingest.raw.dlq`, `events.norm.dlq`. Nhóm đọc: `normalizer`, `event-sink` (đang có, giữ nguyên tên), `matcher` (3B.4), `jobs` đọc `alert` (3B.4). Nhóm `alert-case` cũ bị bỏ ở 1.9. Cấu hình `kafka.topic_prefix` (mặc định rỗng, tạo ở giai đoạn 0) ghép trước mọi tên topic và nhóm đọc.

| Ai ghi | Topic | Dừng khi |
|---|---|---|
| `ingest` | `ingest.raw` | Topic đó đầy 90%: trả 503 |
| `normalizer` | `events.norm` | Topic đó đầy 90%: thôi đọc `ingest.raw` |
| `jobs` | `events.norm`, nguồn `findings` và `audit` | Như trên: luật giữ mốc |
| `jobs`, phần connector (6.3) | `ingest.raw` | Như `ingest`: thôi kéo, giữ mốc |
| `matcher` | `alert` | Không; phần chưa đọc bị xoá thành khoảng hở |

`ingest.raw` không có khoá, kể cả với syslog; `events.norm` giữ đúng số partition của bản ghi vào.

Bản ghi của topic `alert` có header `kind`: `signal` hoặc `rule_health`. `retention.ms` của hai topic chính đang là 7 ngày; khối 2.2 bỏ hạn này ([ADR-0042](../adr/0042-kafka-khong-xoa-theo-gio.md)).

### 3.4 Kho sự kiện

Một bảng `siem.events` trong ClickHouse, chỉ gói `storage` biết tên cột. Cột hệ thống: `event_id`, `source_id`, `source_auth`, `time`, `received_at`, `ingest_time`, `topic_id`, `partition`, `offset`, `parser`, `parser_version`, `parse_error`, `time_suspect`, `storage_class`, `expires_at`. Tạo ở 0.1 và 0.3; giai đoạn sau chỉ **thêm** cột: vị trí và mạng của IP ở 3B.3.

- Mọi bảng dùng `ReplicatedMergeTree` có fsync, ở mọi kiểu cài ([ADR-0037](../adr/0037-mot-engine-va-fsync.md)). `ocsf_json` không chứa `raw_data` và `unmapped`; gói `storage` ghép lại khi đọc.
- Tín hiệu có thể có nhiều dòng cùng `event_id`; người đọc lấy dòng mới nhất.
- Bảng phụ trong ClickHouse: `siem.install` một dòng (0.1), `siem.lookup_rows` và `siem.first_seen` (3B.5), `siem.events_all` để đọc hai bản sao (4.2).
- Tên nguồn `findings` (tín hiệu), `audit` (kiểm toán), `smoke` (bài tự thử, 2.6) dành cho siem-go.

### 3.5 PostgreSQL

Một schema `siem`, một role ứng dụng `siem_app` ([ADR-0016](../adr/0016-mot-schema-postgresql.md)).

| Bảng | Giữ gì | Tạo ở |
|---|---|---|
| `install` | `install_id`, kiểu cài | 0.1 |
| `sources`, `source_identities` | Nguồn; băm của token và vân tay chứng chỉ client | 1.1 |
| `storage_classes` | Số ngày giữ của từng lớp thời hạn; lớp 0 có sẵn, 90 ngày | 1.1; lệnh đổi số ngày ở 2.3 |
| `config_versions` | Số phiên bản của mỗi loại bản chụp | 1.2 |
| `alerts` | Cảnh báo. Bảng cũ của `alertcase` ở lại tới 1.7; 1.7 thay nó trong cùng commit | 1.7 |
| `rule_state`, `rule_gaps` | Mốc, quyền chạy, khoảng hở của từng luật | 1.8 |
| `job_state` | Mốc, quyền chạy, lần chạy gần nhất của từng việc nền | 2.1 |
| `reconcile_state` | Đã đối soát tới đâu, theo partition | 2.1 |
| `archive_files` | Tệp đã xuất và băm | 2.3 |
| `archive_findings` | Chỗ bản lưu bị phá, và chỗ nào người quản trị đã xem | 2.3 |
| `health_issues` | Sự cố của chính siem-go (G2-13) | 2.6 |
| `outbox`, `notify_channels` | Thông báo chờ gửi, nơi nhận | 2.8 |
| `users`, `sessions`, `roles`, `api_keys` | Người và quyền | 3A.1 |
| `audit_log` | Kiểm toán, chỉ thêm | 3A.3 |
| `searches`, `search_results`, `saved_searches` | Tìm kiếm chạy nền; kết quả giữ 24 giờ, không vào bản sao lưu | 3A.4 |
| `source_addresses` | Địa chỉ được gửi syslog UDP, TCP | 3A.7 |
| `rules`, `rule_versions`, `exceptions` | Luật và ngoại lệ | 3A.5 |
| `parsers`, `parser_versions`, `source_format_stats` | Parser khai báo, tỉ lệ đọc được theo nguồn | 3B.1 |
| `lookups`, `lookup_versions` | Bảng tra | 3B.5 |
| `dashboards` | Trang và ô | 3B.8 |
| `instances` | Bản `ingest` đang sống, để chia hạn mức | 3C.2 |
| `archive_holds` | Phần giữ theo yêu cầu | 4.5 |
| `cases`, `timeline_entries` | Vụ việc, dòng thời gian chỉ thêm | 6.1 |
| `connectors`, `connector_seen`, `connector_gaps` | Connector, mốc, bản ghi đã thấy, phần không lấy được nữa | 6.3 |
| `reapply_runs` | Lần chạy lại parser trên dữ liệu cũ | 6.4 |
| `reports`, `report_runs` | Báo cáo theo lịch | 6.5 |

### 3.6 Bản chụp

Gói `snapshot`, tạo ở 1.2: đọc cả bảng, từ chối bản bất thường, đổi con trỏ nguyên tử, lưu đĩa ([ADR-0023](../adr/0023-ban-chup-nguon-va-token.md)). Dùng lại cho parser (3B.1), GeoIP (3B.3), tập luật (3B.4), bảng tra (3B.5), số `ingest` đang sống (3C.2).

Mỗi loại tự khai phép kiểm của nó. Luật "mất quá nửa số dòng thì từ chối" đúng cho nguồn và token, nhưng sai cho số `ingest` đang sống: ba còn một là chuyện có thật.

### 3.7 Quyền chạy

Hạn 30 giây, gia hạn mỗi 10 giây, `lease_epoch` tăng mỗi lần đổi chủ, giờ của PostgreSQL ([ADR-0027](../adr/0027-luat-theo-lich-nhieu-ban.md)). Tạo trong `detect` ở 1.8, tách thành gói `lease` ở 2.1. Nhả quyền trong chính giao dịch dời mốc, sau mỗi lần chạy.

### 3.8 Cửa vào

| Cửa | Đường | Tạo ở |
|---|---|---|
| Nhận log | `POST /ingest` ở cổng 8444 | 1.3 |
| HEC, OTLP | `/services/collector/…`, `/v1/logs`, cùng cổng 8444 | 3A.7 |
| Syslog | TLS 6514 (đang có); UDP, TCP 5514 | 3A.7 |
| REST | `/v1/…` ở cổng 8086; lỗi theo RFC 9457 | 1.7 |
| Web | `/` ở cổng 8086 | 3A.6 |
| Quản trị | `/healthz`, `/readyz`, `/metrics` ở cổng 9464 | Đang có; `/readyz` trả JSON từ 0.6 |

**TLS cho 8444** có từ 1.3, khi khai chứng chỉ (G1-5); **cho 8086** ở 3A.6. Không có TLS thì cổng chỉ nghe loopback (T-21). `deploy/single/setup.sh` sinh CA và chứng chỉ lúc cài, 5.1 thêm lệnh `siemctl cert` và mTLS giữa các phần bên trong.

### 3.9 Lệnh `siemctl`

| Lệnh | Tạo ở |
|---|---|
| `migrate` | Đang có; từ 0.1 sinh `install_id`, từ 0.5 tạo topic |
| `source`, `token` | 1.1; `source confirm`, `source cert`, `token block` ở 1.2; `source limit` ở 3C.2 |
| `query` | 1.6 |
| `reconcile` | 2.1 |
| `archive` | 2.3; `archive hold` ở 4.5 |
| `backup`, `restore` | 2.4, 2.5; khôi phục sang máy trống ở 5.4 |
| `smoke` | 2.6 |
| `notify` | 2.8 |
| `user` | 3A.1 |
| `cert` | 5.1 |
| `audit` | 3A.3 |
| `parser` | 3B.1; `parser reapply` ở 6.4, `parser draft` ở 6.10 |
| `lookup` | 3B.5 |
| `rule`, `content` | 3B.7 |
| `install`, `doctor`, `upgrade` | 3B.10; gói không cần mạng ở 5.2 |
| `connector` | 6.3 |
| `mcp` | 6.11 |

Công cụ của người phát triển: `loggen` gửi HTTP bằng cờ `-url`. `make chaos` là **một** chương trình, lớn dần: `POINTS`, `SEED`, `FROM` (1.10), thêm `LAB=multi` (3C.4), thêm `LAB=ha` và `FOR` (4.6).

### 3.10 Số đo

Tiền tố `siem_`. Nhãn chỉ nhận giá trị do người vận hành đặt (nguồn, luật) hoặc hằng trong mã, không bao giờ từ nội dung log (T-17).
