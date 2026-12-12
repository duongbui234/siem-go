# 03. Kiến trúc backend mini-siem (HLD)

**Phạm vi:** toàn bộ backend, từ lúc log rời nguồn tới lúc analyst đóng vụ việc. Web Console chỉ được nhắc ở chỗ nó gọi backend.

**Trạng thái:** Bản nháp 0.2, chờ xem xét. Các lựa chọn ghi **(tạm)** phụ thuộc một quyết định còn mở; mã `ĐH#n` là việc mở số n trong mục 18 của tài liệu định hướng, `VM-n` là việc còn mở ở [mục 19](#19-quyết-định-và-việc-còn-mở) của tài liệu này. Mã `K1–K13` (khối), `L1–L13` (luồng), `NT-xx` (nguyên tắc), `CMP-xx` (ràng buộc tuân thủ) định nghĩa ở [kiến trúc tổng thể](kien-truc-tong-the.md).

**Thay đổi 11/12/2026:** bản đầu. Viết theo cấu trúc HLD 04.3 của ext_edr; dùng lại các quy tắc đã kiểm chứng ở ext_edr (Ack sau khi ghi bus, `event_id` tất định, `events_raw` → `events`, checkpoint theo `ingest_time`, outbox).

**Thay đổi 12/12/2026 (bản 0.2):** đề xuất của người viết sau bốn báo cáo nghiên cứu ngày 11/12/2026 ([`nghien-cuu/`](nghien-cuu/)), chưa chốt; mỗi thay đổi lớn có ADR ở trạng thái Đề xuất.
(1) Một binary nhiều target (ADR-0005). Sửa theo: mục 3, 4, 5, 7, 17, 18.
(2) Luật tức thời chuyển từ MV `mv_signals` sang bộ khớp Go đọc `events.norm` (ADR-0006); `signals` thành tầng tín hiệu cho mọi luật, thêm luật rủi ro theo thực thể (ADR-0007). Sửa theo: mục 4, 7, 8.4, 8.5, 9, 10, 14, 19. Chưa sửa theo: 06-1 mục 6 (DDL `signals`), 06-6 mục 2, 4, 5, 9, 06-7 mục 3; nội dung mới ở 06-10.
(3) Cửa sổ luật theo lịch dùng watermark do Event Sink công bố thay `safety_lag` cố định. Sửa theo: mục 8.3, 8.4, 9, 19 (VM-3). Chưa sửa theo: 06-6 mục 3.2, 06-5 mục 3.
(4) Event Sink ghi thẳng bảng local từng shard với `insert_quorum`, đặt tường minh `async_insert` và `deduplicate_insert`; text index thay `tokenbf_v1`. Sửa theo: mục 8.3, 13. Chưa sửa theo: 06-1 mục 6, 06-5 mục 3.
(5) Nội dung (parser, luật, ánh xạ, danh sách, GeoIP) thành gói có phiên bản và chữ ký, có Content Service (ADR-0008). Sửa theo: mục 7, 8.2, 8.12, 10. Nội dung mới ở 06-9. Chưa sửa theo: 06-5 mục 2 (parser registry), 06-6 mục 6–7.
(6) Edge collector đổi từ Vector sang OpenTelemetry Collector; collector có quản lý qua OpAMP sau 1.0 (ADR-0009). Sửa theo: mục 4, 6, 19. Nội dung mới ở 06-11. Chưa sửa theo: 06-4 mục 2 (đánh giá Vector, VM-6).
(7) Hợp đồng ext_edr: CEF qua syslog TLS là kênh chính, một chứng chỉ cho mỗi bản cài ext_edr. Sửa theo: mục 6, 8.9, 11, 19; 06-2 viết lại cùng ngày.
(8) Đối soát đếm đầu-cuối, canary và Platform Monitor. Sửa theo: mục 7, 8.13, 9, 14.
(9) Go 1.27; ràng buộc tuân thủ CMP-xx; hai lớp cách ly ClickHouse cụ thể hoá. Sửa theo: mục 3, 5, 12, 16. Chưa sửa theo: `go.mod` (việc 0.11 trong 07).

**Thay đổi 12/12/2026 (4):** mục 19.1: ADR-0001 đến 0004 đã Chấp nhận. Sửa theo: ticket 01 Phase 0.

**Thay đổi 12/12/2026 (3):** giới hạn công bố thêm bản một máy (ADR-0004) và dải IP chỉ ở mạng riêng (ADR-0003); ClickHouse tối thiểu 26.8 LTS (ADR-0001), VM-1 chỉ còn đo; VM-13 đóng với OCSF 1.10.0. Sửa theo: grill Phase 0 vòng 2, ticket `.scratch/phase-0/issues/01-chot-bon-adr-nen.md`.

**Thay đổi 12/12/2026 (2):** sau [báo cáo nano](nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) và phiên thống nhất thiết kế với ddevtk. Thêm NFR-18 (hiệu lực thu hồi thông tin xác thực), T-19 (giả trường hệ thống qua nội dung hoặc parser), T-20 (luật ghi đè tenant hoặc nguồn trong kết quả); T-05 và T-13 thêm biện pháp; mục 8.2 chọn parser trong `allowed_parsers`; mục 8.4 đổi "vòng đời luật" thành phiên bản luật và chế độ gán theo [GLOSSARY.md](../GLOSSARY.md). LLD đã sửa: 06-1, 06-3, 06-4, 06-5, 06-6, 06-8, 06-9; ADR-0003, 0006, 0008; RFC-0001 (draft) cho kho dùng cột `JSON`.

**Đọc cùng:** [kien-truc-tong-the.md](kien-truc-tong-the.md) (khối, luồng, nguyên tắc, ràng buộc), [tong-quan.md](tong-quan.md) (vì sao và khái niệm), [plan.md](plan.md) (phase và tài liệu bắt buộc), [06-thiet-ke-chi-tiet/](06-thiet-ke-chi-tiet/README.md) (LLD từng phần), [07-ke-hoach-trien-khai.md](07-ke-hoach-trien-khai.md) (việc cụ thể theo phase), [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md) và [quy-tac-code.md](quy-tac-code.md) (cách làm).

---

## Mục lục

1. [Phạm vi](#1-phạm-vi)
2. [Mục tiêu và giới hạn](#2-mục-tiêu-và-giới-hạn)
3. [Ràng buộc](#3-ràng-buộc)
4. [Phương án đã cân nhắc](#4-phương-án-đã-cân-nhắc)
5. [Bộ công nghệ](#5-bộ-công-nghệ)
6. [C4 mức 1: ngữ cảnh hệ thống](#6-c4-mức-1-ngữ-cảnh-hệ-thống)
7. [C4 mức 2: container](#7-c4-mức-2-container)
8. [Các luồng](#8-các-luồng)
9. [Kafka: topic, khoá, phân vùng](#9-kafka-topic-khoá-phân-vùng)
10. [Dữ liệu: ai sở hữu gì](#10-dữ-liệu-ai-sở-hữu-gì)
11. [Giao tiếp giữa các thành phần](#11-giao-tiếp-giữa-các-thành-phần)
12. [Đa tenant: cách ly ở từng lớp](#12-đa-tenant-cách-ly-ở-từng-lớp)
13. [HA, chia tải và dung lượng](#13-ha-chia-tải-và-dung-lượng)
14. [Quan sát và SLO](#14-quan-sát-và-slo)
15. [Xử lý lỗi và tính idempotent](#15-xử-lý-lỗi-và-tính-idempotent)
16. [An toàn của chính SIEM](#16-an-toàn-của-chính-siem)
17. [Triển khai](#17-triển-khai)
18. [Tổ chức mã Go](#18-tổ-chức-mã-go)
19. [Quyết định và việc còn mở](#19-quyết-định-và-việc-còn-mở)
20. [Thiết kế chi tiết (LLD)](#20-thiết-kế-chi-tiết-lld)

---

## 1. Phạm vi

mini-siem là SIEM đa tenant cho đội SOC cung cấp dịch vụ giám sát (MSSP): một cụm phục vụ nhiều khách, mỗi khách là một tenant. Cùng phần mềm đó cài tại chỗ cho một doanh nghiệp, với đúng một tenant ([kiến trúc tổng thể mục 8](kien-truc-tong-the.md#8-tenant-và-dạng-triển-khai)).

**Trong phạm vi bản 1.0:**

- Nhận log qua syslog UDP, TCP, TLS (có mTLS), RELP, HTTP NDJSON, OTLP/HTTP; nhận cảnh báo từ ext_edr dạng CEF qua syslog TLS.
- Chuẩn hoá sang OCSF bằng parser đóng gói thành nội dung; làm giàu GeoIP, tài sản, nhãn IoC; lọc và che trường theo cấu hình tenant.
- Lưu nóng trong ClickHouse; lưu dài hạn Parquet trên object storage.
- Luật theo lịch (SQL, Sigma kèm correlation `event_count`, `value_count`) và luật một sự kiện tức thời; tầng tín hiệu và luật rủi ro theo thực thể; đối chiếu lùi IoC.
- Cảnh báo, vụ việc, SLA, suppression có hạn, thông báo email và webhook.
- Tra cứu có giới hạn tài nguyên, kiểm toán mọi lần tra cứu.
- Phiên phía server, MFA, vai trò theo tenant, kiểm toán chỉ thêm.
- Gói nội dung có chữ ký, cập nhật trực tuyến hoặc qua tệp.
- Đối soát đếm đầu-cuối và canary.

**Ngoài phạm vi bản 1.0 (đã có chỗ trong kiến trúc):** collector có quản lý qua OpAMP (Phase 9, 06-11), Correlation Engine (tương quan luồng có trạng thái, ĐH#10), Kafka Bridge đọc topic Kafka có sẵn của khách, cổng khách hàng (ĐH#11), SOAR, UEBA, SSO OIDC/SAML, tra cứu trực tiếp trên Parquet.

## 2. Mục tiêu và giới hạn

Các chỉ tiêu dưới đây là **đề xuất** để D2 ([02-yeu-cau-phi-chuc-nang.md](plan.md#3-tài-liệu-bắt-buộc)) nhận chính thức; giữ nguyên mã khi chuyển sang D2. Con số quy mô dựa trên giả định 50k EPS của ĐH#7.

| Mã | Chỉ tiêu | Mức đề xuất | Đo bằng |
|---|---|---|---|
| NFR-01 | Thông lượng bền vững một cụm chuẩn | 50.000 EPS trong 30 phút, bản ghi trung bình 600 byte | `loggen` + Prometheus (F-06) |
| NFR-02 | Độ trễ nhận | p99 từ lúc nhận tới khi Kafka xác nhận < 1 s | histogram `siem_ingest_ack_seconds` |
| NFR-03 | Độ trễ tới khi tra cứu được | p95 ≤ 15 s, p99 ≤ 60 s từ `received_at` tới khi có trong `events` | probe tổng hợp (mục 14) |
| NFR-04 | Độ trễ phát hiện | luật tức thời p95 ≤ 30 s; luật theo lịch p95 ≤ 2 phút, từ `received_at` tới cảnh báo | probe tổng hợp |
| NFR-05 | Không mất sau Ack | 0 bản ghi mất khi mất 1 node bất kỳ loại nào | F-04, diễn tập |
| NFR-06 | Tra cứu | truy vấn 24 giờ một tenant p95 < 3 s ở dữ liệu chuẩn | bộ truy vấn mẫu |
| NFR-07 | Sẵn sàng nhận log | 99,9% theo tháng | probe tổng hợp |
| NFR-08 | Tenant ồn ào | một tenant gửi gấp 5 lần hạn mức làm giảm thông lượng tenant khác < 5% | bài test noisy neighbour |
| NFR-09 | Cách ly tenant | 0 ca đọc chéo thành công trong bộ test cách ly | F-03 |
| NFR-10 | Kho điều khiển | RPO ≤ 5 phút, RTO ≤ 1 giờ cho PostgreSQL | diễn tập khôi phục |
| NFR-11 | Kho sự kiện | mất 1 replica ClickHouse không mất dữ liệu, không dừng tra cứu | diễn tập |
| NFR-12 | Kiểm toán | 100% lần đăng nhập, đổi quyền, đổi luật, tra cứu, xuất dữ liệu có dòng kiểm toán | test tích hợp |
| NFR-13 | Chất lượng phát hiện | recall 100% trên kịch bản hồi quy; báo sai không tăng so với bản trước | F-07 |
| NFR-14 | Cập nhật nội dung | gói nội dung đã kiểm chữ ký được áp dụng ở mọi Normalizer và Detection trong ≤ 5 phút; gói hỏng không làm dừng xử lý | test tích hợp, metric `siem_content_active_version` |
| NFR-15 | Lưu trữ theo pháp lý | sự kiện của gói mặc định tra cứu được ≥ 12 tháng; Parquet đọc được ≥ 24 tháng (CMP-02) | diễn tập khôi phục |
| NFR-16 | Cài tại chỗ | bản tại chỗ một tenant cài từ gói phát hành tới khi nhận log đầu tiên ≤ 30 phút trên máy đạt cấu hình tối thiểu | diễn tập cài đặt ở Phase 7 |
| NFR-17 | Cô lập lỗi luật | một luật lỗi hoặc chậm không làm tăng độ trễ ghi kho (NFR-03) của bất kỳ tenant nào | test tiêm luật hỏng (06-6, ADR-0006) |
| NFR-18 | Hiệu lực thu hồi | thu hồi chứng chỉ hoặc token nguồn có hiệu lực trên mọi gateway: p99 ≤ 5 s khi mọi gateway khoẻ, luôn ≤ 60 s; API chỉ báo `effective` khi có bằng chứng (06-4 mục 5.5) | histogram `siem_registry_revoke_effective_seconds`, test gateway treo |

**Giới hạn công bố** (phải ghi trong tài liệu cài đặt):

- Syslog UDP và syslog TCP/TLS không có Ack ứng dụng: gateway chết khi dữ liệu còn trong socket hoặc bộ đệm có thể mất phần đó. Nguồn cần chắc chắn dùng RELP, HTTP hoặc edge collector có đệm đĩa.
- Bản tại chỗ trên một máy chạy profile Lab và không được cam kết NFR-05 (không mất sau Ack khi mất node): mất máy là mất dữ liệu chưa sao lưu (ADR-0004).
- Syslog UDP/TCP xác thực bằng dải IP chỉ nhận ở listener trong mạng riêng; qua Internet chỉ nhận TLS, RELP-TLS, HTTPS hoặc qua collector (ADR-0003).
- Bỏ trùng của syslog trực tiếp chỉ chống trùng do retry phía sau gateway. Nguồn gửi lại sau khi mất kết nối (kể cả RELP) có thể sinh bản trùng mà mini-siem không nhận ra.
- Sự kiện có `time` lệch quá xa (`time` sau `received_at` hơn 1 giờ, hoặc trước hơn thời gian lưu) được giữ nhưng gắn cờ `siem.time_suspect`; luật theo lịch chạy theo `ingest_time` nên vẫn xét các sự kiện này.

## 3. Ràng buộc

| Ràng buộc | Hệ quả |
|---|---|
| Một ngôn ngữ cho mọi dịch vụ, một binary | Mọi dịch vụ viết bằng Go 1.27 (Go 1.25 hết vá bảo mật từ 19/08/2026) và chạy trong một binary theo `-target` (ADR-0005); thành phần bên thứ ba chỉ dùng loại đã phổ biến và có giấy phép cho phép tự vận hành (Kafka, ClickHouse, PostgreSQL, Envoy, OpenTelemetry Collector) |
| Pháp lý Việt Nam và quốc tế | CMP-01..11 ở [kiến trúc tổng thể mục 11.2](kien-truc-tong-the.md#112-pháp-lý-và-tuân-thủ): `data_region` theo tenant, lưu ≥ 12 tháng, xoá bằng huỷ khoá theo tenant, kiểm toán chuỗi băm |
| Bản tại chỗ chạy không cần Internet | Gói nội dung, GeoIP và bản cập nhật nhận được qua tệp có chữ ký |
| Tenant không bao giờ lấy từ nội dung log | Mọi kênh nhận đều phải có danh tính kết nối (chứng chỉ, token, dải IP đăng ký) |
| Hợp đồng là tài sản lâu dài | Đổi protobuf, OpenAPI, DDL, mapping OCSF phải có RFC và ADR; CI chạy `buf breaking`, `oasdiff` (F-08) |
| Mỗi phase phải chạy được đầu-cuối | Kiến trúc cho phép lát cắt mỏng: Phase 1 chỉ cần Ingest Gateway, Normalizer, Event Sink, Detection Engine, Alert & Case |
| Lab trên một máy | Mọi thành phần chạy được bằng docker compose một node; HA chỉ bật ở profile chuẩn |
| Tài liệu ext_edr là nội bộ | Chỉ trích số mục, không chép nội dung sang repo này |

## 4. Phương án đã cân nhắc

| Chủ đề | Chọn | Đã cân nhắc | Lý do chọn |
|---|---|---|---|
| Kho sự kiện (ĐH#1) | ClickHouse | OpenSearch; Loki | Nén tốt, SQL đủ mạnh cho luật ngưỡng, TTL và tầng lưu trữ có sẵn. Rủi ro là tìm kiếm văn bản tự do (ĐH#12) |
| Lược đồ (ĐH#2) | OCSF | ECS | Lớp sự kiện có `class_uid` rõ, hợp với luật theo lớp; ECS chỉ làm mapping khi xuất |
| Bus (ĐH#9) | Kafka (KRaft) | Redpanda; NATS JetStream | Giấy phép Apache 2.0, hệ sinh thái lớn; Redpanda nhanh hơn nhưng giấy phép BSL |
| Kho điều khiển | PostgreSQL | Lưu luôn trong ClickHouse | Cần giao dịch, khoá hàng (`SKIP LOCKED`), ràng buộc khoá ngoại |
| Tenant trong kho | Bảng chung, `tenant_id` đầu `ORDER BY` | Database riêng mỗi tenant | Hàng trăm tenant sinh quá nhiều part và bảng; silo chỉ cho khách rất lớn (ĐH#8) |
| Luật tức thời (đổi ở 0.2) | Bộ khớp Go (Detection Matcher) đọc `events.norm` bằng consumer group riêng (ADR-0006) | Một materialized view gom mọi luật tức thời (chọn ở 0.1) | INSERT không nguyên tử với MV, MV lỗi làm INSERT lỗi, MV chỉ thấy một khối, mỗi luật làm chậm đường ghi của mọi tenant (NC-3 mục 1.5). Bộ khớp Go lỗi chỉ làm chậm phát hiện. MV giữ làm phương án B nếu bộ khớp không theo kịp 100k EPS |
| Tầng phát hiện (mới ở 0.2) | Khớp → tín hiệu (`signals`) → cảnh báo; luật rủi ro theo thực thể trên `signals` (ADR-0007) | Mỗi lần khớp là một cảnh báo | Bốn hãng lớn đều có tầng tín hiệu; giảm báo sai cho MSSP mà không cần học máy (NC-1 mục 10.2) |
| Cửa sổ luật theo lịch (đổi ở 0.2) | Watermark = min của mốc mà mọi Event Sink công bố | `safety_lag` cố định 60 s (0.1) | `safety_lag` không tính độ trễ replica và INSERT chậm bất thường; watermark làm luật chờ thay vì bỏ sót (NC-3 mục 5.2) |
| Ghi ClickHouse (đổi ở 0.2) | Event Sink tự chọn shard, ghi bảng local, `insert_quorum` | INSERT qua bảng `Distributed` | `Distributed` mặc định gửi nền: máy nhận chết trước khi gửi là mất dữ liệu đã qua Ack (NC-3 mục 1.7) |
| Đóng gói (mới ở 0.2) | Một binary `mini-siem`, chọn vai trò bằng `-target` (ADR-0005) | Mỗi container một binary | Một image, một SBOM, một chữ ký cho bản tại chỗ; cùng binary chạy microservices cho SaaS (NC-4 mục 3.2) |
| Nội dung (mới ở 0.2) | Gói có phiên bản và chữ ký, Content Service (ADR-0008) | Parser và luật biên dịch cứng trong binary | Nội dung đổi nhanh hơn phần mềm; bản tại chỗ cần cập nhật luật không cần nâng phiên bản |
| Cổng API | Envoy + `ext_authz` gọi Identity & Access **(tạm)** | Cổng tự viết bằng Go | Không tự viết proxy; quyết định trong LLD 06-8 |
| Edge collector (ĐH#5, đổi ở 0.2) | OpenTelemetry Collector theo cấu hình mẫu của mini-siem; có quản lý qua OpAMP sau 1.0 (ADR-0009) | Vector (chọn tạm ở 0.1); tự viết agent | Nguồn `syslog` của Vector không có Ack đầu-cuối và Vector không có quản lý đội (NC-3 mục 4.3); tự viết agent trùng ext_edr và chặn lõi SIEM |

## 5. Bộ công nghệ

| Lớp | Công nghệ | Ghi chú |
|---|---|---|
| Ngôn ngữ | Go 1.27 | module `github.com/duongbui234/mini-siem`; một binary `mini-siem` (ADR-0005); toolchain nâng theo [quy-tac-code.md mục 1](quy-tac-code.md) |
| Bus | Apache Kafka 4.4+, KRaft, client `franz-go` | `acks=all`, idempotent producer đặt tường minh để cấu hình xung đột gây lỗi khởi động thay vì tắt âm thầm (NC-3 mục 3.1) |
| Kho sự kiện | ClickHouse 26.8 LTS trở lên (ADR-0001), client `clickhouse-go/v2` | ClickHouse Keeper 3 nút; text index (GA từ 26.2); mặc định 26.x đổi nên mọi setting ghi đều đặt tường minh (mục 8.3) |
| Collector tại khách | OpenTelemetry Collector contrib (cấu hình mẫu); sau 1.0 bản build rút gọn + Supervisor | Máy chủ OpAMP viết bằng `opamp-go` (06-11) |
| Ký nội dung và image | Sigstore `cosign` (image), chữ ký Ed25519 cho gói nội dung (06-9) | Khoá ký gói nội dung có bản ngoại tuyến cho bản tại chỗ |
| Kho điều khiển | PostgreSQL 16+, `pgx/v5` | một cụm, schema riêng cho mỗi dịch vụ **(tạm)** |
| Object storage | S3 hoặc MinIO | Archiver, Parquet |
| Giao tiếp nội bộ | gRPC + protobuf, quản lý bằng `buf` | mTLS giữa mọi dịch vụ |
| API công khai | REST JSON, OpenAPI 3.1, lỗi theo RFC 9457 | phiên bản trên đường dẫn `/v1` |
| Cổng API | Envoy **(tạm)** | `ext_authz` gRPC |
| Quan sát | Prometheus, OpenTelemetry (trace), Grafana, Jaeger | log JSON qua `log/slog` |
| Đóng gói | Một image distroless chứa binary `mini-siem`; Compose cho lab và bản tại chỗ, Helm cho profile chuẩn | ký image, SBOM, provenance SLSA từ Phase 1 trong CI, bắt buộc khi phát hành (quy-trinh-ky-thuat.md mục 7) |

## 6. C4 mức 1: ngữ cảnh hệ thống

```mermaid
flowchart LR
    src["Nguồn log của khách<br/>máy chủ, firewall, ứng dụng"]
    edge["Collector tại khách<br/>OTel Collector, tuỳ chọn"]
    ext["ext_edr<br/>cảnh báo EDR"]
    analyst["Analyst và trưởng ca SOC"]
    admin["Quản trị nền tảng"]
    siem(("mini-siem"))
    tip["Nguồn tình báo mối đe doạ<br/>MISP, TAXII"]
    hub["Kho nội dung<br/>gói có chữ ký"]
    notify["Email, chat, ticket"]
    s3["Object storage<br/>lưu trữ dài hạn"]

    src -- "syslog, RELP, HTTP" --> siem
    src --> edge
    edge -- "HTTP NDJSON có số thứ tự, OTLP/HTTP" --> siem
    siem -. "OpAMP, sau 1.0" .-> edge
    ext -- "CEF qua syslog TLS, hợp đồng 06-2" --> siem
    tip -- "IoC" --> siem
    hub -- "gói nội dung, trực tuyến hoặc tệp" --> siem
    analyst -- "Web Console, REST" --> siem
    admin -- "Web Console, REST, siemctl" --> siem
    siem -- "thông báo" --> notify
    siem -- "Parquet" --> s3
```

Bảng các bên ngoài và hợp đồng ở [kiến trúc tổng thể mục 3](kien-truc-tong-the.md#3-ngữ-cảnh-hệ-thống).

## 7. C4 mức 2: container

Mô hình C4 chính thức nằm ở `docs/kien-truc/workspace.dsl` (D3, D9); sơ đồ dưới đây là bản đọc nhanh và phải khớp với DSL (F-10).

Mỗi container là một **target** của binary `mini-siem` (ADR-0005): `mini-siem -target=normalizer`. Tên target viết ở cột thứ hai của bảng 7.1. `-target=all` chạy mọi target trong một tiến trình cho lab; bản tại chỗ gom target thành vài nhóm (mục 17).

```mermaid
flowchart TB
    subgraph edge_in["Nhận"]
        ig["Ingest Gateway"]
        kb["Kafka Bridge<br/>sau 1.0"]
    end
    subgraph bus["Kafka"]
        traw[("ingest.raw")]
        tnorm[("events.norm")]
        tsig[("signals")]
        talert[("alert")]
        tdlq[("*.dlq")]
        thb[("source.heartbeat")]
        twm[("sink.watermark")]
        tcnt[("audit.counts")]
    end
    subgraph proc["Xử lý"]
        nz["Normalizer"]
        sink["Event Sink"]
        dsch["Detection Scheduler"]
        dmat["Detection Matcher"]
        cor["Correlation Engine<br/>sau 1.0"]
    end
    subgraph store["Kho"]
        ch[("ClickHouse<br/>events, signals, ioc, pipeline_counts")]
        pg[("PostgreSQL<br/>schema theo dịch vụ")]
        s3[("Object storage")]
    end
    subgraph ctl["Điều khiển"]
        reg["Tenant, Source và Asset Registry"]
        cnt["Content Service"]
        iam["Identity và Access"]
        fleet["Fleet Manager<br/>sau 1.0"]
    end
    subgraph svc["Nghiệp vụ"]
        ac["Alert và Case Service"]
        es["Event Search"]
        integ["Integration Service"]
        arch["Archiver"]
        mon["Platform Monitor"]
    end
    gw["API Gateway"]
    ui["Web Console"]

    ig --> traw
    ig -. "tra danh tính, gRPC" .-> reg
    ig --> thb
    ig --> tcnt
    kb --> traw
    traw --> nz
    nz -. "gói parser, gRPC" .-> cnt
    nz --> tnorm
    nz --> tdlq
    tnorm --> sink
    tsig --> sink
    sink --> ch
    sink --> tdlq
    sink --> twm
    sink --> tcnt
    tnorm --> dmat
    dmat -. "gói luật" .-> cnt
    dmat --> tsig
    dmat --> talert
    twm --> dsch
    dsch -. "gói luật" .-> cnt
    dsch --> ch
    dsch --> pg
    dsch --> tsig
    dsch --> talert
    tnorm -.-> cor
    cor --> talert
    talert --> ac
    ac --> pg
    ac -. "outbox" .-> integ
    es --> ch
    reg --> pg
    cnt --> pg
    cnt --> s3
    iam --> pg
    arch --> ch
    arch --> s3
    tcnt --> mon
    mon --> ch
    fleet --> pg
    ui --> gw
    gw -. "Check, gRPC" .-> iam
    gw --> es
    gw --> ac
    gw --> reg
    gw --> dsch
    gw --> cnt
```

### 7.1 Bảng container

| Container (khối) | Target | Trách nhiệm | Trạng thái giữ ở đâu | Đọc | Ghi | Chia tải | Phase |
|---|---|---|---|---|---|---|---|
| Ingest Gateway (K2) | `ingest-gateway` | Nhận mọi kênh, xác thực danh tính kết nối, tách bản ghi, gán `event_id`, ghi `ingest.raw`, Ack sau khi Kafka xác nhận, hạn mức theo tenant, đếm đã Ack | Không (cache Registry trong RAM) | Registry (gRPC) | `ingest.raw`, `source.heartbeat`, `audit.counts` | Nhiều bản sau L4 LB | 1 |
| Normalizer (K4) | `normalizer` | Chọn parser theo gói nội dung, parse, map OCSF, làm giàu, lọc và che theo cấu hình tenant, ghi `events.norm`; parse lỗi vẫn giữ sự kiện | Không (gói parser, GeoIP, tài sản, IoC nạp vào RAM) | `ingest.raw`, Registry, Content Service | `events.norm`, `ingest.raw.dlq` | Theo partition | 1 |
| Event Sink (K5) | `event-sink` | Gom lô, chọn shard, INSERT bảng local với quorum, commit offset sau khi ghi; ghi cả `signals`; công bố watermark; đếm đã ghi | Không | `events.norm`, `signals` | ClickHouse `events_local`, `signals_local`; `*.dlq`, `sink.watermark`, `audit.counts` | Theo partition | 1 |
| Detection Scheduler (K6) | `detection-scheduler` | Lập lịch luật theo lịch, luật correlation và luật rủi ro; nén, giới hạn và suppression; đối chiếu lùi IoC; vòng đời luật; API luật | PostgreSQL (`detection`) | ClickHouse, PostgreSQL, `sink.watermark`, Content Service | `signals`, `alert`, PostgreSQL | Nhiều bản, chia việc bằng thuê có hạn | 1 (một luật), 5 (đầy đủ) |
| Detection Matcher (K6) | `detection-matcher` | Khớp luật một sự kiện trên `events.norm` ngay khi đọc, cùng nén và giới hạn như Scheduler | Không (tập luật biên dịch trong RAM; nén ở PostgreSQL `detection`) | `events.norm`, Content Service | `signals`, `alert` | Theo partition | 5 |
| Correlation Engine (K6) | `correlation` | Tương quan luồng có trạng thái theo thực thể | State store (ĐH#10) | `events.norm` | `alert` | Theo partition | sau 1.0 |
| Alert & Case Service (K7) | `alert-case` | Bỏ trùng cảnh báo, gộp vào vụ việc, phân công, SLA, ghi chú, bằng chứng; nhận yêu cầu suppression từ hàng đợi và chuyển cho Detection | PostgreSQL (`alertcase`) | `alert` | PostgreSQL, outbox | Consumer group + bản sao REST | 1 (tối thiểu), 6 |
| Event Search (K8) | `event-search` | Dịch truy vấn sang SQL an toàn, giới hạn tài nguyên, việc chạy nền, trang thực thể, kiểm toán | PostgreSQL (`search`) cho việc nền | ClickHouse | PostgreSQL | Nhiều bản | 4 |
| Tenant, Source và Asset Registry (K10) | `registry` | Tenant, gói lưu trữ, `data_region`, nguồn, chứng chỉ, token ingest, parser gán cho nguồn, hạn mức, cấu hình lọc và che; ngữ cảnh tài sản và danh tính có khoảng hiệu lực; sức khoẻ nguồn | PostgreSQL (`registry`) | PostgreSQL, `source.heartbeat` | PostgreSQL, outbox | Nhiều bản | 1 (YAML, TD-01), 2 |
| Content Service (K9) | `content` | Nhận và kiểm gói nội dung, lưu bản gốc, gán theo tenant, lớp ghi đè, kích hoạt và quay lui, đẩy thay đổi qua `WatchActivations` | PostgreSQL (`content`), object storage | PostgreSQL | PostgreSQL, object storage, outbox | Nhiều bản | 3 (parser), 5 (luật) |
| Identity & Access (K11) | `iam` | Người dùng, phiên, MFA, vai trò theo tenant, token API, quyết định phân quyền, kiểm toán | PostgreSQL (`iam`, `audit`) | PostgreSQL | PostgreSQL | Nhiều bản | 4 |
| API Gateway (K11) | không (Envoy) | TLS biên, định tuyến `/v1`, hỏi Identity & Access ở mỗi yêu cầu, hạn mức theo người dùng | Không | | | Nhiều bản | 4 |
| Integration Service (K12) | `integration` | Gửi thông báo, nhận IoC từ TIP, xuất sang hệ khác | PostgreSQL (`integration`) | outbox các dịch vụ | email, webhook | Nhiều bản, khoá hàng | 6 |
| Archiver (K5) | `archiver` | Xuất phân vùng cũ ra Parquet, danh mục, khôi phục theo yêu cầu | PostgreSQL (`archive`) | ClickHouse | S3, PostgreSQL | Một bản hoạt động (khoá advisory) | 7 |
| Platform Monitor (K13) | `platform-monitor` | Đối soát đếm đầu-cuối, gửi và kiểm sự kiện canary, đo độ trễ tới kho và tới cảnh báo | PostgreSQL (`monitor`) cho kết quả đối soát | `audit.counts`, ClickHouse | ClickHouse `pipeline_counts`, PostgreSQL, cảnh báo vận hành | Một bản hoạt động | 1 (đếm), 7 (đủ) |
| Fleet Manager (K10) | `fleet` | Máy chủ OpAMP: đăng ký collector, cấu hình theo nhóm, sức khoẻ, phiên bản | PostgreSQL (`fleet`) | PostgreSQL | PostgreSQL | Nhiều bản, WebSocket dính phiên | 9 (sau 1.0) |
| Web Console | không (tĩnh) | Giao diện analyst | | API Gateway | | CDN hoặc tĩnh | 4 |

**Vì sao tách Scheduler và Matcher thành hai target** dù cùng khối K6: hai bên chia tải khác nhau (thuê việc trên PostgreSQL so với partition Kafka) và hỏng khác nhau. Matcher chậm chỉ làm lag nhóm `matcher` tăng, không chạm luật theo lịch và không chạm ghi kho. Hai target dùng chung gói `internal/detect` (biên dịch, nén, `alert_id`).

## 8. Các luồng

Mỗi luồng có sơ đồ trình tự, bảng bước, quy tắc và cách xử lý khi lỗi. LLD tương ứng ghi ở đầu mỗi luồng.

### 8.1 Nhận log (LLD 06-4)

```mermaid
sequenceDiagram
    autonumber
    participant S as Nguồn
    participant G as Ingest Gateway
    participant R as Registry
    participant K as Kafka ingest.raw
    S->>G: Mở kết nối TLS với chứng chỉ client
    G->>R: ResolveIdentity theo vân tay chứng chỉ (có cache)
    R-->>G: tenant_id, source_id, parser, hạn mức
    S->>G: Gửi bản ghi (octet-counting)
    G->>G: Tách bản ghi, kiểm kích thước, gán received_at và event_id
    G->>G: Trừ hạn mức của tenant
    G->>K: Produce, khoá tenant_id và source_id
    K-->>G: Xác nhận sau khi đủ min.insync.replicas
    G-->>S: Ack (chỉ RELP và HTTP)
```

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Nguồn → Gateway | Mở kết nối. TLS, RELP-TLS, HTTPS dùng chứng chỉ client hoặc token ingest; UDP và TCP thường chỉ nhận từ dải IP đăng ký của nguồn |
| 2 | Gateway → Registry | Tra danh tính ra `tenant_id`, `source_id`, kênh được phép, parser mặc định, hạn mức. Cache theo danh tính, cập nhật qua luồng `WatchSources`, hết hạn sau 60 s nếu mất luồng |
| 3 | Gateway | Tách bản ghi: LF hoặc octet-counting (RFC 6587, RFC 5425), khung RELP, NDJSON. Bản ghi quá 64 KiB **(tạm)** bị cắt và gắn cờ, không bị bỏ |
| 4 | Gateway | Gán `received_at`, `ingest_attempt_id` (UUIDv7), `event_id` theo công thức của kênh (06-1 mục 3) |
| 5 | Gateway | Kiểm hạn mức theo tenant (EPS, byte/s, số kết nối) bằng token bucket riêng mỗi tenant |
| 6 | Gateway → Kafka | Produce envelope protobuf, khoá `tenant_id\|source_id`, `acks=all`, idempotent |
| 7 | Gateway → Nguồn | RELP: `rsp 200` sau khi Kafka xác nhận. HTTP: `202` sau khi mọi bản ghi của lô đã được xác nhận |

**Quy tắc:**

- Ack chỉ sau khi Kafka xác nhận. Không có đường nào Ack trước.
- Tenant chỉ lấy từ danh tính kết nối. Giá trị tenant trong STRUCTURED-DATA chỉ dùng để đối chiếu, lệch thì tăng `siem_ingest_tenant_mismatch_total` và gắn cờ, vẫn dùng tenant của danh tính.
- Hàng đợi produce tách theo tenant: tenant hết hạn mức không chiếm bộ đệm của tenant khác.
- Mỗi kết nối nhận `connection_id` UUIDv7 mới; bản ghi trong kết nối đánh số từ 0.

**Khi lỗi:**

| Tình huống | Hành vi |
|---|---|
| Kafka chậm, bộ đệm tenant đầy | TCP/TLS: ngừng đọc socket (backpressure TCP). RELP: chưa Ack, nguồn tự dừng theo cửa sổ. HTTP: `429` kèm `Retry-After`. UDP: bỏ gói, đếm theo tenant |
| Kafka không ghi được quá 30 s | `/readyz` trả lỗi để LB rút gateway; kết nối hiện có bị đóng sau khi trả lỗi cho lô HTTP |
| Registry không trả lời | Dùng cache còn hạn; danh tính chưa có trong cache bị từ chối kết nối, đếm `siem_ingest_rejected_total{reason="registry_unavailable"}` |
| Chứng chỉ bị thu hồi | Luồng `WatchSources` đẩy thu hồi, gateway đóng mọi kết nối của nguồn trong ≤ 5 s |
| Hết hạn mức | Như Kafka chậm, nhưng chỉ với tenant đó; đếm `siem_ingest_throttled_total{tenant}` |

### 8.2 Chuẩn hoá và làm giàu (LLD 06-5)

```mermaid
sequenceDiagram
    autonumber
    participant K1 as Kafka ingest.raw
    participant N as Normalizer
    participant K2 as Kafka events.norm
    participant D as Kafka ingest.raw.dlq
    K1->>N: Poll lô bản ghi
    N->>N: Giải mã envelope
    alt Envelope hỏng
        N->>D: Ghi kèm topic, partition, offset gốc
    else Envelope hợp lệ
        N->>N: Chọn parser theo source_id hoặc nhận dạng tự động
        N->>N: Parse, map OCSF, giữ raw_data và unmapped
        N->>N: Làm giàu GeoIP, tài sản, nhãn IoC
        N->>K2: Produce cùng khoá tenant_id và source_id
    end
    K2-->>N: Xác nhận
    N->>K1: Commit offset tới bản ghi cuối đã xác nhận
```

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Normalizer | Đọc `ingest.raw` theo consumer group `normalizer`, xử lý song song theo partition, giữ thứ tự trong partition |
| 2 | Normalizer | Chọn parser trong gói parser đang kích hoạt cho tenant (06-9): theo cấu hình nguồn; nếu nguồn để `auto` thì nhận dạng `CEF:`, `LEEF:`, `<PRI>1 `, `{` nhưng chỉ chọn trong `allowed_parsers` của nguồn (06-5 mục 2.2, T-19) |
| 3 | Parser | Parse ra trường, map sang lớp OCSF, điền `siem.*`, `metadata.tenant_uid`, `metadata.version`, `observables`; trường không map đặt vào `unmapped` |
| 4 | Enricher | GeoIP cho IP công khai, ngữ cảnh tài sản và danh tính theo tenant **đúng tại `time` của sự kiện** (bản ghi có `valid_from ≤ time < valid_to`), nhãn IoC theo tenant |
| 5 | Bộ lọc | Áp cấu hình lọc và che của tenant (Registry): bỏ sự kiện theo điều kiện (đếm `siem_normalize_filtered_total`, không tính vào hạn mức lưu), che trường PII bằng băm có khoá theo tenant |
| 6 | Normalizer | Produce `events.norm` dạng protobuf có cột trích sẵn và `ocsf_json` |
| 7 | Normalizer | Commit offset `ingest.raw` chỉ tới bản ghi mà mọi bản ghi trước nó đã được xác nhận |

**Quy tắc:**

- Parse lỗi không phải lý do bỏ: sinh Base Event (`class_uid=0`) với `siem.parse_error`, vẫn tra cứu được.
- Lọc chỉ bỏ được sự kiện theo luật tenant tự đặt và có kiểm toán; bản ghi thô vẫn nằm trong `ingest.raw` 72 giờ. Đây là tính năng giảm chi phí và tuân thủ, không phải pipeline đa đích kiểu Cribl (NC-1 mục 10.2 ý 9).
- Đổi gói parser không làm dừng partition: Normalizer nạp gói mới bên cạnh gói cũ, chuyển sang gói mới ở ranh giới lô, giữ gói cũ nếu gói mới không qua test đi kèm (06-9 mục 5).
- DLQ chỉ dành cho envelope không giải mã được hoặc vượt giới hạn tuyệt đối; mỗi bản DLQ có `source_topic`, `source_partition`, `source_offset`, `error`.
- Parser có phiên bản (`siem.parser`, `siem.parser_version`); đổi parser là đổi phiên bản, có fixture vàng.
- Parser chạy với giới hạn thời gian và kích thước (regex RE2, JSON có giới hạn độ sâu) để một bản ghi độc không làm treo partition.

**Khi lỗi:** Kafka `events.norm` không ghi được thì không commit, tạm dừng partition và thử lại với backoff; parser panic được `recover`, bản ghi thành Base Event kèm lỗi; bảng GeoIP hỏng khi nạp lại thì giữ bảng cũ.

### 8.3 Ghi kho (LLD 06-5)

```mermaid
sequenceDiagram
    autonumber
    participant K as Kafka events.norm
    participant E as Event Sink
    participant C as ClickHouse shard đích
    participant D as events.norm.dlq
    participant W as Kafka sink.watermark
    participant A as Kafka audit.counts
    K->>E: Poll
    E->>E: Gom lô theo partition, tới 50 nghìn dòng hoặc 2 giây
    E->>E: Ghi nhận mốc bắt đầu của INSERT đang chạy
    E->>C: INSERT INTO events_raw_local, insert_quorum, token theo dải offset
    alt Thành công
        C-->>E: OK, đủ quorum, MV đã chuyển sang events_local
        E->>A: Đếm đã ghi theo (tenant, nguồn, phút received_at)
        E->>K: Commit offset tới cuối lô
        E->>W: Công bố watermark của mình
    else Lỗi tạm thời
        E->>E: Thử lại cùng lô và cùng token, backoff, không commit
    else Lô bị từ chối vì dữ liệu
        E->>E: Chia đôi lô, tìm bản ghi hỏng
        E->>D: Ghi bản hỏng kèm toạ độ
        E->>C: INSERT phần còn lại
        E->>A: Đếm đã ghi và đã vào DLQ
        E->>K: Commit sau khi cả hai đã xong
    end
```

**Quy tắc:**

- Offset không bao giờ vượt qua bản ghi chưa nằm trong ClickHouse hoặc DLQ. Đây là ca test bắt buộc (lô bị từ chối 4xx nằm giữa hai lô thành công), rút từ lỗi đã gặp ở Vector (VM-6).
- Một lô chỉ chứa bản ghi của một partition Kafka, để commit đơn giản và thứ tự rõ.
- **Ghi thẳng bảng local của shard đích**, không qua bảng `Distributed`: INSERT vào `Distributed` mặc định chạy nền, máy nhận chết trước khi gửi là mất dữ liệu đã qua Ack (NC-3 mục 1.7). Event Sink chọn shard bằng `cityHash64(tenant_id, source_id) % số_shard` từ bảng cấu hình cụm; một partition Kafka luôn về cùng shard nên lô không bị chia.
- `insert_quorum = 2` (bằng số replica của profile chuẩn; `1` ở lab một node) để INSERT chỉ trả về khi đủ replica đã ghi. Độ trễ INSERT tăng; đo ở VM-1.
- Đặt tường minh trong settings profile của tài khoản `siem_sink`: `async_insert`, `wait_for_async_insert = 1` khi bật async, `deduplicate_insert`, `insert_quorum`. ClickHouse 26.x đã đổi mặc định của khử trùng (26.2) và async insert (NC-3 mục 1.6); nâng ClickHouse không được âm thầm đổi hành vi ghi. Chọn `async_insert` bật hay tắt bằng phép đo VM-10.
- `insert_deduplication_token` = băm của (topic, partition, offset đầu, offset cuối). Từ 26.2 khử trùng đi cả qua MV phụ thuộc (NC-3 mục 1.6), VM-7 chuyển sang việc xác nhận bằng test. `replicated_deduplication_window_seconds` phải lớn hơn thời gian thử lại dài nhất của Event Sink.
- `ingest_time` do materialized view gán bằng giờ máy chủ ClickHouse, không do Event Sink gán.
- **Watermark:** mỗi bản Event Sink công bố lên `sink.watermark` (khoá là `sink_instance_id`) mốc bắt đầu của INSERT cũ nhất còn đang chạy, hoặc giờ hiện tại khi không có INSERT nào đang chạy, sau mỗi lô và ít nhất mỗi 5 s. Lý do đúng: `ingest_time` của một dòng là giờ ClickHouse chạy INSERT chứa nó, nên dòng thuộc INSERT chưa xong luôn có `ingest_time ≥` mốc đã công bố; mọi dòng có `ingest_time` nhỏ hơn mốc đó đã nằm trong kho đủ quorum. Lệch đồng hồ giữa Event Sink và ClickHouse được trừ bằng một biên cố định (mặc định 2 s, kèm cảnh báo khi NTP lệch quá 500 ms). Bản sink dừng công bố quá 60 s bị coi là chết và bị loại khỏi phép min sau khi nhóm consumer đã rebalance. Thời gian tối đa của một INSERT (`max_execution_time`, `insert_quorum_timeout` của tài khoản `siem_sink`) đặt dưới 60 s, để INSERT của một sink đã chết không thể hoàn tất sau khi sink đó bị loại. Detection Scheduler dùng `W = min` trên các sink còn sống (mục 8.4).
- Event Sink ghi cả topic `signals` vào `signals_local` theo cùng quy tắc, cùng code, consumer group riêng.

### 8.4 Phát hiện (LLD 06-6, 06-10)

Mọi luật, dù chạy theo lịch hay tức thời, cho ra **tín hiệu** trước. Tín hiệu luôn được ghi vào `signals`. Luật ở chế độ `alert` còn sinh **cảnh báo** sau khi qua ngoại lệ, suppression, nén và giới hạn. Luật ở chế độ `signal` (building block) chỉ góp điểm rủi ro. Luật rủi ro là luật theo lịch đọc `signals` và sinh cảnh báo khi một thực thể đủ điểm (ADR-0007, 06-10).

| Kiểu luật | Chạy ở | Đầu vào | Ví dụ |
|---|---|---|---|
| Một sự kiện | Detection Matcher, tức thời | `events.norm` | PowerShell có `-enc`; ext_edr chuyển tiếp; khớp nhãn IoC |
| Ngưỡng và correlation (`event_count`, `value_count`) | Detection Scheduler, theo lịch | ClickHouse `events` | 5 lần SSH lỗi từ một IP trong 5 phút |
| Chuỗi có thứ tự (`temporal`, `temporal_ordered`) | Detection Scheduler, theo lịch, `windowFunnel` | ClickHouse `events` | Đăng nhập lạ rồi tạo tài khoản trong 10 phút; sau Phase 5 |
| Rủi ro | Detection Scheduler, theo lịch | ClickHouse `signals` | Một host có tổng điểm ≥ 100 hoặc ≥ 3 tactic MITRE khác nhau trong 24 giờ |
| Đối chiếu lùi IoC | Detection Scheduler, việc nền | ClickHouse `events` | IP mới vào danh sách đen, tìm trong 30 ngày |

Luật theo lịch:

```mermaid
sequenceDiagram
    autonumber
    participant W as Detection Scheduler
    participant M as Kafka sink.watermark
    participant P as PostgreSQL detection
    participant C as ClickHouse
    participant K as Kafka signals và alert
    M-->>W: Watermark của từng Event Sink (đọc liên tục)
    loop mỗi 5 giây
        W->>P: Nhận việc đến hạn bằng thuê có hạn, SKIP LOCKED
        P-->>W: rule_version, tenant, checkpoint
        W->>W: Cửa sổ từ checkpoint tới W trừ biên
        W->>C: SQL đã biên dịch, tenant và cửa sổ là tham số
        C-->>W: Tối đa M dòng kết quả
        W->>W: Ngoại lệ, suppression, nén, giới hạn cảnh báo
        W->>K: Produce tín hiệu và cảnh báo, định danh tất định
        K-->>W: Xác nhận
        W->>P: Lưu checkpoint, nén, bộ đếm giới hạn, nhả thuê trong một giao dịch
    end
```

| Bước | Việc |
|---|---|
| 1 | Đơn vị việc là cặp (phiên bản luật, tenant). Mỗi worker nhận tối đa N việc, giới hạn số việc song song của một tenant |
| 2 | Cửa sổ là `[checkpoint, min(W − biên, checkpoint + max_window))` theo `ingest_time`, với W là watermark nhỏ nhất của các Event Sink còn sống (mục 8.3). Event Sink chậm thì W đứng yên và luật chờ, không bỏ sót. W đứng quá 5 phút thì ghi một dòng vào bảng khoảng trống lý do `watermark_stalled` và cảnh báo vận hành |
| 3 | Luật ngưỡng nhìn lùi theo `time` trong `lookback` của luật, nhưng chỉ phát cho nhóm có ít nhất một sự kiện mới trong cửa sổ |
| 4 | Lọc kết quả qua ngoại lệ của gán luật (máy quét lỗ hổng…) và suppression đang hiệu lực (do analyst tạo, có hạn, 06-10 mục 5) |
| 5 | Nén theo (tenant, luật, thực thể) như 06-6 mục 4. **Giới hạn cảnh báo**: vượt trần mỗi giờ của luật trên tenant thì luật đó tự chuyển sang Chạy thử cho tenant đó, phát một cảnh báo vận hành, vẫn ghi tín hiệu (06-10 mục 6) |
| 6 | Kết quả quá M dòng: phát M, ghi khoảng trống lý do `truncated`, cảnh báo vận hành |
| 7 | Tín hiệu và cảnh báo ghi Kafka trước, checkpoint lưu sau. Sập giữa hai bước thì chạy lại cửa sổ; `signal_id` và `alert_id` tất định nên Event Sink (khi đọc) và Alert & Case bỏ trùng |
| 8 | Không chạy được một cửa sổ (ClickHouse lỗi quá thời gian) thì ghi khoảng trống, chạy bù khi hồi phục |

Luật tức thời (Detection Matcher, ADR-0006):

| Bước | Việc |
|---|---|
| 1 | Matcher đọc `events.norm` bằng consumer group `matcher`, song song theo partition |
| 2 | Tập luật một sự kiện đang bật của mọi tenant được biên dịch thành hàm Go, chỉ mục theo `(tenant_id, class_uid)`; mỗi sự kiện chỉ chạy qua luật của đúng tenant và lớp của nó |
| 3 | Mỗi luật chạy với giới hạn thời gian mỗi sự kiện (regex RE2, không backtracking). Luật vượt giới hạn liên tục bị tạm tắt cho tenant đó, cảnh báo vận hành, các luật khác chạy tiếp |
| 4 | Khớp thì áp ngoại lệ, suppression, nén, giới hạn như luật theo lịch; trạng thái nén đọc và ghi PostgreSQL theo lô |
| 5 | Produce `signals` và `alert`, chờ xác nhận, rồi mới commit offset `events.norm` của nhóm `matcher` |
| 6 | Tập luật đổi (qua `WatchActivations` của Content Service hoặc gán luật mới) thì biên dịch bản mới bên cạnh, chuyển ở ranh giới lô; không mất, không lặp sự kiện vì offset chỉ commit sau khi xử lý |

Matcher không nằm trên đường ghi kho: Matcher chậm thì lag nhóm `matcher` tăng (metric, cảnh báo), Event Sink vẫn ghi bình thường (NFR-17).

Đối chiếu lùi IoC: khi tập IoC của tenant có phiên bản mới, Detection Scheduler tạo việc quét `events` của tenant trong N ngày **(tạm 30)** theo các IoC mới thêm, dùng cột `observables` có text index, chạy trong workload ưu tiên thấp (mục 12).

Phiên bản luật: Nháp → Phát hành (bất biến). Chế độ gán luật cho tenant: Chạy thử (ghi tín hiệu vào `signals` với `mode=test`, không cảnh báo) → Tín hiệu hoặc Cảnh báo → Tắt (06-6 mục 7). Mọi phiên bản luật được giữ; tín hiệu và cảnh báo luôn ghi `rule_id`, `rule_version` và phiên bản gói nội dung chứa luật.

### 8.5 Cảnh báo và vụ việc (LLD 06-7)

```mermaid
sequenceDiagram
    autonumber
    participant K as Kafka alert
    participant A as Alert và Case Service
    participant P as PostgreSQL alertcase
    participant O as Outbox
    participant I as Integration Service
    K->>A: Cảnh báo
    A->>P: Upsert theo alert_id, tăng hit_count nếu đã có
    A->>P: Tìm vụ việc mở cùng tenant và entity_key trong N giờ
    alt Có vụ việc
        A->>P: Gắn cảnh báo vào vụ việc, ghi dòng dòng thời gian
    else Chưa có
        A->>P: Tạo vụ việc, tính hạn SLA theo mức độ
    end
    A->>O: Ghi sự kiện thông báo trong cùng giao dịch
    A->>K: Commit offset
    I->>O: Đọc outbox, SKIP LOCKED
    I->>I: Gửi email hoặc webhook theo lịch trực của tenant
```

**Quy tắc:**

- Cảnh báo, vụ việc, dòng thời gian, kiểm toán và outbox ghi trong một giao dịch PostgreSQL.
- Upsert theo `alert_id` là cách bỏ trùng duy nhất; cùng cảnh báo đến 3 lần vẫn là 1 cảnh báo (tiêu chí Phase 6).
- Trạng thái vụ việc: Mới → Đang xử lý → Chờ khách → Đã xử lý hoặc Cảnh báo sai; mở lại được. Mọi chuyển trạng thái có kiểm toán và kiểm tra quyền.
- Cảnh báo từ ext_edr đi cùng đường (Normalizer → `events.norm` → luật chuyển tiếp tức thời trong Detection Matcher), giữ `ext_alert_id` để đối soát.
- Cảnh báo mang `risk_score`, MITRE tactic và technique, danh sách `signal_id` làm bằng chứng. Vụ việc hiển thị dòng thời gian tín hiệu của thực thể trong N ngày (06-10 mục 4), để analyst thấy cả những tín hiệu không thành cảnh báo.
- **Suppression từ hàng đợi** (06-10 mục 5): analyst chọn "không báo lại" trên một cảnh báo, chọn tổ hợp trường và thời hạn bắt buộc (tối đa 30 ngày). Alert & Case kiểm quyền, ghi kiểm toán, gọi API của Detection Scheduler để tạo suppression; Detection là nơi duy nhất áp suppression.

### 8.6 Tra cứu (LLD 06-8)

```mermaid
sequenceDiagram
    autonumber
    participant U as Web Console
    participant G as API Gateway
    participant I as Identity và Access
    participant S as Event Search
    participant C as ClickHouse
    participant P as PostgreSQL
    U->>G: POST /v1/search với cookie phiên
    G->>I: Check(phiên, hành động search, tenant)
    I-->>G: Cho phép, danh sách tenant được cấp
    G->>S: Chuyển tiếp kèm principal đã xác minh
    S->>S: Phân tích truy vấn, ép tenant và khoảng thời gian, từ chối trường lạ
    S->>C: SQL tham số hoá, user chỉ đọc, giới hạn tài nguyên
    C-->>S: Kết quả hoặc lỗi giới hạn
    S->>P: Ghi kiểm toán: ai, tenant, câu truy vấn, số dòng
    S-->>U: Kết quả, con trỏ trang tiếp
```

**Quy tắc:**

- Event Search không bao giờ nhận SQL từ client. Ngôn ngữ truy vấn là bộ lọc có cấu trúc (trường, toán tử, giá trị) cộng tìm văn bản trên `raw_data`; mọi giá trị đi qua tham số.
- Mỗi truy vấn có `max_execution_time`, `max_rows_to_read`, `max_memory_usage`, `max_result_rows`; hạn mức đồng thời theo người dùng và tenant.
- Khoảng thời gian quá 24 giờ hoặc ước lượng quá ngưỡng đọc: chuyển thành việc chạy nền, kết quả giữ 24 giờ.
- Ghi kiểm toán xong mới trả kết quả; ghi kiểm toán lỗi thì trả lỗi.

### 8.7 Đăng nhập, phân quyền và kiểm toán (LLD 06-8)

| Bước | Việc |
|---|---|
| 1 | Người dùng gửi tên và mật khẩu tới `POST /v1/auth/login`; Identity & Access kiểm mật khẩu (argon2id), yêu cầu TOTP |
| 2 | Tạo phiên phía server, trả cookie `__Host-siem_session` (HttpOnly, Secure, SameSite=Strict); bảng phiên lưu băm của token |
| 3 | Mỗi yêu cầu, API Gateway gọi `Check` với phiên, phương thức, đường dẫn, tenant đích; kết quả cache tối đa 5 s **(tạm)** |
| 4 | Gateway xoá mọi header principal client tự gửi, gắn principal đã xác minh cho dịch vụ phía sau |
| 5 | Dịch vụ phía sau tự kiểm lại tenant đích nằm trong danh sách được cấp (phòng thủ hai lớp) |
| 6 | Mọi thay đổi ghi kiểm toán bằng thư viện chung trong cùng giao dịch với thay đổi |

### 8.8 Đưa tenant và nguồn vào hệ thống (LLD 06-4)

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Quản trị nền tảng | Tạo tenant: slug bất biến, gói lưu trữ, hạn mức, `data_region` (phải khớp vùng của cụm), kênh nội dung (`stable` hoặc `candidate`) |
| 2 | Registry | Tạo nguồn: `source_id`, kênh, parser, múi giờ (cho RFC 3164), dải IP với UDP/TCP |
| 3 | Registry | Cấp chứng chỉ client từ CA ingest (khoá CA không nằm trên máy dịch vụ, ký qua dịch vụ ký riêng hoặc HSM ở profile chuẩn) hoặc cấp token ingest; token chỉ hiện một lần, lưu băm |
| 4 | Registry | Ghi outbox; luồng `WatchSources` đẩy thay đổi tới mọi Ingest Gateway |
| 5 | Source health | Gateway ghi `source.heartbeat` mỗi phút cho mỗi nguồn đang gửi; Registry tính nguồn im lặng quá ngưỡng và khối lượng lệch so với cùng giờ tuần trước, tạo cảnh báo vận hành **gửi được cho tenant** (không chỉ hiển thị) |
| 6 | Ngữ cảnh tài sản | Tenant nhập tài sản và danh tính (CSV, REST, sau này đồng bộ từ CMDB hay AD qua Integration Service); mỗi thay đổi đóng bản ghi cũ bằng `valid_to` và mở bản mới, để làm giàu theo đúng thời điểm sự kiện |

### 8.9 Nhận cảnh báo từ ext_edr (LLD 06-2)

ext_edr là một nguồn loại `ext-edr`. ext_edr cài tại chỗ, mỗi khách một máy chủ, và đã có sẵn khâu gửi cảnh báo sang SIEM dạng CEF hoặc LEEF qua syslog TLS (04.3 của ext_edr, mục 9.10 bước 14 và mục 11.4). Vì vậy kênh chính là **CEF qua syslog TLS**, một chứng chỉ client cho mỗi bản cài ext_edr, ánh xạ tới đúng một tenant. Parser `ext-edr-cef` map sang Detection Finding (2004); `event_id` tính từ nội dung thông điệp đã chuẩn hoá, nên bản gửi lại không thành sự kiện mới khi đọc. Luật chuyển tiếp tức thời trong Detection Matcher biến mỗi Detection Finding thành cảnh báo, giữ mức độ và `ext_alert_id`. Syslog TLS không có Ack ứng dụng; độ đầy đủ được kiểm bằng nhịp im lặng của nguồn và đối soát số cảnh báo theo ngày. Hợp đồng (trường CEF, phiên bản, đối soát) nằm ở [06-2](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md). Kênh HTTPS NDJSON có Ack để dành cho hợp đồng 1.1 nếu ext_edr thêm được.

### 8.10 IoC (LLD 06-6)

| Bước | Việc |
|---|---|
| 1 | IoC vào từ REST (nhập tay, CSV) hoặc Integration Service (MISP, TAXII, Phase 6+) |
| 2 | Lưu trong ClickHouse `ioc` (ReplacingMergeTree theo phiên bản), danh mục nguồn IoC ở PostgreSQL |
| 3 | Normalizer nạp tập IoC đang hiệu lực của mỗi tenant vào RAM mỗi 60 s, gắn nhãn sự kiện khớp |
| 4 | Detection Engine tạo việc đối chiếu lùi cho IoC mới (mục 8.4) |

### 8.11 Lưu trữ dài hạn (LLD 06-5, Phase 7)

Archiver chọn phân vùng (`storage_class`, ngày) sắp tới hạn xoá của các gói có lưu trữ dài hạn, xuất Parquet theo tenant (`s3://…/tenant=acme/date=2026-11-25/part-*.parquet`), ghi danh mục (đường dẫn, số dòng, băm SHA-256) vào PostgreSQL, rồi mới cho TTL xoá. Khôi phục là việc nền nạp Parquet vào bảng `events_restored` có TTL ngắn, tra cứu được qua Event Search.

Hợp đồng tầng ([kiến trúc tổng thể mục 7](kien-truc-tong-the.md#7-tầng-lưu-trữ-và-hợp-đồng-của-từng-tầng)): không luật nào chạy trên `events_restored` hay Parquet. Parquet ghi kèm `ocsf_version` và phiên bản lược đồ bảng để đọc được ít nhất 24 tháng (NFR-15). Gói lưu trữ mặc định cho tenant Việt Nam giữ sự kiện tra cứu được ít nhất 12 tháng (CMP-02, chờ luật sư).

### 8.12 Phát hành và áp dụng nội dung (LLD 06-9)

```mermaid
sequenceDiagram
    autonumber
    participant H as Kho nội dung hoặc tệp .siempack
    participant S as Content Service
    participant P as PostgreSQL content
    participant O as Object storage
    participant N as Normalizer và Detection
    H->>S: Gói mới (trực tuyến hoặc tải lên)
    S->>S: Kiểm chữ ký, kiểm lược đồ, kiểm tương thích phiên bản
    S->>S: Chạy test đi kèm gói (parser: mẫu → OCSF, luật: biên dịch)
    S->>O: Lưu bản gốc theo băm nội dung
    S->>P: Ghi gói, phiên bản, trạng thái "sẵn sàng", kiểm toán
    Note over S,P: Kích hoạt là bước riêng, theo kênh và theo tenant
    S->>P: Kích hoạt cho tenant hoặc kênh, ghi outbox
    S-->>N: WatchActivations đẩy phiên bản mới
    N->>S: GetBundle theo băm
    N->>N: Biên dịch bên cạnh bản cũ, chuyển ở ranh giới lô
    N-->>S: Báo phiên bản đang chạy
```

| Bước | Việc |
|---|---|
| 1 | Gói đến từ kênh trực tuyến (kho nội dung của mini-siem) hoặc tệp `.siempack` tải lên qua `siemctl content import` |
| 2 | Kiểm chữ ký Ed25519 bằng khoá công khai nhà cung cấp đã ghim trong cấu hình; gói của tenant tự viết ký bằng khoá của tenant đó |
| 3 | Kiểm `manifest`: phiên bản phần mềm tối thiểu, phiên bản OCSF, phụ thuộc gói khác |
| 4 | Chạy test đi kèm: mỗi parser có mẫu và OCSF mong đợi; mỗi luật biên dịch được và có mẫu dương tính, âm tính. Gói không qua test bị từ chối, giữ lý do |
| 5 | Kích hoạt theo kênh (`stable`, `candidate`) và theo tenant; quay lui là kích hoạt lại phiên bản trước |
| 6 | Normalizer, Matcher, Scheduler nhận thay đổi qua luồng gRPC `WatchActivations`, tải gói theo băm, biên dịch bên cạnh bản cũ, chuyển ở ranh giới lô; báo phiên bản đang chạy để Content Service hiện tiến độ |

**Khi lỗi:** gói không biên dịch được ở một bản dịch vụ thì bản đó giữ gói cũ, báo lỗi về Content Service và tăng `siem_content_apply_errors_total`; Content Service đánh dấu kích hoạt là "lỗi một phần" và không tự quay lui. Content Service chết thì các dịch vụ chạy tiếp với gói đang có trong RAM và bản lưu cục bộ.

### 8.13 Đối soát và canary (Platform Monitor)

| Bước | Việc |
|---|---|
| 1 | Ingest Gateway đếm bản ghi đã được Kafka xác nhận (với RELP và HTTP, đó là bản ghi đã Ack) theo `(tenant, source, phút của received_at)`, gửi bộ đếm lên `audit.counts` mỗi phút |
| 2 | Normalizer đếm bản ghi bị lọc theo cấu hình tenant và bản ghi vào `ingest.raw.dlq`; Event Sink đếm bản ghi đã INSERT đủ quorum và bản ghi vào `events.norm.dlq`. Cả hai gửi theo cùng khoá lên `audit.counts` |
| 3 | Platform Monitor gộp các phía vào ClickHouse `pipeline_counts` (SummingMergeTree), so sau một khoảng ân hạn (mặc định 15 phút): `missing = đã nhận − (đã ghi + bị lọc + DLQ)`, báo `missing` và `extra` theo tenant và nguồn |
| 4 | `missing > 0` là cảnh báo vận hành mức cao (NFR-05). `extra` cho biết tỉ lệ trùng; trùng đo thêm bằng `count() − uniqExact(event_id)` |
| 5 | Mỗi giây, Platform Monitor gửi một sự kiện canary có số thứ tự vào tenant `platform` qua mỗi kênh có Ack; kiểm lỗ hổng số thứ tự, đo độ trễ tới khi tra cứu được (NFR-03) và tới khi luật canary sinh cảnh báo (NFR-04) |

Khoá theo `received_at` do Gateway gán để hai phía đếm cùng một bản ghi vào cùng một phút, theo nguyên tắc của Chaperone (NC-3 mục 7). Bộ đếm là số liệu vận hành, không chứa nội dung log.

### 8.14 Quản lý collector (LLD 06-11, sau 1.0)

Fleet Manager là máy chủ OpAMP. Collector (bản build OpenTelemetry Collector của mini-siem) chạy dưới Supervisor, đăng ký bằng token một lần, nhận chứng chỉ client của tenant, mở kết nối WebSocket tới Fleet Manager. Fleet Manager gửi cấu hình theo nhóm, nhận báo cáo sức khoẻ, cấu hình đang chạy và phiên bản. Supervisor giữ cấu hình tốt gần nhất khi cấu hình mới làm Collector không chạy. Log vẫn đi đường L1 tới Ingest Gateway, không qua Fleet Manager. Chi tiết ở [06-11](06-thiet-ke-chi-tiet/06-11-quan-ly-collector.md).

## 9. Kafka: topic, khoá, phân vùng

| Topic | Producer | Consumer | Khoá | Partition **(tạm, ĐH#7)** | Lưu | Lược đồ | ACL |
|---|---|---|---|---|---|---|---|
| `ingest.raw` | Ingest Gateway, Kafka Bridge | Normalizer | `tenant_id\|source_id` | 48 | 72 giờ | `siem.ingest.v1.RawRecord` | ghi: gateway, bridge; đọc: normalizer |
| `events.norm` | Normalizer | Event Sink, Detection Matcher, Correlation Engine | `tenant_id\|source_id` | 48 | 24 giờ | `siem.event.v1.NormalizedEvent` | ghi: normalizer; đọc: sink, matcher, correlation |
| `signals` | Detection Matcher, Detection Scheduler | Event Sink (nhóm `signal-sink`) | `tenant_id\|entity_key` | 12 | 7 ngày | `siem.signal.v1.Signal` | ghi: matcher, scheduler; đọc: sink |
| `alert` | Detection Matcher, Detection Scheduler, Correlation Engine | Alert & Case | `tenant_id` | 12 | 7 ngày | `siem.alert.v1.Alert` | ghi: matcher, scheduler, correlation; đọc: alertcase |
| `ingest.raw.dlq` | Normalizer | Vận hành (công cụ xem lại) | khoá gốc | 6 | 14 ngày | `siem.dlq.v1.DeadLetter` | |
| `events.norm.dlq` | Event Sink | Vận hành | khoá gốc | 6 | 14 ngày | `siem.dlq.v1.DeadLetter` | |
| `source.heartbeat` | Ingest Gateway | Registry | `tenant_id\|source_id` | 6 | compact | `siem.ingest.v1.SourceHeartbeat` | |
| `sink.watermark` | Event Sink | Detection Scheduler | `sink_instance_id` | 1 | compact, 1 ngày | `siem.sink.v1.Watermark` | ghi: sink; đọc: scheduler |
| `audit.counts` | Ingest Gateway, Normalizer, Event Sink | Platform Monitor | `tenant_id\|source_id` | 6 | 3 ngày | `siem.monitor.v1.PipelineCount` | ghi: gateway, normalizer, sink; đọc: monitor |

**Cấu hình chung:** replication factor 3, `min.insync.replicas=2` đặt ở broker và kiểm lại ở từng topic (mặc định của Kafka là 1), broker ở ba miền lỗi khác nhau với `broker.rack` vì Kafka không fsync mỗi lần ghi (NC-3 mục 3.1), producer `acks=all` và `enable.idempotence=true` đặt tường minh, nén `zstd`, `max.message.bytes` 1 MiB. Không dùng Kafka transaction. Mỗi dịch vụ có tài khoản SASL/mTLS riêng và ACL chỉ đúng topic của nó.

**Vì sao khoá `tenant_id|source_id`:** giữ thứ tự theo nguồn (parser đa dòng cần thứ tự) và chia đều hơn khoá chỉ có tenant. Luật chuỗi dựa vào `time`, không dựa vào thứ tự Kafka. Nguồn rất nóng (một firewall 20k EPS) vẫn dồn vào một partition: VM-2, hướng đề xuất là cấu hình số bucket theo nguồn trong Registry, khoá thành `tenant|source|bucket` với bucket chọn theo `connection_id` (NC-3 mục 3.2).

**Vì sao `signals` khoá theo thực thể:** luật rủi ro gom theo thực thể; khoá này giữ mọi tín hiệu của một thực thể ở một partition nếu sau này luật rủi ro chạy dạng luồng.

**Vì sao 48 partition:** Normalizer cần khoảng 12–16 nhân ở 50k EPS (ước 4k EPS mỗi nhân cho parse + map + làm giàu, đo lại ở Phase 3); 48 cho phép tới 48 consumer mà không chia lại partition, và chia hết cho 2, 3, 4, 6, 8, 12, 16, 24.

## 10. Dữ liệu: ai sở hữu gì

Mỗi kho dữ liệu chỉ có một dịch vụ được ghi. Dịch vụ khác muốn đọc thì gọi API, trừ hai ngoại lệ ghi rõ.

| Dữ liệu | Kho | Dịch vụ sở hữu (ghi) | Ai đọc trực tiếp |
|---|---|---|---|
| `events_raw`, `events` | ClickHouse | Event Sink | Event Search, Detection Scheduler, Archiver (ngoại lệ 1: đọc qua tài khoản chỉ đọc có row policy) |
| `signals` | ClickHouse | Event Sink ghi; lược đồ do Detection sở hữu (06-10) | Detection Scheduler (luật rủi ro), Event Search (trang thực thể), Alert & Case qua API của Detection |
| `ioc`, `ioc_versions` | ClickHouse | Detection Scheduler | Normalizer (ngoại lệ 2: nạp tập IoC), Detection |
| `pipeline_counts` | ClickHouse | Platform Monitor | |
| `registry.*` (gồm tài sản và danh tính có khoảng hiệu lực) | PostgreSQL | Registry | |
| `content.*` (gói, phiên bản, kích hoạt, ghi đè) | PostgreSQL, object storage | Content Service | |
| `detection.*` (gán luật, lịch, checkpoint, nén, suppression, giới hạn, khoảng trống) | PostgreSQL | Detection Scheduler; Matcher chỉ ghi bảng nén và giới hạn qua cùng gói `internal/detect` | |
| `monitor.*` (kết quả đối soát) | PostgreSQL | Platform Monitor | |
| `fleet.*` (sau 1.0) | PostgreSQL | Fleet Manager | |
| `alertcase.*` | PostgreSQL | Alert & Case | |
| `iam.*` | PostgreSQL | Identity & Access | |
| `audit.audit_log` | PostgreSQL | Mọi dịch vụ chỉ được INSERT qua thư viện kiểm toán | Identity & Access (API kiểm toán) |
| `search.*` (việc nền, kết quả) | PostgreSQL | Event Search | |
| `integration.*` | PostgreSQL | Integration Service | |
| `archive.*` | PostgreSQL | Archiver | |

**PostgreSQL:** một cụm, một database `siem`, mỗi dịch vụ một schema và một role chỉ có quyền trên schema của mình, cộng quyền INSERT trên `audit.audit_log` **(tạm)**. Chọn một database để thư viện kiểm toán ghi được trong cùng giao dịch với thay đổi. Tách cụm khi một dịch vụ cần, không đổi mã (chỉ đổi chuỗi kết nối và kiểm toán chuyển sang outbox).

## 11. Giao tiếp giữa các thành phần

| Từ → Tới | Kiểu | Giao diện | LLD |
|---|---|---|---|
| Ingest Gateway → Registry | gRPC | `siem.registry.v1.RegistryService/ResolveIdentity`, `WatchSources` | 06-3, 06-4 |
| Normalizer → Registry | gRPC | `GetSourceConfig`, `WatchSources`, `WatchAssets` | 06-3 |
| Normalizer, Detection → Content Service | gRPC | `siem.content.v1.ContentService/WatchActivations`, `GetBundle`, `ReportApplied` | 06-9 |
| Alert & Case → Detection Scheduler | gRPC | `siem.detect.v1.SuppressionService/Create` | 06-10 |
| API Gateway → Identity & Access | gRPC | `siem.iam.v1.AuthzService/Check` (Envoy `ext_authz`) | 06-3, 06-8 |
| Web Console → API Gateway | REST | `/v1/...` OpenAPI | 06-3 |
| Dịch vụ ↔ dịch vụ qua dữ liệu | Kafka | topic ở mục 9 | 06-1 |
| Dịch vụ → Integration | Outbox PostgreSQL | bảng `*.outbox` | 06-7 |
| ext_edr → Ingest Gateway | Syslog TLS, CEF | hợp đồng 06-2 | 06-2 |
| Collector → Ingest Gateway | HTTP NDJSON có số thứ tự, OTLP/HTTP | 06-4 | 06-4 |
| Collector ↔ Fleet Manager (sau 1.0) | OpAMP qua WebSocket, mTLS | 06-11 | 06-11 |

**Quy ước chung:** mọi gRPC nội bộ qua mTLS, chứng chỉ dịch vụ do CA nội bộ cấp, tên dịch vụ nằm trong SAN và được kiểm ở phía nhận. Deadline gRPC luôn đặt (mặc định 2 s). REST trả lỗi theo RFC 9457, phân trang bằng con trỏ, `Idempotency-Key` cho POST có tác dụng phụ. Chi tiết ở [06-3](06-thiet-ke-chi-tiet/06-3-giao-dien-api.md).

## 12. Đa tenant: cách ly ở từng lớp

| Lớp | Cơ chế | Kiểm bằng |
|---|---|---|
| Danh tính kết nối | Chứng chỉ, token, dải IP → tenant. Không có đường nào đọc tenant từ payload | Test: gửi log ghi `tenant="globex"` bằng chứng chỉ `acme`, sự kiện thuộc `acme` |
| Bus | Topic chung, khoá có tenant, hàng đợi produce và hạn mức theo tenant | Test noisy neighbour (NFR-08) |
| Parser và làm giàu | Bảng tài sản, IoC tra theo `(tenant_id, …)`; không có bảng tra không có tenant | Test đơn vị của enricher |
| Kho sự kiện | `tenant_id` đầu `ORDER BY`; mọi truy vấn qua `internal/storage/chquery` bắt buộc tham số tenant (F-02); row policy là lớp thứ hai | F-02, F-03 |
| Luật | Việc luật là cặp (phiên bản luật, tenant); SQL đã biên dịch nhận tenant là tham số | Test: luật bật cho `acme` không sinh cảnh báo cho `globex` |
| Dữ liệu điều khiển | Mọi bảng có `tenant_id`, khoá chính bắt đầu bằng `tenant_id`; truy vấn qua lớp repo bắt buộc tenant; RLS PostgreSQL ở các bảng nghiệp vụ **(tạm)** | Test cách ly qua API |
| API | Identity & Access cấp danh sách tenant; dịch vụ phía sau kiểm lại | F-03 |
| Tính toán | Hạn mức truy vấn, số việc luật song song, hàng đợi nền theo tenant; workload ClickHouse theo mức ưu tiên | Test tải |
| Nội dung | Gói nhà cung cấp dùng chung; ghi đè, ngoại lệ, suppression, danh sách luôn có `tenant_id`; Matcher chỉ chạy luật của đúng tenant sự kiện | Test: ghi đè của `acme` không đổi hành vi luật ở `globex` |
| Tín hiệu và rủi ro | `signals` có `tenant_id` đầu `ORDER BY`; luật rủi ro nhận tenant là tham số; không có điểm rủi ro chéo tenant | Test: thực thể `ip:45.9.1.2` có tín hiệu ở hai tenant cho hai điểm riêng |
| Vùng dữ liệu | `data_region` theo tenant; Registry từ chối tạo tenant ở cụm khác vùng; sao lưu và Parquet dùng bucket cùng vùng (CMP-01) | Test cấu hình |
| Khách rất lớn | Topic, shard ClickHouse hoặc cụm riêng, cùng lược đồ (ĐH#8) | Phase 7 |

**Hai lớp cách ly ở ClickHouse** (NC-3 mục 2):

1. **Lớp chính:** mọi truy vấn đi qua `internal/storage/chquery`, gói này bắt buộc tham số tenant và tự chèn `tenant_id IN {tenants:Array(String)}` (F-02).
2. **Lớp hai:** row policy RESTRICTIVE trên **bảng local** ở từng shard cho tài khoản `siem_search` và `siem_detect`, đọc danh sách tenant từ custom setting `SQL_siem_tenants` của phiên. Lớp này bắt lỗi quên điều kiện tenant trong bộ dựng truy vấn; nó **không** chống được một dịch vụ đã bị chiếm, vì dịch vụ đặt được setting của chính nó.

Ràng buộc bắt buộc cho lớp hai, vì row policy có các mặc định nguy hiểm (NC-3 mục 2.1):

- Settings profile của tài khoản đọc đặt `users_without_row_policies_can_read_rows = 0` hoặc `throw_on_unmatched_row_policies = 1`; mặc định một tài khoản không có policy **thấy mọi dòng**. F-03 có ca: tài khoản đọc mới tạo, chưa có policy, đọc được 0 dòng.
- Ràng buộc cố định `readonly = 1`, `serialize_query_plan = 0` (bằng 1 thì máy từ xa không áp policy), `use_query_cache = 0`.
- Tài khoản đọc không có quyền ghi hay DDL ở bất kỳ bảng nào; row policy chỉ đáng tin với người dùng chỉ đọc.
- Giới hạn cứng mỗi truy vấn trong profile: `max_execution_time`, `max_memory_usage`, `max_rows_to_read`; quota theo `quota_key = tenant_id` cho truy vấn tương tác (quota reset khi khởi động lại, nên không dùng quota làm hạn mức hợp đồng).
- Workload theo mức ưu tiên: `realtime_detection` > `interactive_search` > `backfill_ioc` > `export`, mỗi workload có `max_concurrent_queries`.

Cú pháp cụ thể ở 06-1, kiểm chứng trên bản ClickHouse chọn (VM-5).

## 13. HA, chia tải và dung lượng

### 13.1 Mỗi thành phần chịu lỗi thế nào

| Thành phần | Bản sao tối thiểu (profile chuẩn) | Chia tải | Mất một bản |
|---|---|---|---|
| Ingest Gateway | 3 | L4 LB: TCP/TLS theo kết nối, UDP băm theo IP nguồn | Kết nối trên bản đó đứt, nguồn kết nối lại; dữ liệu chưa Ack của RELP/HTTP được gửi lại |
| Normalizer, Event Sink, Detection Matcher | 3 mỗi loại | Consumer group | Rebalance, xử lý lại từ offset đã commit (at-least-once) |
| Detection Scheduler | 2 | Thuê có hạn trên bảng việc | Thuê hết hạn thì worker khác nhận |
| Alert & Case, Event Search, Registry, IAM, Integration, Content Service | 2 mỗi loại | LB HTTP/gRPC | Không mất trạng thái (trạng thái ở PostgreSQL) |
| Platform Monitor, Archiver | 2 (một hoạt động) | Khoá advisory PostgreSQL | Bản dự phòng nhận khoá |
| Kafka | 3 broker KRaft ở ba miền lỗi | | RF 3, `min.insync=2`: mất 1 broker vẫn ghi được |
| ClickHouse | 2 shard × 2 replica, Keeper 3 node | Ghi: Event Sink chọn shard theo `cityHash64(tenant_id, source_id)` rồi ghi bảng local; đọc: bảng `Distributed` | Replica còn lại phục vụ đọc; ghi cần `insert_quorum = 2` nên **mất một replica làm ghi vào shard đó dừng** cho tới khi replica về hoặc vận hành hạ quorum (runbook). Kafka giữ dữ liệu 24 giờ nên không mất, chỉ trễ. Đánh đổi này chọn có chủ đích: không Ack-rồi-mất. Ba cách gỡ chờ chọn ở VM-12: 3 replica mỗi shard, tự hạ quorum về 1 kèm cảnh báo, hoặc chấp nhận dừng ghi |
| PostgreSQL | 1 primary + 1 standby đồng bộ | | Chuyển đổi tự động bằng Patroni hoặc CloudNativePG **(tạm)** |

### 13.2 Ước lượng dung lượng ở 50k EPS (ĐH#7)

| Đại lượng | Phép tính | Kết quả |
|---|---|---|
| Băng thông nhận | 50.000 × 600 B | ≈ 30 MB/s, ≈ 2,6 TB/ngày dữ liệu gốc |
| Kafka `ingest.raw` | 2,6 TB/ngày × 3 ngày × RF 3 ÷ nén zstd ~5 | ≈ 4,7 TB đĩa cụm Kafka |
| Kafka `events.norm` | bản ghi chuẩn hoá ~1,5 KB (có `raw_data`) × 4,32 tỉ/ngày × 1 ngày × RF 3 ÷ 5 | ≈ 3,9 TB |
| Số sự kiện | 50.000 × 86.400 | 4,32 tỉ/ngày |
| ClickHouse | ~500 B/sự kiện chưa nén × 4,32 tỉ ÷ nén ~5–6 **(tạm, đo ở Phase 3)** × 2 replica | ≈ 0,72–0,86 TB/ngày; 30 ngày nóng ≈ 22–26 TB |
| `signals` | ước 1 tín hiệu trên 10.000 sự kiện × ~400 B, nén ~5 | không đáng kể so với `events` |
| Normalizer | ~4k EPS mỗi nhân **(tạm)** | 12–16 nhân + dự phòng |
| Detection Matcher | **(tạm)** ước 20k EPS mỗi nhân với 200 luật nhờ chỉ mục theo `(tenant_id, class_uid)` | 3–4 nhân; đo ở VM-4 |

Các hệ số nén và tốc độ parse là giả định; Phase 3 đo trên dữ liệu `loggen` và cập nhật bảng này. HLD 0.1 giả định nén ~8 lần; hạ xuống 5–6 lần vì giữ `raw_data` đầy đủ và text index chiếm thêm chỗ (benchmark của ClickHouse: từ ~9 lần xuống ~6 lần khi có text index, NC-3 mục 1.9). Text index còn làm giảm khoảng 50% thông lượng INSERT trong benchmark log 50 TB (NC-3 mục 1.4): VM-11 đo ở 100k EPS trước khi bật `idx_raw`.

## 14. Quan sát và SLO

**Metric bắt buộc** (Prometheus, tiền tố `siem_`, nhãn `tenant` chỉ ở metric có số tenant giới hạn):

| Khâu | Metric |
|---|---|
| Nhận | `siem_ingest_records_total{tenant,channel}`, `siem_ingest_bytes_total`, `siem_ingest_ack_seconds` (histogram), `siem_ingest_throttled_total`, `siem_ingest_rejected_total{reason}`, `siem_ingest_udp_dropped_total`, `siem_ingest_connections` |
| Chuẩn hoá | `siem_normalize_records_total{tenant,class_uid}`, `siem_normalize_parse_errors_total{parser}`, `siem_normalize_seconds`, `siem_dlq_records_total{topic}` |
| Chuẩn hoá (thêm) | `siem_normalize_filtered_total{tenant}`, `siem_normalize_masked_fields_total{tenant}` |
| Ghi kho | `siem_sink_rows_total`, `siem_sink_batch_rows`, `siem_sink_insert_seconds`, `siem_sink_insert_errors_total{kind}`, `siem_sink_watermark_lag_seconds` (now − watermark công bố) |
| Kafka | consumer lag theo group và partition (exporter) |
| Phát hiện | `siem_detect_job_seconds`, `siem_detect_job_lag_seconds{rule}` (now − checkpoint), `siem_detect_watermark_seconds` (now − W), `siem_detect_gaps_total{reason}`, `siem_detect_truncated_total`, `siem_detect_signals_total{tenant,mode}`, `siem_detect_alerts_total{tenant,severity}`, `siem_detect_rule_limited_total{rule}` (luật bị giới hạn tự chuyển Chạy thử), `siem_detect_rule_needs_attention{rule}` (luật tham chiếu lớp OCSF mà tenant chưa có nguồn) |
| Bộ khớp tức thời | `siem_matcher_events_total`, `siem_matcher_rule_seconds{rule}` (histogram, mẫu), `siem_matcher_rule_disabled_total{reason}` |
| Nội dung | `siem_content_active_version{bundle,target}`, `siem_content_apply_errors_total{bundle}`, `siem_content_apply_seconds` |
| Đối soát | `siem_pipeline_missing_total{tenant}`, `siem_pipeline_duplicate_ratio{tenant}`, `siem_canary_gap_total`, `siem_canary_e2e_seconds{stage}` |
| Cảnh báo | `siem_alert_received_total`, `siem_alert_deduplicated_total`, `siem_alert_suppressed_total{tenant}`, `siem_case_sla_breached_total` |
| Tra cứu | `siem_search_seconds`, `siem_search_rows_read`, `siem_search_rejected_total{reason}` |
| Nguồn | `siem_source_silent{tenant,source}` (gauge 0/1), `siem_source_volume_deviation{tenant,source}` (lệch so với cùng giờ tuần trước) |

**Canary** (thay công cụ `probe` của 0.1): Platform Monitor gửi mỗi giây một sự kiện canary có số thứ tự vào tenant nội bộ `platform` qua mỗi kênh có Ack, đo thời gian tới khi nó xuất hiện trong `events` (NFR-03) và tới khi luật canary sinh cảnh báo (NFR-04), báo lỗ hổng số thứ tự (mục 8.13).

**Trace:** OpenTelemetry. Ingest Gateway tạo trace cho mẫu 1% bản ghi **(tạm)** và mọi sự kiện canary, đặt `traceparent` vào header envelope; các khâu sau nối tiếp span. Mọi yêu cầu REST có trace.

**Log của chính mini-siem:** JSON qua `slog`, gửi vào tenant `platform` bằng chính đường nhận, có luật riêng (đăng nhập sai liên tục, đổi quyền ngoài giờ).

**SLO đề xuất:** nhận log 99,9%/tháng (NFR-07); 99% sự kiện canary tra cứu được trong 60 s; 99% luật có `job_lag` < 5 phút; đối soát `missing = 0` ở 100% cửa sổ đã qua ân hạn. Chính sách ngân sách lỗi và quy tắc mỗi cảnh báo vận hành có runbook ở [quy-trinh-ky-thuat.md mục 6](quy-trinh-ky-thuat.md).

## 15. Xử lý lỗi và tính idempotent

| Loại lỗi | Ví dụ | Xử lý chung |
|---|---|---|
| Tạm thời | Kafka leader đổi, ClickHouse quá tải, PostgreSQL chuyển đổi | Thử lại với backoff mũ có jitter (100 ms tới 30 s), không commit, không Ack; quá ngưỡng thì `/readyz` báo lỗi |
| Dữ liệu độc | Envelope hỏng, dòng ClickHouse từ chối | DLQ có toạ độ gốc, đếm, cảnh báo vận hành khi tỉ lệ > 0,1% |
| Vượt hạn mức | Tenant gửi quá EPS | Backpressure hoặc `429`, chỉ với tenant đó |
| Vi phạm hợp đồng | Trường bắt buộc thiếu ở HTTP | `400` kèm chi tiết RFC 9457; không vào bus |
| Lỗi lập trình | panic | `recover` ở biên mỗi bản ghi trong parser; ở chỗ khác thì để tiến trình chết, orchestrator khởi động lại, cảnh báo khi khởi động lại > 3 lần/10 phút |

**Idempotent ở từng khâu:**

| Khâu | Cơ chế |
|---|---|
| Gateway → Kafka | Idempotent producer chống trùng do retry trong một phiên producer |
| Kafka → Normalizer → Kafka | At-least-once; `event_id` giữ nguyên nên bản trùng bị bỏ khi đọc |
| Event Sink → ClickHouse | `insert_deduplication_token` theo dải offset, khử trùng đi qua MV từ ClickHouse 26.2; bỏ trùng khi đọc theo `event_id` |
| Detection → `signals` | `signal_id` tất định; bỏ trùng khi đọc theo `signal_id` |
| Detection → `alert` | `alert_id` tất định; Alert & Case upsert |
| Content Service → dịch vụ | Gói định danh bằng băm nội dung; áp lại cùng gói không đổi gì |
| REST POST | `Idempotency-Key` lưu 24 giờ theo (tenant, người dùng, khoá) |
| Outbox → Integration | Khoá `outbox_id`; nơi nhận hỗ trợ thì gửi kèm khoá idempotency |

## 16. An toàn của chính SIEM

Mô hình đe doạ đầy đủ là D5 ([05-mo-hinh-de-doa.md](plan.md#3-tài-liệu-bắt-buộc)); bảng dưới là danh sách đề xuất để D5 nhận, giữ mã T-xx.

| Mã | Mối đe doạ | Biện pháp trong kiến trúc |
|---|---|---|
| T-01 | Giả tenant bằng nội dung log | Tenant chỉ từ danh tính kết nối (mục 12) |
| T-02 | Đọc chéo tenant qua tra cứu hoặc API | Bộ dựng truy vấn bắt buộc tenant, row policy, kiểm hai lớp, F-03 |
| T-03 | Nguồn bị chiếm gửi lũ log | Hạn mức theo tenant và nguồn, backpressure, cảnh báo tăng đột biến |
| T-04 | Chèn mã độc qua log hiển thị trên console | Console mã hoá đầu ra; ký tự điều khiển và ANSI được escape khi hiển thị, giữ nguyên trong kho |
| T-05 | Lộ token ingest | Token có phạm vi một nguồn, hạn dùng, lưu băm, chỉ hiện một lần; thu hồi đẩy qua `WatchSources`, hiệu lực đo được qua `applied_revision` của từng gateway (NFR-18) |
| T-06 | Analyst xuất dữ liệu trái phép | Hạn mức xuất, kiểm toán mọi lần xuất, cảnh báo xuất lớn |
| T-07 | Sửa hoặc xoá kiểm toán | Bảng chỉ thêm (không cấp UPDATE, DELETE), chuỗi băm theo ngày, bản niêm phong gửi ra object storage |
| T-08 | Luật độc làm cạn tài nguyên | Luật chạy với giới hạn như truy vấn nền; luật mới phải qua Chạy thử |
| T-09 | Bản ghi độc làm treo parser | RE2, giới hạn kích thước và độ sâu, timeout mỗi bản ghi |
| T-10 | Chuỗi cung ứng | Khoá phiên bản phụ thuộc, `govulncheck`, Trivy (F-09), SBOM, ký image |
| T-11 | Lộ bí mật vận hành | Bí mật ngoài image, nạp từ Kubernetes Secret hoặc Vault, xoay vòng; không tài khoản mặc định |
| T-12 | Truy cập trực tiếp kho | ClickHouse, PostgreSQL, Kafka không mở ra ngoài mạng nội bộ; mỗi dịch vụ một tài khoản tối thiểu quyền |
| T-13 | Gói nội dung giả mạo hoặc bị sửa (parser, luật độc) | Gói ký Ed25519 có tách miền, khoá công khai ghim trong cấu hình; định danh bằng băm nội dung; `sequence` chặn quay lui và thay thế khi nhập, chỉ mục kênh có hạn; giải nén chỉ nhận tệp thường; kích hoạt có kiểm toán; test đi kèm phải qua (06-9) |
| T-14 | Collector bị chiếm nhận cấu hình độc, hoặc kẻ tấn công giả máy chủ OpAMP | mTLS hai chiều; cấu hình ký bởi Fleet Manager; Supervisor chỉ nhận receiver trong danh sách cho phép (06-11, sau 1.0) |
| T-15 | Tài khoản ClickHouse mới tạo thiếu row policy đọc được mọi tenant | `users_without_row_policies_can_read_rows = 0` hoặc `throw_on_unmatched_row_policies = 1`; F-03 có ca tài khoản chưa có policy (mục 12) |
| T-16 | Luật độc hoặc lỗi làm dừng ghi kho của mọi tenant | Luật không nằm trên đường ghi (ADR-0006); giới hạn thời gian mỗi luật mỗi sự kiện; tự tạm tắt luật vượt giới hạn (NFR-17) |
| T-17 | Rò nội dung log của tenant qua log, metric hoặc trace của chính mini-siem | Giá trị nhạy cảm qua kiểu có `LogValuer` tự che; test chứng minh log mức INFO không chứa payload (quy-tac-code.md mục 4) |
| T-18 | Dữ liệu tenant bị lưu hoặc sao lưu ngoài vùng cho phép | `data_region` theo tenant, kiểm khi tạo tenant và khi cấu hình bucket (CMP-01) |
| T-19 | Giả trường hệ thống qua nội dung log hoặc parser: đặt `metadata.tenant_uid`, khoá `siem.*`, hay dùng định dạng tự khai để đẩy bản ghi vào parser khác và tạo sự kiện lớp OCSF mà nguồn không sinh ra | Danh tính nguồn quyết định parser (`allowed_parsers`); cột hệ thống nằm trên envelope parser không chạm được; Normalizer xoá `siem.*` từ log và ghi đè `metadata.tenant_uid`; kiểm gói từ chối parser ánh xạ vào `siem.*` (06-4 mục 5.3, 06-5 mục 2.3) |
| T-20 | Luật ghi đè tenant hoặc nguồn trong dòng kết quả để cảnh báo rơi sang tenant khác | Tenant lấy từ việc phát hiện (`tenant.FromJob`); trình biên dịch từ chối alias trùng trường hệ thống; dòng lệch tenant bị bỏ và đếm (06-6 mục 3.5) |

## 17. Triển khai

| Profile | Dùng cho | Thành phần |
|---|---|---|
| Lab | Phát triển, CI E2E | docker compose một node mỗi loại; một tiến trình `mini-siem -target=all`; cổng theo [plan.md mục 7](plan.md); không HA |
| Tại chỗ một tenant | Doanh nghiệp tự vận hành, khách ext_edr | Docker Compose hoặc Kubernetes nhỏ, trình cài từ gói phát hành; ba tiến trình `mini-siem`: `-target=ingest` (gateway), `-target=pipeline` (normalizer, event-sink, detection-matcher), `-target=control` (còn lại); Kafka 1–3, ClickHouse 1×2, PostgreSQL 1–2 tuỳ cấu hình; một tenant cố định cộng `platform` (NFR-16) |
| Chuẩn | SaaS đa tenant | Kubernetes + Helm; mỗi target một Deployment; Kafka 3, ClickHouse 2×2 + Keeper 3, PostgreSQL 2, mỗi target ≥ 2 bản |
| Silo | Khách rất lớn (ĐH#8) | Như chuẩn nhưng ClickHouse và topic riêng cho một tenant; dịch vụ điều khiển dùng chung |
| Không Internet | Tại chỗ trong mạng cách ly | Như tại chỗ; gói nội dung, GeoIP, bản cập nhật nhận qua tệp có chữ ký (`siemctl content import`) |

Nhóm target (`ingest`, `pipeline`, `control`, `all`) khai báo trong `internal/app` (ADR-0005), không phải trong cấu hình của khách, để mọi bản cài cùng phiên bản có cùng nhóm.

Sơ đồ triển khai chi tiết (D10) vẽ trong `workspace.dsl` ở Phase 7. Mỗi tiến trình có `/healthz` (sống), `/readyz` (sẵn sàng nhận việc, chỉ khi mọi target trong tiến trình đã sẵn sàng) và `/metrics` trên cổng quản trị chỉ mở trong cụm.

## 18. Tổ chức mã Go

Cây đầy đủ, quy tắc thư mục và lý do ở [quy-trinh-ky-thuat.md mục 3](quy-trinh-ky-thuat.md#3-tổ-chức-codebase); quy tắc code ở [quy-tac-code.md](quy-tac-code.md). Tóm tắt:

```text
cmd/
  mini-siem/     # binary server duy nhất: -target=<tên>|ingest|pipeline|control|all (ADR-0005)
  siemctl/       # CLI quản trị: tenant, nguồn, chứng chỉ, nội dung, DLQ, backfill, kiểm toán
  loggen/        # sinh log và kịch bản tấn công (đã có)
internal/
  app/           # đăng ký target, nhóm target, phụ thuộc giữa module, vòng đời
  ingest/  normalize/  sink/  detect/  alertcase/  search/
  registry/  content/  iam/  integration/  archive/  monitor/  fleet/
  tenant/        # kiểu TenantID, lấy từ danh tính kết nối, mang qua context
  contract/      # hằng số hợp đồng viết tay (topic, phiên bản envelope, mã lỗi, tiền tố định danh)
  platform/      # dùng chung: config, log, metric, trace, kafkax, pgx, mtls, audit, outbox, health
  storage/chquery/  # client ClickHouse duy nhất, bắt buộc tenant (F-01, F-02)
api/
  proto/siem/...   # protobuf, quản lý bằng buf
  openapi/v1.yaml  # REST công khai
gen/             # mã sinh từ proto, commit vào repo
content/         # nội dung nhà cung cấp: parser, luật, ánh xạ, test (nguồn của gói, 06-9)
migrations/{postgres,clickhouse}/
test/{integration,e2e,chaos}/
deploy/{compose,helm,installer}/
```

**Ranh giới (F-01, kiểm bằng depguard):**

- `internal/<container>` không import `internal/<container khác>`; dùng chung chỉ qua `internal/platform`, `internal/contract`, `internal/tenant`, `internal/storage/chquery` và `gen/`.
- Chỉ `internal/sink`, `internal/search`, `internal/detect`, `internal/archive`, `internal/monitor` được import `internal/storage/chquery`; không gói nào ngoài `chquery` được import `clickhouse-go`.
- Chỉ `internal/app` được import mọi `internal/<container>`, để đăng ký target; `internal/app` không chứa logic nghiệp vụ.
- Mỗi target mới cần một luật depguard của riêng nó (cách ext_edr đang làm).

## 19. Quyết định và việc còn mở

### 19.1 Quyết định

| Quyết định | Trạng thái | ADR |
|---|---|---|
| ClickHouse là kho sự kiện duy nhất | Chấp nhận (ddevtk, 12/12/2026) | ADR-0001 |
| OCSF là lược đồ chuẩn, trường riêng dưới `siem.*` | Chấp nhận (ddevtk, 12/12/2026) | ADR-0002 |
| Tenant từ danh tính kết nối, không từ nội dung | Chấp nhận (ddevtk, 12/12/2026) | ADR-0003 |
| Kafka làm bus, PostgreSQL làm kho điều khiển | Chấp nhận (ddevtk, 12/12/2026) | ADR-0004 |
| Một binary nhiều target | Đề xuất (0.2) | ADR-0005 |
| Luật tức thời bằng bộ khớp Go đọc Kafka, bỏ MV gom luật | Đề xuất (0.2); thay đề xuất "một MV gom" của 0.1 | ADR-0006 |
| Tầng tín hiệu và luật rủi ro theo thực thể | Đề xuất (0.2) | ADR-0007 |
| Nội dung là gói có phiên bản và chữ ký | Đề xuất (0.2) | ADR-0008 |
| Không agent riêng ở 1.0; OTel Collector, OpAMP sau 1.0 | Đề xuất (0.2) | ADR-0009 |
| Một cụm PostgreSQL, schema theo dịch vụ | Đề xuất trong tài liệu này | ADR mới khi duyệt |
| Envoy + `ext_authz` làm API Gateway | Đề xuất | ADR mới ở Phase 4 |
| Watermark từ Event Sink thay `safety_lag` | Đề xuất (0.2), **đã đưa vào bản nháp, chưa chốt** | Ghi trong 06-6 khi sửa; không cần ADR riêng |
| Ghi ClickHouse thẳng bảng local với `insert_quorum` | Đề xuất (0.2), **đã đưa vào bản nháp, chưa chốt** | Ghi trong 06-5 khi sửa |
| Correlation Engine sau 1.0 | Đề xuất (ĐH#10) | |

### 19.2 Lựa chọn tạm và quyết định chúng phụ thuộc

| Lựa chọn tạm | Phụ thuộc |
|---|---|
| 48 partition, cụm chuẩn 2×2 ClickHouse, ước lượng dung lượng | ĐH#7 quy mô thật |
| `storage_class` ≤ 8 gói lưu trữ, TTL theo cột | ĐH#6 gói lưu trữ |
| Silo cho khách lớn | ĐH#8 |
| Sigma là định dạng nhập luật | ĐH#3 |
| Tên khoá CEF trong hợp đồng ext_edr | ĐH#4; phía ext_edr có việc mở tương ứng về bộ chuyển CEF dùng chung (06-2) |
| OpenTelemetry Collector làm edge collector khuyến nghị (thay Vector của 0.1) | ĐH#5, ADR-0009 |
| Tìm văn bản trên `raw_data` bằng text index của ClickHouse | ĐH#12, VM-11 |
| Không có cổng khách hàng ở 1.0 | ĐH#11 |

### 19.3 Việc còn mở

| Mã | Việc | Hạn |
|---|---|---|
| VM-1 | Trên ClickHouse 26.8 LTS (đã chốt ở ADR-0001), đo hệ số nén, tốc độ INSERT (có `insert_quorum`) trên dữ liệu `loggen`; kiểm mặc định thật bằng `system.settings` (`async_insert`, `max_partitions_per_insert_block`, `replicated_deduplication_window_seconds`) | Phase 3 |
| VM-2 | Nguồn rất nóng dồn vào một partition. **Đã đưa vào bản nháp, chưa chốt:** số bucket theo nguồn trong Registry, khoá `tenant\|source\|bucket`, bucket theo `connection_id` (mục 9) | Phase 2 |
| VM-3 | ~~Đo thời gian INSERT dài nhất để chốt `safety_lag`~~. **Đã đưa vào bản nháp, chưa chốt:** watermark từ Event Sink (mục 8.3, 8.4). Còn lại: đo biên lệch đồng hồ và tần suất W đứng yên ở 50k EPS | Phase 5 |
| VM-4 | ~~Chi phí INSERT khi MV `mv_signals` có 50, 200 luật~~. Thay bằng: thông lượng Detection Matcher ở 100k EPS với 200 và 2.000 luật trên nhiều tenant; ngưỡng quay về phương án B (MV) của ADR-0006 | Phase 5 |
| VM-5 | Kiểm chứng row policy dùng custom setting trên bản ClickHouse chọn, trên bảng local, với các ràng buộc ở mục 12 | Phase 3 |
| VM-6 | ~~Edge collector Vector~~. Thay bằng: kiểm cấu hình mẫu OTel Collector (`filelog`, `windowseventlog`, persistent queue với `block_on_overflow: true`, `max_elapsed_time: 0`) không mất khi Ingest Gateway trả `503` kéo dài và khi Collector bị kill | Phase 2 |
| VM-7 | `insert_deduplication_token` có đi qua MV `events_raw` → `events` như mong đợi không. Tài liệu ClickHouse 26.2 nói có (NC-3 mục 1.6); còn lại là test xác nhận | Phase 3 |
| VM-8 | ~~Định danh ổn định cho mỗi lần khớp của ext_edr (`ext_match_id`)~~. Không còn chặn: kênh CEF dùng `event_id` theo nội dung (06-2 mục 4) | Phase 6 |
| VM-9 | RLS PostgreSQL có đáng chi phí vận hành không, hay chỉ dựa vào lớp repo | Phase 4 |
| VM-10 | `async_insert = 1, wait_for_async_insert = 1` so với `async_insert = 0` và lô dài hơn: số part, độ trễ, CPU ở 50k EPS (NC-3 mục 1.6) | Phase 3 |
| VM-11 | Chi phí text index `idx_raw` ở 100k EPS: thông lượng INSERT, dung lượng, p95 tra cứu; phương án lùi là chỉ index `observables` | Phase 3 |
| VM-12 | Mất một replica làm dừng ghi vào shard khi `insert_quorum = 2`: chọn 3 replica, tự hạ quorum kèm cảnh báo, hay chấp nhận dừng ghi | Phase 7 |
| VM-13 | ~~Ghim phiên bản OCSF (1.8 hay 1.10) trong ADR-0002.~~ Đã chốt 12/12/2026: OCSF 1.10.0 | Xong |
| VM-14 | Biên dịch Sigma correlation `temporal_ordered` sang `windowFunnel` đúng ngữ nghĩa: cần prototype | Phase 5 |
| VM-15 | `event_id` cho kênh OTLP/HTTP: OTLP không có số thứ tự, nên tạm tính từ nội dung bản ghi (thời điểm, `observed_time`, body, thuộc tính, resource). Hai dòng giống hệt cùng thời điểm sẽ thành một; cần quyết chấp nhận hay yêu cầu processor gắn số thứ tự ở collector | Phase 2 |
| VM-16 | Xoá phân vùng vì áp lực đĩa không được xoá kiểm toán: copy dòng kiểm toán sang `audit_archive`, kiểm đủ số rồi mới drop (K-40, báo cáo nano). Đưa vào 06-8 mục kiểm toán | Phase 4 |
| VM-17 | Egress cho đích do người dùng đặt (webhook, URL tích hợp): resolve, kiểm mọi địa chỉ rồi ghim client vào các địa chỉ đó (chống DNS rebinding); chế độ bắt buộc proxy cho bản tại chỗ (K-45, báo cáo nano). Đưa vào 06-7 và D5 | Phase 6 |

## 20. Thiết kế chi tiết (LLD)

| LLD | Nội dung |
|---|---|
| [06-1 Lược đồ sự kiện và kho](06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md) | Envelope, `event_id`, mapping OCSF, DDL ClickHouse và PostgreSQL |
| [06-2 Hợp đồng ext_edr](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md) | Kênh, trường, đối soát |
| [06-3 Giao diện API](06-thiet-ke-chi-tiet/06-3-giao-dien-api.md) | gRPC nội bộ, REST công khai, quy ước lỗi |
| [06-4 Nhận log](06-thiet-ke-chi-tiet/06-4-nhan-log.md) | Ingest Gateway, Registry |
| [06-5 Chuẩn hoá và ghi kho](06-thiet-ke-chi-tiet/06-5-chuan-hoa-va-ghi-kho.md) | Normalizer, Event Sink, Archiver |
| [06-6 Phát hiện](06-thiet-ke-chi-tiet/06-6-phat-hien.md) | Detection Engine, Sigma, IoC |
| [06-7 Cảnh báo và vụ việc](06-thiet-ke-chi-tiet/06-7-canh-bao-vu-viec.md) | Alert & Case, Integration |
| [06-8 Truy cập, tra cứu, kiểm toán](06-thiet-ke-chi-tiet/06-8-truy-cap-tra-cuu-kiem-toan.md) | API Gateway, Identity & Access, Event Search, kiểm toán |
| [06-9 Quản lý nội dung](06-thiet-ke-chi-tiet/06-9-quan-ly-noi-dung.md) | Content Service, định dạng gói, chữ ký, ghi đè, CI nội dung |
| [06-10 Tín hiệu, thực thể và rủi ro](06-thiet-ke-chi-tiet/06-10-tin-hieu-thuc-the-rui-ro.md) | Bảng `signals`, luật rủi ro, suppression, giới hạn cảnh báo, sức khoẻ luật |
| [06-11 Quản lý collector](06-thiet-ke-chi-tiet/06-11-quan-ly-collector.md) | Fleet Manager (OpAMP), bản build collector, cấu hình mẫu (sau 1.0) |
