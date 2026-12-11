# Kế hoạch sản phẩm mini-siem

**Thay đổi 11/12/2026:** thay lịch học 30 ngày bằng kế hoạch phase của sản phẩm. Sửa theo: quyết định của ddevtk ngày 11/12/2026 (giữ repo, bỏ khung 30 ngày, đổi hướng sang sản phẩm thật) và Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end". Lịch học cũ lưu ở [`hoc/ke-hoach-30-ngay.md`](hoc/ke-hoach-30-ngay.md).

**Phase hiện tại:** Phase 0 (Nền). Chưa viết mã sản phẩm cho tới khi Phase 0 thoát.

## 1. Sản phẩm

SIEM đa tenant viết bằng Go: nhận log và sự kiện bảo mật của nhiều khách hàng, chuẩn hoá về OCSF, lưu trữ, tra cứu, phát hiện tấn công và quản lý cảnh báo, vụ việc; nhận cảnh báo từ ext_edr.

Bốn quyết định nền, sẽ thành ADR-0001 đến 0004 ở Phase 0:

| ADR | Quyết định |
|---|---|
| 0001 | Chỉ dùng ClickHouse làm kho sự kiện (bỏ Elasticsearch) |
| 0002 | Lược đồ sự kiện theo OCSF |
| 0003 | Tenant lấy từ danh tính kết nối (chứng chỉ mTLS hoặc token), không từ nội dung log |
| 0004 | Kafka (client `franz-go`) thay Redpanda; PostgreSQL làm kho điều khiển |

Kiến trúc backend chi tiết (HLD) ở [`03-kien-truc-backend.md`](03-kien-truc-backend.md), thiết kế chi tiết từng thành phần (LLD) ở [`06-thiet-ke-chi-tiet/`](06-thiet-ke-chi-tiet/README.md), việc cụ thể theo phase ở [`07-ke-hoach-trien-khai.md`](07-ke-hoach-trien-khai.md). Bản định hướng kiến trúc enterprise (Claude Doc "mini-siem: định hướng kiến trúc enterprise") là nguồn của các quyết định còn mở ĐH#1..12.

## 2. Vòng đời

Sáu giai đoạn, mỗi chỗ chuyển có một cổng phải qua:

```
Khám phá ─G1─► Thiết kế ─G2─► Lát cắt mỏng ─G3─► Xây tăng dần ─G4─► Cứng hoá và beta ─G5─► GA và vận hành
```

Sau GA, tính năng mới quay lại vòng xây tăng dần qua RFC và ADR, không sửa thẳng vào `main`.

## 3. Tài liệu bắt buộc

Mỗi sơ đồ là mã trong repo (Structurizr DSL cho C4 và triển khai, Mermaid cho sequence, trạng thái, luồng dữ liệu). D1–D6 là điều kiện để vào Phase 1; phần còn lại viết khi phase cần.

| # | Tài liệu | Viết khi | Đường dẫn |
|---|---|---|---|
| D1 | Tầm nhìn và PRD | Phase 0 | `docs/01-tam-nhin-prd.md` |
| D2 | Yêu cầu phi chức năng (NFR-xx có số và cách đo) | Phase 0 | `docs/02-yeu-cau-phi-chuc-nang.md` |
| D3 | C4 mức 1 và 2 | Phase 0 | `docs/kien-truc/workspace.dsl` |
| HLD | Kiến trúc backend: container, luồng, topic, giao diện, HA, quan sát, bảo mật | Phase 0 (đã có bản nháp 0.1) | [`docs/03-kien-truc-backend.md`](03-kien-truc-backend.md) |
| D4 | Mô hình tenant, ma trận đọc chéo | Phase 0 | `docs/04-mo-hinh-tenant.md` |
| D5 | Mô hình mối đe doạ STRIDE (T-xx) | Phase 0, cập nhật mỗi LLD | `docs/05-mo-hinh-de-doa.md` |
| D6 | ADR-0001 đến 0004 (mẫu MADR) | Phase 0 | `docs/adr/` |
| D7 | Lược đồ dữ liệu (envelope Kafka, OCSF, DDL) | Phase 1 bản tối thiểu, đủ ở Phase 3 | [`docs/06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md`](06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md) (bản nháp 0.1) |
| D8 | Sequence có nhánh lỗi | Cùng LLD của luồng | trong từng LLD |
| D9 | C4 mức 3 cho Ingest Gateway, Normalizer, Detection Engine | Khi viết LLD của container đó | `docs/kien-truc/workspace.dsl` |
| D10 | Sơ đồ triển khai | Phase 1 (lab), Phase 7 (K8s) | `docs/kien-truc/workspace.dsl` |
| D11 | Hợp đồng với ext_edr | Phase 1 bản 0.1, bản 1.0 ở Phase 6 | [`docs/06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md`](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md) (bản 0.1) |
| LLD | Thiết kế chi tiết từng thành phần (06-3 đến 06-8) | Đầu phase dùng nó | [`docs/06-thiet-ke-chi-tiet/`](06-thiet-ke-chi-tiet/README.md) (bản nháp 0.1) |
| KH | Kế hoạch triển khai: việc đánh số, nghiệm thu, sổ nợ dự kiến | Phase 0, ước lại sau Phase 1 | [`docs/07-ke-hoach-trien-khai.md`](07-ke-hoach-trien-khai.md) |
| D12 | Runbook vận hành | Từ Phase 4, đủ ở Phase 7 | `docs/runbooks/` |

Mã định danh dùng chung: NFR-xx, T-xx, ADR-xxxx, TD-xx, F-xx. Mỗi tài liệu có dòng **Thay đổi dd/mm/yyyy** và bảng "Việc còn mở" đánh số cố định.

## 4. Kế hoạch phase

Con số trong cột tiêu chí là đề xuất ban đầu; Phase 0 chốt chúng trong NFR, sau đó tiêu chí chỉ trích mã NFR-xx. Việc cụ thể của từng phase (mã 1.1, 1.2…, phụ thuộc, nghiệm thu, test) ở [`07-ke-hoach-trien-khai.md`](07-ke-hoach-trien-khai.md).

| Phase | Mục tiêu | Bàn giao chính | Tiêu chí thoát | Phiên bản |
|---|---|---|---|---|
| 0. Nền | Biết xây gì, cho ai; khung repo chạy được | D1–D6; CI; Compose lab Kafka, ClickHouse, PostgreSQL | 4 ADR đầu Accepted; NFR có số; CI xanh trên `main`; `docker compose up` trên máy sạch dưới 5 phút | không phát hành |
| 1. Lát cắt mỏng | Một sự kiện đi từ nguồn tới cảnh báo | Ingest Gateway syslog TLS + mTLS; parser sshd → OCSF Authentication; Event Sink; 1 luật theo lịch; cảnh báo lưu PostgreSQL; API đọc cảnh báo | Kịch bản brute force của `loggen` sinh đúng 1 cảnh báo; số Ack = số dòng trong kho; test E2E trong CI dưới 10 phút | v0.1.0 |
| 2. Nhận log đầy đủ | Nhận mọi kênh, tenant này không làm nghẽn tenant khác | UDP, TCP, HTTP NDJSON, RELP; registry tenant trên PostgreSQL; hạn mức; backpressure | 50.000 EPS liên tục 30 phút, p99 tới Kafka dưới 1 giây; kill gateway giữa tải không mất sự kiện đã Ack; một tenant vượt hạn mức không làm tenant khác giảm quá 5% | v0.2.0 |
| 3. Chuẩn hoá và kho | Mọi nguồn vào kho đúng lớp OCSF | Parser registry có phiên bản, GeoIP, DLQ, TTL | 100% kịch bản `loggen` vào đúng `class_uid`; bản ghi parse lỗi vẫn tra được; test cách ly tenant ở kho xanh | v0.3.0 |
| 4. Truy cập và tra cứu | Analyst tra cứu đúng tenant được cấp | API Gateway, Identity & Access (MFA), kiểm toán, Event Search, console tối thiểu | Đọc chéo tenant trả rỗng hoặc 403 ở 100% ca; mọi tra cứu có kiểm toán; truy vấn 24 giờ dưới 3 giây p95 | v0.4.0 |
| 5. Phát hiện | Bắt được tấn công, ít báo sai | Detection Engine theo lịch và tức thời, Sigma → SQL, vòng đời luật, IoC đối chiếu lùi | Recall 100% trên bộ hồi quy `loggen`; báo sai dưới ngưỡng NFR; engine dừng 10 phút thì chạy bù đủ | v0.5.0 |
| 6. Cảnh báo, vụ việc, ext_edr | Xử lý vụ việc trọn vòng | Alert & Case Service, SLA, thông báo, hợp đồng ext_edr 1.0 | Gửi lại cùng cảnh báo 3 lần chỉ sinh 1 cảnh báo; đối chiếu `alert_id` khớp 100% | v0.6.0 |
| 7. Vận hành và beta | Sống sót khi hỏng, chạy ở môi trường thật | Helm chart, HA, sao lưu và khôi phục, tầng lạnh, runbook, 1–2 tenant beta | Mất 1 node mỗi loại vẫn nhận và tra cứu; khôi phục đạt RPO/RTO; chaos test xanh 4 tuần liên tiếp | v1.0.0-beta.N |
| 8. GA | Đưa vào vận hành được | Rà soát bảo mật độc lập, SBOM, ký image, tài liệu cài đặt, ma trận nghiệm thu | Mọi NFR có bằng chứng đo; không còn lỗi bảo mật mức Cao; sổ nợ không còn mục Đỏ | v1.0.0 |

Quy tắc cho mọi phase:

- Phase bắt đầu bằng LLD của phần đó và kết thúc bằng diễn tập lỗi ghi ở `docs/dien-tap/phase-N.md`.
- Tuần cuối mỗi phase là tuần cứng hoá: không thêm tính năng, chỉ trả nợ, sửa lỗi, viết runbook, đo lại.
- Tiêu chí thoát chưa xanh thì không sang phase sau. Nếu buộc phải sang, ghi tiêu chí chưa đạt thành mục nợ có hạn trả.

## 5. Nhịp làm việc

- Milestone trên GitHub là phase, mô tả milestone là tiêu chí thoát. Issue có nhãn loại (feat, bug, debt, docs, spike, security) và khu vực (ingest, normalize, store, search, detect, alert, iam, ops, contract-ext).
- Chu kỳ 2 tuần: đầu chu kỳ chọn issue; cuối chu kỳ demo kịch bản tấn công của `loggen` với phần mới và ghi 5 dòng retro vào `docs/nhat-ky/AAAA-MM-DD.md`.
- Spike có hạn tối đa 2 ngày, kết quả là một ADR hoặc một dòng trong LLD.
- Trunk-based, nhánh ngắn `feat/...`, `fix/...`, `docs/...`, squash merge qua PR; Conventional Commits; tag chỉ cho bản phát hành `vX.Y.Z`.
- Thay đổi chạm hợp đồng (API, lược đồ sự kiện, topic, envelope, hợp đồng ext_edr) cần RFC trong `docs/rfc/` và ADR trước khi viết mã. Đổi lược đồ theo expand, migrate, contract.

## 6. Chất lượng, nợ kỹ thuật, fitness check

- **PR xong khi:** `make check` và cổng CI xanh; có test cho đường bình thường và ít nhất một điểm hỏng; LLD và sơ đồ khớp mã; nợ mới vào sổ.
- **Sổ nợ** ở `docs/no-ky-thuat.md`, mã TD-xx cố định, mức Đỏ/Vàng/Xanh. Khoảng 20% mỗi chu kỳ dành cho nợ; phase không thoát khi còn nợ Đỏ. Hai mục đầu: TD-01 registry tenant là tệp YAML ở Phase 1; TD-02 `loggen` gắn tenant trong STRUCTURED-DATA (phải trả trước khi viết test cách ly tenant).
- **Fitness check** F-01 đến F-10 chạy tự động trong CI. Ba cái cốt lõi: F-03 đọc chéo tenant luôn bị từ chối, F-04 không mất dữ liệu sau Ack (kiểm toán số lượng), F-07 chất lượng phát hiện không giảm.

## 7. Bảng cổng lab

Cổng lệch khỏi mặc định để không đụng container khác trên máy (Elasticsearch của dự án khác đang giữ 9200).

| Dịch vụ | Cổng | Ghi chú |
|---|---|---|
| Ingest syslog UDP/TCP | 5514 | 514 cần quyền root |
| Ingest syslog TLS | 6514 | cổng chuẩn syslog-TLS (RFC 5425) |
| Kafka broker 1–3 | 19092, 29092, 39092 | |
| Kafka UI | 8085 | |
| ClickHouse HTTP/native | 8124 / 9001 | |
| PostgreSQL | 5433 | |
| Prometheus / Grafana | 9091 / 3001 | |
| Jaeger UI | 16687 | |
| Ingest RELP | 2514 | đề xuất trong LLD 06-4 |
| Ingest HTTPS (NDJSON, ext_edr) | 8443 | đề xuất trong LLD 06-4 |

## 8. Thư viện chính

| Việc | Thư viện |
|---|---|
| Kafka | `github.com/twmb/franz-go` |
| ClickHouse | `github.com/ClickHouse/clickhouse-go/v2` |
| PostgreSQL | `github.com/jackc/pgx/v5` |
| Log | `log/slog` |
| Cấu hình | `github.com/knadh/koanf/v2` |
| Metrics | `github.com/prometheus/client_golang` |
| Protobuf | `buf` + `google.golang.org/protobuf` |
| Test tích hợp | `github.com/testcontainers/testcontainers-go` |

## 9. Việc của Phase 0

- [x] Chốt hướng repo: sản phẩm thật, bỏ khung học 30 ngày (11/12/2026)
- [x] Sửa `CLAUDE.md`, `docs/plan.md`, `README.md` và `docs/tong-quan.md` theo hướng sản phẩm
- [x] Chuyển `docs/days/`, `docs/interview-qa.md`, `docs/go-cho-dev-ts.md`, lịch 30 ngày và tổng quan cũ vào `docs/hoc/`
- [ ] Viết ADR-0001 đến 0004 và các con số quy mô trong NFR
- [ ] Viết PRD một trang và NFR có mã
- [ ] Viết `workspace.dsl` mức L1 và L2
- [ ] Viết mô hình tenant và bảng STRIDE cho biên Internet → Ingest Gateway
- [ ] Thêm GitHub Actions chạy `make check`, golangci-lint, govulncheck, lint Markdown
- [ ] Dựng Compose lab Kafka, ClickHouse, PostgreSQL theo bảng cổng ở mục 7
- [ ] Mở sổ nợ với TD-01, TD-02 và milestone cho Phase 0 đến 8
- [x] Viết HLD, các LLD bản nháp 0.1 (gồm lược đồ sự kiện, hợp đồng ext_edr 0.1) và kế hoạch triển khai chi tiết (11/12/2026)
- [ ] Duyệt HLD và các LLD của Phase 1 (việc 0.5 trong kế hoạch triển khai)
