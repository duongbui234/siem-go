# Kế hoạch sản phẩm mini-siem

**Thay đổi 11/12/2026:** thay lịch học 30 ngày bằng kế hoạch phase của sản phẩm. Sửa theo: quyết định của ddevtk ngày 11/12/2026 (giữ repo, bỏ khung 30 ngày, đổi hướng sang sản phẩm thật) và Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end". Lịch học cũ lưu ở [`hoc/ke-hoach-30-ngay.md`](hoc/ke-hoach-30-ngay.md).

**Thay đổi 12/12/2026:** thêm [kiến trúc tổng thể](kien-truc-tong-the.md), [quy trình kỹ thuật](quy-trinh-ky-thuat.md), [quy tắc code](quy-tac-code.md), ADR-0005..0009 (Đề xuất), LLD 06-9..06-11, Phase 9 sau 1.0; HLD lên 0.2. Sửa theo: đề xuất của người viết sau bốn báo cáo nghiên cứu ngày 11/12/2026 ([`nghien-cuu/`](nghien-cuu/)), chưa chốt. Sửa ở: mục 1, 3, 4, 5, 6, 7, 8, 9. Chưa sửa theo: `CLAUDE.md` (trỏ tới quy trình kỹ thuật, quy tắc code), `README.md` và [tong-quan.md](tong-quan.md) (phạm vi collector).

**Thay đổi 12/12/2026 (2):** thêm [`GLOSSARY.md`](../GLOSSARY.md) làm nguồn thuật ngữ, [`docs/rfc/`](rfc/README.md) với RFC-0001 (draft), và việc chốt giấy phép ở mục 9. Sửa theo: [báo cáo nano](nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) và phiên thống nhất thiết kế ngày 12/12/2026.

**Thay đổi 12/12/2026 (3):** theo dõi việc bằng `.scratch/` thay milestone và issue GitHub (mục 5). Sửa theo: ddevtk chốt khi chạy `/setup-matt-pocock-skills`. Mục 5 cùng ngày: commit thẳng `main`, không PR. Nghiệm thu 0.10, 0.13 trong `07-ke-hoach-trien-khai.md` sửa theo.

**Thay đổi 12/12/2026 (4):** mục 7 đổi ClickHouse native sang 19001, Ingest HTTPS sang 8444, thêm cổng OTLP của Jaeger. Sửa theo: grill Phase 0 vòng 1 Q6, việc 0.8.

**Thay đổi 12/12/2026 (5):** Phase 0 thoát, phase hiện tại là Phase 1. Sửa theo: ticket `.scratch/phase-0/issues/16-dong-phase-0.md`.

**Thay đổi 12/12/2026 (6):** mục 7 thêm cổng quản trị 9464; mục 8 test tích hợp dùng lab Compose. Sửa theo: LLD [06-12](06-thiet-ke-chi-tiet/06-12-nen-tang-ung-dung.md), ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 13/12/2026 (7):** mục 5 thêm ba câu hỏi trước khi nhận tính năng mới; mục 6 "Việc xong khi" thêm các điểm của DoD mức commit mà bản cũ thiếu (metric và log có cấu trúc, che bí mật, comment tiếng Việt, sáu điểm khi chạm biên tin cậy, thay checklist mẫu PR đã bỏ) và trỏ DoD mức phase, phát hành. Sửa theo: Claude Doc quy trình mục 6.1, 5.5, 8; ticket `.scratch/phase-1/issues/14-doi-chieu-quy-trinh.md`.

**Thay đổi 22/12/2026 (8):** mục 3, dòng LLD: tính cả 06-12, 06-13 (đã duyệt). Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 22/12/2026 (9):** mục 7 thêm cổng REST 8086 của `alert-case`. Sửa theo: LLD 06-7 mục 3.3, ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Phase hiện tại:** Phase 1 (Lát cắt mỏng), từ 12/12/2026. Phase 0 thoát cùng ngày: bằng chứng ở ticket `.scratch/phase-0/issues/16-dong-phase-0.md`, retro ở [`nhat-ky/2026-12-12.md`](nhat-ky/2026-12-12.md).

## 1. Sản phẩm

SIEM đa tenant viết bằng Go: nhận log và sự kiện bảo mật của nhiều khách hàng, chuẩn hoá về OCSF, lưu trữ, tra cứu, phát hiện tấn công và quản lý cảnh báo, vụ việc; nhận cảnh báo từ ext_edr.

Bốn quyết định nền, sẽ thành ADR-0001 đến 0004 ở Phase 0:

| ADR | Quyết định |
|---|---|
| 0001 | Chỉ dùng ClickHouse làm kho sự kiện (bỏ Elasticsearch) |
| 0002 | Lược đồ sự kiện theo OCSF |
| 0003 | Tenant lấy từ danh tính kết nối (chứng chỉ mTLS hoặc token), không từ nội dung log |
| 0004 | Kafka (client `franz-go`) thay Redpanda; PostgreSQL làm kho điều khiển |

Năm quyết định đề xuất ở HLD 0.2, duyệt cùng HLD ở Phase 0 (việc 0.12):

| ADR | Quyết định |
|---|---|
| 0005 | Một binary `mini-siem`, chọn vai trò bằng `-target` |
| 0006 | Luật tức thời bằng bộ khớp Go đọc Kafka, bỏ MV gom luật |
| 0007 | Tầng tín hiệu và điểm rủi ro theo thực thể |
| 0008 | Nội dung (parser, luật, ánh xạ) là gói có phiên bản và chữ ký |
| 0009 | Không agent riêng ở 1.0; collector OTel quản lý bằng OpAMP sau 1.0 |

Kiến trúc tổng thể (khối, luồng, nguyên tắc, ràng buộc tuân thủ) ở [`kien-truc-tong-the.md`](kien-truc-tong-the.md), kiến trúc backend chi tiết (HLD) ở [`03-kien-truc-backend.md`](03-kien-truc-backend.md), thiết kế chi tiết từng thành phần (LLD) ở [`06-thiet-ke-chi-tiet/`](06-thiet-ke-chi-tiet/README.md), việc cụ thể theo phase ở [`07-ke-hoach-trien-khai.md`](07-ke-hoach-trien-khai.md). Bản định hướng kiến trúc enterprise (Claude Doc "mini-siem: định hướng kiến trúc enterprise") là nguồn của các quyết định còn mở ĐH#1..12.

## 2. Vòng đời

Sáu giai đoạn, mỗi chỗ chuyển có một cổng phải qua:

```text
Khám phá ─G1─► Thiết kế ─G2─► Lát cắt mỏng ─G3─► Xây tăng dần ─G4─► Cứng hoá và beta ─G5─► GA và vận hành
```

Sau GA, tính năng mới quay lại vòng xây tăng dần qua RFC và ADR, không sửa thẳng vào `main`.

## 3. Tài liệu bắt buộc

Mỗi sơ đồ là mã trong repo (Structurizr DSL cho C4 và triển khai, Mermaid cho sequence, trạng thái, luồng dữ liệu). D1–D6 là điều kiện để vào Phase 1; phần còn lại viết khi phase cần.

| # | Tài liệu | Viết khi | Đường dẫn |
|---|---|---|---|
| D1 | Tầm nhìn và PRD | Phase 0 | [`docs/01-tam-nhin-prd.md`](01-tam-nhin-prd.md) |
| D2 | Yêu cầu phi chức năng (NFR-xx có số và cách đo) | Phase 0 | [`docs/02-yeu-cau-phi-chuc-nang.md`](02-yeu-cau-phi-chuc-nang.md) (nguồn sự thật duy nhất của NFR) |
| D3 | C4 mức 1 và 2 | Phase 0 | [`docs/kien-truc/workspace.dsl`](kien-truc/workspace.dsl) (L1, L2 có từ 12/12/2026; `make docs-check` chạy `structurizr validate` và so tên container với HLD bảng 7.1) |
| KT | Kiến trúc tổng thể: khối K1–K13, luồng L1–L13, nguyên tắc NT-xx, ràng buộc CMP-xx | Phase 0 (đã có bản nháp 0.1) | [`docs/kien-truc-tong-the.md`](kien-truc-tong-the.md) |
| HLD | Kiến trúc backend: container, luồng, topic, giao diện, HA, quan sát, bảo mật | Phase 0 (đã có bản nháp 0.2) | [`docs/03-kien-truc-backend.md`](03-kien-truc-backend.md) |
| QT | Quy trình kỹ thuật (bậc tài liệu, RFC, tổ chức codebase, test, phát hành, SRE, chuỗi cung ứng) và quy tắc code | Phase 0 (đã có bản nháp 0.1) | [`docs/quy-trinh-ky-thuat.md`](quy-trinh-ky-thuat.md), [`docs/quy-tac-code.md`](quy-tac-code.md) |
| D4 | Mô hình tenant, ma trận đọc chéo | Phase 0 | [`docs/04-mo-hinh-tenant.md`](04-mo-hinh-tenant.md) |
| D5 | Mô hình mối đe doạ STRIDE (T-xx) | Phase 0, cập nhật mỗi LLD | [`docs/05-mo-hinh-de-doa.md`](05-mo-hinh-de-doa.md) (nguồn sự thật duy nhất của T-xx) |
| D6 | ADR-0001 đến 0004 (mẫu MADR 4.0, có mục Xác nhận); ADR-0005 đến 0009 quyết cùng HLD 0.2; ADR-0010 thêm khi duyệt | Phase 0 | [`docs/adr/`](adr/README.md) (0001–0010 Chấp nhận 12/12/2026) |
| D7 | Lược đồ dữ liệu (envelope Kafka, OCSF, DDL) | Phase 1 bản tối thiểu, đủ ở Phase 3 | [`docs/06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md`](06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md) (bản nháp 0.1) |
| D8 | Sequence có nhánh lỗi | Cùng LLD của luồng | trong từng LLD |
| D9 | C4 mức 3 cho Ingest Gateway, Normalizer, Detection Engine | Khi viết LLD của container đó | `docs/kien-truc/workspace.dsl` |
| D10 | Sơ đồ triển khai | Phase 1 (lab), Phase 7 (K8s) | `docs/kien-truc/workspace.dsl` |
| D11 | Hợp đồng với ext_edr | Phase 1 bản 0.2, bản 1.0 ở Phase 6 | [`docs/06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md`](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md) (bản 0.2, CEF qua syslog TLS) |
| LLD | Thiết kế chi tiết từng thành phần (06-3 đến 06-13) | Đầu phase dùng nó | [`docs/06-thiet-ke-chi-tiet/`](06-thiet-ke-chi-tiet/README.md) (bản nháp 0.1; 06-12, 06-13 đã duyệt) |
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
| 3. Chuẩn hoá và kho | Mọi nguồn vào kho đúng lớp OCSF | Parser khai báo trong gói nội dung có chữ ký, Content Service, GeoIP, ngữ cảnh tài sản, DLQ, TTL | 100% kịch bản `loggen` vào đúng `class_uid`; bản ghi parse lỗi vẫn tra được; test cách ly tenant ở kho xanh | v0.3.0 |
| 4. Truy cập và tra cứu | Analyst tra cứu đúng tenant được cấp | API Gateway, Identity & Access (MFA), kiểm toán, Event Search, console tối thiểu | Đọc chéo tenant trả rỗng hoặc 403 ở 100% ca; mọi tra cứu có kiểm toán; truy vấn 24 giờ dưới 3 giây p95 | v0.4.0 |
| 5. Phát hiện | Bắt được tấn công, ít báo sai | Detection Scheduler và Detection Matcher, Sigma → SQL, vòng đời luật, tầng tín hiệu và luật rủi ro, suppression, IoC đối chiếu lùi | Recall 100% trên bộ hồi quy `loggen`; báo sai dưới ngưỡng NFR; engine dừng 10 phút thì chạy bù đủ | v0.5.0 |
| 6. Cảnh báo, vụ việc, ext_edr | Xử lý vụ việc trọn vòng | Alert & Case Service, SLA, thông báo, hợp đồng ext_edr 1.0 | Gửi lại cùng cảnh báo 3 lần chỉ sinh 1 cảnh báo; đối chiếu `alert_id` khớp 100% | v0.6.0 |
| 7. Vận hành và beta | Sống sót khi hỏng, chạy ở môi trường thật | Helm chart, HA, sao lưu và khôi phục, tầng lạnh, runbook, 1–2 tenant beta | Mất 1 node mỗi loại vẫn nhận và tra cứu; khôi phục đạt RPO/RTO; chaos test xanh 4 tuần liên tiếp | v1.0.0-beta.N |
| 8. GA | Đưa vào vận hành được | Rà soát bảo mật độc lập, SBOM, ký image, provenance SLSA, tài liệu cài đặt, ma trận nghiệm thu | Mọi NFR có bằng chứng đo; không còn lỗi bảo mật mức Cao; sổ nợ không còn mục Đỏ | v1.0.0 |
| 9. Collector có quản lý (sau 1.0) | MSSP quản lý đội collector từ mini-siem | Bản build OTel Collector, Fleet Manager qua OpAMP, trình cài | Tắt Fleet Manager 1 giờ không mất log; cấu hình trỏ ra ngoài bị từ chối | v1.1.0 **(tạm)** |

Quy tắc cho mọi phase:

- Phase bắt đầu bằng LLD của phần đó và kết thúc bằng diễn tập lỗi ghi ở `docs/dien-tap/phase-N.md`.
- Tuần cuối mỗi phase là tuần cứng hoá: không thêm tính năng, chỉ trả nợ, sửa lỗi, viết runbook, đo lại.
- Tiêu chí thoát chưa xanh thì không sang phase sau. Nếu buộc phải sang, ghi tiêu chí chưa đạt thành mục nợ có hạn trả.

## 5. Nhịp làm việc

- Việc theo dõi bằng tệp markdown trong `.scratch/` ([docs/agents/issue-tracker.md](agents/issue-tracker.md)), không dùng GitHub Issues hay milestone: mỗi phase một thư mục `.scratch/phase-N/`, `spec.md` ghi tiêu chí thoát, mỗi việc một tệp có dòng `Status:`, `Loại:` (feat, bug, debt, docs, spike, security) và `Khu vực:` (ingest, normalize, store, search, detect, alert, iam, ops, contract-ext).
- Chu kỳ 2 tuần: đầu chu kỳ chọn issue; cuối chu kỳ demo kịch bản tấn công của `loggen` với phần mới và ghi 5 dòng retro vào `docs/nhat-ky/AAAA-MM-DD.md`.
- Spike có hạn tối đa 2 ngày, kết quả là một ADR hoặc một dòng trong LLD.
- Làm một người: commit thẳng `main`, không nhánh, không PR; push ngay sau commit xanh, CI chạy khi push; Conventional Commits; tag chỉ cho bản phát hành `vX.Y.Z`. Claude là tác giả, ddevtk là người duyệt duy nhất. Có người thứ hai thì quay lại nhánh ngắn và PR ([quy-trinh-ky-thuat.md mục 3.4](quy-trinh-ky-thuat.md#34-quyền-sở-hữu)).
- Tính năng mới chỉ vào phase khi trả lời được ba câu: phục vụ việc nào trong PRD, NFR-xx nào bị ảnh hưởng, phase nào gánh. Không trả lời được thì để ở "Sau GA".
- Thay đổi chạm hợp đồng (API, lược đồ sự kiện, topic, envelope, định dạng gói nội dung, hợp đồng ext_edr) cần RFC trong `docs/rfc/` và ADR trước khi viết mã. Đổi lược đồ theo expand, migrate, contract. Ba bậc tài liệu, trạng thái RFC và 11 tiêu chí đủ thiết kế ở [quy-trinh-ky-thuat.md mục 2](quy-trinh-ky-thuat.md#2-thiết-kế-trước-mã).

## 6. Chất lượng, nợ kỹ thuật, fitness check

- **Việc xong khi** (mức commit hoặc ticket): `make check` và cổng CI xanh; có test cho đường bình thường và ít nhất một điểm hỏng; LLD và sơ đồ khớp mã; nợ mới vào sổ; đường mới có metric và log có cấu trúc, không log bí mật hay nội dung log của tenant ở INFO; comment tiếng Việt giải thích vì sao. Chạm biên tin cậy (Ingest Gateway, API, Identity & Access, Event Search, xuất dữ liệu) thì cập nhật mô hình đe doạ và ghi trong Comments của ticket đủ sáu điểm: kiểm đầu vào ở chỗ nhận, tenant lấy từ danh tính, giới hạn kích thước và thời gian, có kiểm toán, không log bí mật, có test cho ca bị từ chối.
- **Phase xong, bản phát hành xong:** theo Claude Doc quy trình mục 8.2, 8.3 (tiêu chí thoát có link bằng chứng, diễn tập đã ghi, không nợ Đỏ, tài liệu khớp mã, tag và changelog; cổng phát hành ở [quy-trinh-ky-thuat.md mục 8](quy-trinh-ky-thuat.md#8-ci)).
- **Sổ nợ** ở `docs/no-ky-thuat.md`, mã TD-xx cố định, mức Đỏ/Vàng/Xanh. Khoảng 20% mỗi chu kỳ dành cho nợ; phase không thoát khi còn nợ Đỏ. Hai mục đầu: TD-01 registry tenant là tệp YAML ở Phase 1; TD-02 `loggen` gắn tenant trong STRUCTURED-DATA (phải trả trước khi viết test cách ly tenant).
- **Fitness check** F-01 đến F-12 chạy tự động trong CI (danh sách ở [07 mục 17](07-ke-hoach-trien-khai.md#17-fitness-check-theo-phase)). Ba cái cốt lõi: F-03 đọc chéo tenant luôn bị từ chối, F-04 không mất dữ liệu sau Ack (kiểm toán số lượng), F-07 chất lượng phát hiện không giảm.

## 7. Bảng cổng lab

Cổng lệch khỏi mặc định để không đụng container khác trên máy (Elasticsearch của dự án khác giữ 9200, flashsale giữ 5432, 9000, 9001, 9090, ext-lab giữ 8443). Mọi cổng lab chỉ nghe trên 127.0.0.1. `make lab-up` dựng các dịch vụ hạ tầng trong bảng (`deploy/lab/compose.yaml`) và `scripts/lab-check.sh` kiểm từng cổng; cổng Ingest dùng từ Phase 1.

| Dịch vụ | Cổng | Ghi chú |
|---|---|---|
| Ingest syslog UDP/TCP | 5514 | 514 cần quyền root |
| Ingest syslog TLS | 6514 | cổng chuẩn syslog-TLS (RFC 5425); ext_edr gửi CEF vào đây (06-2) |
| Kafka broker 1–3 | 19092, 29092, 39092 | |
| Kafka UI | 8085 | chưa có trong lab; thêm khi cần |
| ClickHouse HTTP/native | 8124 / 19001 | 9001 do MinIO của flashsale giữ |
| PostgreSQL | 5433 | |
| Prometheus / Grafana | 9091 / 3001 | |
| Jaeger UI | 16687 | |
| Cổng quản trị của `mini-siem` (`/healthz`, `/readyz`, `/metrics`) | 9464 | chạy trên máy; trong Compose mỗi container dùng 9464 nội bộ |
| Jaeger OTLP gRPC / HTTP | 14317 / 14318 | nơi các target mini-siem gửi trace trong lab |
| REST của `alert-case` (`GET /v1/alerts`) | 8086 | HTTP không TLS, có từ Phase 1 (LLD 06-7 mục 3.3); 8080 nhiều dự án khác dùng |
| Ingest RELP | 2514 | đề xuất trong LLD 06-4 |
| Ingest HTTPS (NDJSON, OTLP/HTTP) | 8444 | đề xuất trong LLD 06-4, 06-11; 8443 do ext-lab giữ |

## 8. Thư viện chính

| Việc | Thư viện |
|---|---|
| Ngôn ngữ | Go 1.27 ([quy-tac-code.md mục 1](quy-tac-code.md#1-phiên-bản-go-và-toolchain)) |
| Kafka | `github.com/twmb/franz-go` |
| ClickHouse | `github.com/ClickHouse/clickhouse-go/v2` |
| PostgreSQL | `github.com/jackc/pgx/v5` |
| Log | `log/slog` |
| Cấu hình | `github.com/knadh/koanf/v2` |
| Metrics | `github.com/prometheus/client_golang` |
| Protobuf | `buf` + `google.golang.org/protobuf` |
| Test tích hợp | Lab Compose qua `internal/platform/testkit` (không dùng testcontainers, ddevtk chốt 12/12/2026) |
| So sánh trong test | `github.com/google/go-cmp/cmp` (không dùng thư viện assert) |
| Collector (cấu hình mẫu từ Phase 2) | OpenTelemetry Collector; `github.com/open-telemetry/opamp-go` cho Fleet Manager ở Phase 9 |

## 9. Việc của Phase 0

- [x] Chốt hướng repo: sản phẩm thật, bỏ khung học 30 ngày (11/12/2026)
- [x] Sửa `CLAUDE.md`, `docs/plan.md`, `README.md` và `docs/tong-quan.md` theo hướng sản phẩm
- [x] Chuyển `docs/days/`, `docs/interview-qa.md`, `docs/go-cho-dev-ts.md`, lịch 30 ngày và tổng quan cũ vào `docs/hoc/`
- [x] Viết ADR-0001 đến 0004 và các con số quy mô trong NFR (12/12/2026)
- [x] Viết PRD một trang và NFR có mã (12/12/2026, ddevtk duyệt)
- [x] Viết `workspace.dsl` mức L1 và L2 (12/12/2026)
- [x] Viết mô hình tenant và bảng STRIDE cho biên Internet → Ingest Gateway (12/12/2026, ddevtk duyệt)
- [x] Thêm GitHub Actions chạy `make check`, golangci-lint, govulncheck, lint Markdown
- [x] Dựng Compose lab Kafka, ClickHouse, PostgreSQL theo bảng cổng ở mục 7
- [x] Mở sổ nợ với TD-01, TD-02, TD-10 và theo dõi việc Phase 0 trong `.scratch/phase-0/` (12/12/2026)
- [x] Viết HLD, các LLD bản nháp 0.1 (gồm lược đồ sự kiện, hợp đồng ext_edr 0.1) và kế hoạch triển khai chi tiết (11/12/2026)
- [x] Duyệt HLD và các LLD của Phase 1 (việc 0.5 trong kế hoạch triển khai): HLD 0.2 Đã duyệt, phần Phase 1 của 06-1, 06-4, 06-5, 06-6, 06-7 đã duyệt (12/12/2026)
- [x] Viết kiến trúc tổng thể, HLD 0.2, LLD 06-9..06-11, 06-2 bản 0.2, quy trình kỹ thuật, quy tắc code, ADR-0001..0009 bản Đề xuất (12/12/2026)
- [x] Duyệt ADR-0005..0009, quy trình kỹ thuật và quy tắc code (việc 0.12, 0.13). Quy trình kỹ thuật và quy tắc code đã duyệt 12/12/2026; ADR-0005..0009 Chấp nhận 12/12/2026, thêm ADR-0010
- [x] Nâng Go 1.27 (việc 0.11)
- [x] Áp HLD 0.2 vào các LLD của Phase 1 (việc 0.14), 12/12/2026
- [x] Mở hồ sơ câu hỏi pháp lý CMP-04, CMP-06 (việc 0.15): [`docs/phap-ly/cau-hoi-luat-su.md`](phap-ly/cau-hoi-luat-su.md), ddevtk phụ trách, hạn trước Phase 7 (12/12/2026)
- [x] Chốt giấy phép của mini-siem (`LICENSE`) trước khi tham khảo thêm mã của dự án khác; nano là AGPL-3.0, mới chỉ lấy ý tưởng. `LICENSE` độc quyền tạm "All rights reserved" (12/12/2026); giấy phép cuối chờ luật sư (câu hỏi 15)
- [x] Áp nhóm khuyến nghị Phase 0 từ báo cáo nano vào 06-1, 06-3, 06-4, 06-5, 06-6, 06-8, 06-9, ADR-0003, 0006, 0008, HLD; viết RFC-0001 (12/12/2026)
