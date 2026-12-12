# 07. Kế hoạch triển khai backend mini-siem

**Phạm vi:** việc cụ thể từ Phase 0 tới bản 1.0, đánh số theo phase (1.1, 1.2…), mỗi việc có bàn giao, phụ thuộc, tiêu chí nghiệm thu đo được và test.

**Trạng thái:** Bản nháp 0.2. Thời lượng là **đề xuất** cho đội 2 người backend, thêm 1 người frontend bán thời gian từ Phase 4; ước lại sau Phase 1 bằng tốc độ thật.

**Thay đổi 11/12/2026:** bản đầu, viết cùng [HLD 03](03-kien-truc-backend.md) và [LLD 06](06-thiet-ke-chi-tiet/README.md). Phase và tiêu chí thoát giữ nguyên như [plan.md mục 4](plan.md#4-kế-hoạch-phase); tài liệu này chia chúng thành việc.

**Thay đổi 12/12/2026 (bản 0.2):** theo [HLD 0.2](03-kien-truc-backend.md), [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md), [quy-tac-code.md](quy-tac-code.md) và ADR-0005..0009 (đều là đề xuất, chưa chốt). Số việc cũ giữ nguyên; việc mới lấy số kế tiếp trong phase và đặt trước tuần cứng hoá.
(1) Phase 0 thêm 0.11 (Go 1.27), 0.12 (duyệt ADR-0005..0009), 0.13 (khung quy trình trong repo), 0.14 (áp HLD 0.2 vào LLD của Phase 1), 0.15 (mốc pháp lý CMP-04); 0.6 gửi 06-2 bản 0.2; 0.7 theo quy-tac-code.md mục 12.
(2) Phase 1: 1.2 thêm `internal/app`, `internal/tenant`, kiểu che giá trị nhạy cảm; 1.3 sinh mã vào `gen/`; 1.7 công bố watermark; 1.8 dùng watermark và `Emitter`; thêm 1.13 (test T-17).
(3) Phase 2: 2.4 thêm OTLP/HTTP; 2.10 đổi đánh giá Vector thành kiểm cấu hình mẫu OTel Collector, Fluent Bit (ADR-0009); thêm 2.13 (đối soát và canary).
(4) Phase 3: 3.1 đổi thành parser khai báo trong gói nội dung; 3.3 thêm ngữ cảnh tài sản có khoảng hiệu lực; 3.6 thêm đo text index và `async_insert` (VM-10, VM-11); 3.9 đổi sang ghi bảng local với `insert_quorum`; thêm 3.12 (Content Service), 3.13 (ghim OCSF, VM-13).
(5) Phase 5: 5.0 thêm 06-10; 5.1 lấy luật từ gói nội dung; 5.5 đổi MV thành Detection Matcher (ADR-0006); 5.7 thêm suppression và giới hạn cảnh báo; 5.9 đổi `safety_lag` thành biên watermark; thêm 5.11 (tầng tín hiệu, luật rủi ro), 5.12 (sức khoẻ luật).
(6) Phase 6: 6.0, 6.4–6.6 theo hợp đồng ext_edr 0.2 (CEF qua syslog TLS, đối soát phía mini-siem); KT-10 đổi cách đếm.
(7) Phase 8: 8.2, 8.6 theo quy-trinh-ky-thuat.md mục 5, 7. Thêm mục 20: Phase 9 (collector có quản lý, sau 1.0).
(8) Mục 4, 14–19: thêm luồng 8.12–8.14, TD-09, TD-10, KT-13..KT-16, F-11, F-12; F-10 kiểm theo danh sách target.
[plan.md](plan.md) mục 4 và 9 sửa cùng ngày.

**Thay đổi 12/12/2026 (2):** làm một người nên commit thẳng `main`, không PR; theo dõi việc bằng `.scratch/phase-N/` thay milestone GitHub. Sửa nghiệm thu 0.7, 0.10, 0.13; 0.13 không còn chờ 0.12. Sửa theo: grill Phase 0 vòng 2 Q1, vòng 3 Q1, Q2 và bước tách ticket (12/12/2026); ticket ở `.scratch/phase-0/issues/`.

**Thay đổi 12/12/2026 (3):** việc 1.9 nghiệm thu theo `signal_id` (06-7 mục 3): bản phát lại không tăng `hit_count`. Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 13/12/2026 (5):** mục 1, 6 (việc 1.4), 16, 18 bỏ PR, nhãn issue và testcontainers còn sót ("CI mỗi PR" thành "CI mỗi lần push"): mỗi commit thẳng `main` chạm một khu vực, test medium chạy trên lab Compose qua `testkit`, mọi kích cỡ chạy mỗi lần push (quy-trinh-ky-thuat.md mục 3.4, 4.1, 8). Sửa theo: ticket `.scratch/phase-1/issues/14-doi-chieu-quy-trinh.md`.

**Thay đổi 12/12/2026 (4):** Phase 1 tách thành ticket ở `.scratch/phase-1/` (spec và 14 ticket). Việc 1.6 thêm migration PostgreSQL và cấu hình máy chủ ClickHouse; 1.7 ghi `events_raw_local`; thêm 1.14 (đối chiếu quy trình, dời từ Phase 0). Sửa theo: `.scratch/phase-1/spec.md`.

---

## 1. Cách đọc và dùng

- **Mã việc** `P.n` (ví dụ 2.4) là mã cố định: ticket trong `.scratch/phase-N/issues/` ghi mã này, commit nhắc mã trong thân. Việc thêm sau lấy số tiếp theo, không đánh lại số.
- **Cột "Nghiệm thu"** là điều kiện để đóng ticket; phải đo được bằng test, metric hoặc tài liệu đã duyệt.
- **LLD trước mã:** mỗi phase bắt đầu bằng việc duyệt LLD liên quan (việc `P.0`). Không commit mã của phần chưa có LLD đã duyệt.
- **Tuần cuối mỗi phase** là tuần cứng hoá: không thêm tính năng, chỉ sửa lỗi, trả nợ, chạy diễn tập và ghi `docs/dien-tap/phase-N.md`.
- **Khoảng 20%** mỗi chu kỳ 2 tuần dành cho nợ (sổ ở `docs/no-ky-thuat.md`, mục 15).
- Mã ở cột Phụ thuộc: `1.4` là việc khác; `ĐH#n`, `VM-n` là quyết định còn mở (HLD mục 19).

## 2. Kịch bản xuyên suốt

Mọi phase demo cùng một câu chuyện, mỗi phase thêm một đoạn. Kịch bản là dữ liệu cố định của `loggen` (seed 42) và là bộ case chạy lại ở mục 16.

| Đoạn | Chuyện | Có từ phase |
|---|---|---|
| A | `acme/web01` bị dò mật khẩu SSH từ `45.9.1.2` qua syslog TLS; SOC nhận đúng một cảnh báo | 1 |
| B | Cùng lúc `globex` gửi lũ log gấp 5 lần hạn mức; `acme` không bị chậm | 2 |
| C | Firewall CEF của `globex` ghi quét cổng; một số dòng hỏng vẫn tra cứu được | 3 |
| D | Analyst chỉ có quyền `acme` tra "45.9.1.2 còn làm gì?" và không thấy gì của `globex`; câu tra có kiểm toán | 4 |
| E | Luật Sigma PowerShell mã hoá bật ở chế độ Chạy thử rồi Bật; IP `45.9.1.2` vào danh sách IoC, đối chiếu lùi tìm ra sự kiện 3 ngày trước | 5 |
| F | ext_edr gửi cảnh báo trên `ws-023` của `acme`; gộp cùng vụ việc với cảnh báo PowerShell; trưởng ca nhận email | 6 |
| G | Mất một broker Kafka, một replica ClickHouse, primary PostgreSQL trong giờ cao điểm; không mất cảnh báo | 7 |

## 3. Tổng quan phase

| Phase | Tên | Bản | Thời lượng **(đề xuất)** | LLD phải duyệt đầu phase | Tiêu chí thoát (từ plan.md) |
|---|---|---|---|---|---|
| 0 | Nền | | 2 tuần | HLD 03; 06-1 (sshd), 06-4 (TLS + YAML), 06-5 (sshd, Sink), 06-6 mục 3–4, 06-7 mục 3 | ADR-0001..0004 Accepted; NFR có số; CI xanh trên `main`; Compose lab lên trên máy sạch < 5 phút |
| 1 | Lát cắt mỏng | v0.1.0 | 4 tuần | như trên | Đoạn A: đúng 1 cảnh báo; số Ack = số dòng trong kho; E2E trong CI < 10 phút |
| 2 | Nhận log đầy đủ | v0.2.0 | 4 tuần | 06-4 đầy đủ, 06-8 mục 4.3 | 50k EPS 30 phút, p99 tới Kafka < 1 s; kill gateway không mất sau Ack; tenant ồn làm tenant khác giảm < 5% |
| 3 | Chuẩn hoá và kho | v0.3.0 | 4 tuần | 06-1 đầy đủ, 06-5 mục 2–3 | 100% kịch bản `loggen` đúng `class_uid`; parse lỗi tra cứu được; test cách ly ở kho xanh |
| 4 | Truy cập và tra cứu | v0.4.0 | 5 tuần | 06-3, 06-8 | Đọc chéo tenant 100% rỗng hoặc 403; mọi tra cứu có kiểm toán; 24 giờ < 3 s p95 |
| 5 | Phát hiện | v0.5.0 | 5 tuần | 06-6 đầy đủ | Recall 100% trên kịch bản hồi quy; báo sai dưới NFR; engine dừng 10 phút bắt kịp |
| 6 | Cảnh báo, vụ việc, ext_edr | v0.6.0 | 4 tuần | 06-7, 06-2 bản 1.0 | Cùng cảnh báo 3 lần → 1; đối chiếu cảnh báo ext_edr (`externalId` ↔ `alert_id`) khớp 100% theo bộ lọc của Alert sink |
| 7 | Vận hành và beta | v1.0.0-beta.N | 5 tuần | 06-5 mục 4, tài liệu triển khai D10 | Mất 1 node mỗi loại không mất dữ liệu; đạt RPO/RTO; chaos xanh 4 tuần; 1–2 tenant beta |
| 8 | Phát hành 1.0 | v1.0.0 | 3 tuần | | Mọi NFR có bằng chứng; không lỗi bảo mật mức Cao; không nợ Đỏ |
| 9 | Collector có quản lý (sau 1.0) | v1.1.0 **(tạm)** | 6 tuần **(tạm)** | 06-11 phần B | Mục 20 |

Tổng **(đề xuất)** tới 1.0: 36 tuần, chưa tính các việc mới của bản 0.2 (ước lại sau Phase 1, mục 19 việc mở 6).

```mermaid
gantt
    title Lộ trình đề xuất, ước lại sau Phase 1
    dateFormat YYYY-MM-DD
    axisFormat %d/%m
    section Nền
    Phase 0 nền                 :p0, 2026-12-14, 2w
    Phase 1 lát cắt mỏng        :p1, after p0, 4w
    section Dữ liệu
    Phase 2 nhận log            :p2, after p1, 4w
    Phase 3 chuẩn hoá và kho    :p3, after p2, 4w
    section Người dùng
    Phase 4 truy cập và tra cứu :p4, after p3, 5w
    Phase 5 phát hiện           :p5, after p4, 5w
    Phase 6 vụ việc và ext_edr  :p6, after p5, 4w
    section Sản phẩm
    Phase 7 vận hành và beta    :p7, after p6, 5w
    Phase 8 phát hành 1.0       :p8, after p7, 3w
```

Phase 4 và 5 có thể chạy song song một phần nếu đội có 3 người backend: 5.1–5.3 chỉ cần kho (Phase 3), không cần IAM.

## 4. Luồng HLD → việc

| Luồng HLD | Việc |
|---|---|
| 8.1 Nhận log | 1.4, 2.4, 2.5, 2.6 |
| 8.2 Chuẩn hoá | 1.5, 3.1, 3.2, 3.3 |
| 8.3 Ghi kho | 1.6, 1.7, 3.5, 3.6 |
| 8.4 Phát hiện | 1.8, 5.1–5.5, 5.8 |
| 8.5 Cảnh báo và vụ việc | 1.9, 6.1–6.3 |
| 8.6 Tra cứu | 4.6, 4.7 |
| 8.7 Đăng nhập và kiểm toán | 2.2, 4.2–4.4, 4.8 |
| 8.8 Tenant và nguồn | 2.1, 2.3, 2.7 |
| 8.9 ext_edr | 0.6, 6.4, 6.5 |
| 8.10 IoC | 5.6 |
| 8.11 Lưu trữ dài hạn | 7.4 |
| 8.12 Nội dung | 3.1, 3.12, 5.1 |
| 8.13 Đối soát và canary | 2.13 |
| 8.14 Collector | 2.10, Phase 9 (mục 20) |

## 5. Phase 0: Nền (2 tuần)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 0.1 | ADR-0001..0004 trong `docs/adr/` (ClickHouse, OCSF, tenant từ danh tính, Kafka + PostgreSQL) | | 4 ADR ở trạng thái Accepted, có người duyệt và ngày | |
| 0.2 | PRD một trang (D1) và NFR (D2), nhận NFR-01..18 từ HLD mục 2 | ĐH#7 | Mỗi NFR có con số và cách đo | |
| 0.3 | `docs/kien-truc/workspace.dsl` mức L1, L2 khớp HLD mục 6–7 (D3) | 0.1 | `structurizr validate` chạy trong CI (F-10) | CI |
| 0.4 | Mô hình tenant (D4) và STRIDE biên Internet → Ingest Gateway (D5 phần 1), nhận T-01..T-12 | 0.1 | Mỗi T-xx có biện pháp và nơi kiểm | |
| 0.5 | Duyệt HLD 03 và các LLD của Phase 1 (bảng mục 3) | | Trạng thái "Đã duyệt" ghi người duyệt | |
| 0.6 | Gửi 06-2 bản 0.2 (CEF qua syslog TLS) cho người phụ trách ext_edr, ghi phản hồi | | Có biên bản phản hồi về khoá CEF (06-2 mục 3.2) và việc mở 5 của 06-2 | |
| 0.7 | CI GitHub Actions theo [quy-trinh-ky-thuat.md mục 8](quy-trinh-ky-thuat.md#8-ci): `make check`, golangci-lint với cấu hình ở [quy-tac-code.md mục 12](quy-tac-code.md#12-linter) (F-01), govulncheck (F-09), gitleaks, zizmor, actionlint, markdownlint, kiểm sơ đồ Mermaid dựng được, kiểm toolchain còn hỗ trợ | 0.11 | Một lần push lên `main` chạy đủ các bước trong < 5 phút, xanh; action pin theo SHA; mỗi cổng có bằng chứng phá cố ý làm `make check` đỏ | CI |
| 0.8 | Compose lab: Kafka 3 broker KRaft, ClickHouse, PostgreSQL, Prometheus, Grafana, Jaeger theo bảng cổng; `make lab-up`, `make lab-down`, `make lab-certs` (CA lab và chứng chỉ nguồn mẫu) | | `make lab-up` từ máy sạch < 5 phút, mọi dịch vụ healthy | Script kiểm healthy |
| 0.9 | Spike 2 ngày: nạp 10 triệu dòng `loggen` vào ClickHouse bằng DDL 06-1, đo nén và 3 truy vấn mẫu | 0.8 | Một dòng kết quả trong 06-1 và VM-1 | |
| 0.10 | Mở sổ nợ (TD-01, TD-02, TD-10); thư mục `.scratch/phase-0/` có `spec.md` (tiêu chí thoát) và một tệp mỗi việc; quy ước commit thẳng `main` ghi ở CLAUDE.md, `plan.md`, quy trình kỹ thuật | | `docs/no-ky-thuat.md` có trong `main`; mỗi việc Phase 0 có tệp kèm `Status:`; không còn tài liệu quy trình nào đòi PR | |
| 0.11 | Nâng Go 1.27: `go.mod`, `tools/go.mod`, image build trong Dockerfile cùng `toolchain go1.27.x`; job `toolchain-check` | | `go version` trong CI là 1.27.x; CI đỏ khi ba chỗ lệch nhau | CI |
| 0.12 | Duyệt ADR-0005..0009 cùng HLD 0.2: Chấp nhận, Từ chối hoặc sửa | 0.5 | Mỗi ADR có trạng thái cuối và người duyệt | |
| 0.13 | Khung quy trình trong repo: duyệt `quy-trinh-ky-thuat.md`, `quy-tac-code.md`; khuôn LLD và RFC (`docs/mau/`) mở đầu bằng 11 tiêu chí; `SECURITY.md` trỏ tới báo lỗ hổng riêng tư của GitHub; `docs/rfc/README.md`, `docs/adr/README.md` trỏ tới khuôn. Không CODEOWNERS, không mẫu PR | | Các tệp có trong `main`; hai tài liệu quy trình ghi trạng thái duyệt | |
| 0.14 | Áp HLD 0.2 vào các LLD của Phase 1: 06-1 mục 3.1, 4, 6; 06-5 mục 3; 06-6 mục 3–4; 06-7 mục 3 (theo dòng "Thay đổi 12/12/2026" của từng LLD) | 0.12 | Không LLD nào của Phase 1 còn dòng "chưa sửa theo" cho phần Phase 1 dùng | |
| 0.15 | Mốc pháp lý CMP-04 (giấy phép sản phẩm, dịch vụ giám sát an ninh mạng) và CMP-06 (DPIA): danh sách câu hỏi cho luật sư, hạn có câu trả lời | | Có người phụ trách và hạn trước Phase 7 | |

**Diễn tập cuối phase:** không có (chưa có mã sản phẩm). Retro vào `docs/nhat-ky/`.

**Nợ dự kiến phát sinh:** TD-10 có sẵn, trả ở 0.11 (mục 15).

## 6. Phase 1: Lát cắt mỏng (4 tuần, v0.1.0)

Mục tiêu: một dòng log đi hết đường từ `loggen` tới cảnh báo đọc được qua API, trên hạ tầng một node.

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 1.1 | `loggen` gửi syslog TLS có chứng chỉ client, octet-counting; cờ `-tls-cert`, `-tls-key`, `-tls-ca`, `-addr` | 0.8 | Gửi được tới `openssl s_server` và tới gateway; ground truth không đổi | Unit, tích hợp với máy chủ TLS giả |
| 1.2 | `internal/app` (đăng ký target, `-target=all`, ADR-0005), `internal/tenant`, `internal/platform`: cấu hình (koanf), log (slog, kiểu che `RawLine`, `Secret`), metric, `/healthz` `/readyz`, `kafkax`, `pgx`, `ids` | 0.7 | `TestEventIDFixtures` khớp 06-1 mục 3; mọi target chạy qua cùng binary `mini-siem`; chạy một target chỉ mở cổng của target đó | Unit |
| 1.3 | `api/proto` cho `ingest`, `event`, `alert`, `signal`, `dlq`; `buf lint`, `buf breaking` trong CI (F-08 phần protobuf) | 0.5 | Sinh mã Go vào `gen/`, CI kiểm sinh lại không có diff; CI đỏ khi đổi số trường | CI |
| 1.4 | Ingest Gateway: listener TLS + mTLS, framing octet-counting và LF, Registry YAML (TD-01), envelope, publisher `acks=all`; đếm Ack theo (tenant, giờ) | 1.2, 1.3 | Chứng chỉ lạ bị từ chối; Kafka dừng → gateway ngừng đọc socket, `/readyz` lỗi sau 30 s | Unit framing (có fuzz), tích hợp với Kafka của lab Compose (`testkit`) |
| 1.5 | Normalizer: vòng đọc theo partition, theo dõi offset, parser `syslog3164`, `syslog5424`, `sshd`, map Authentication, Base Event khi lỗi, tính thời gian lưu | 1.3 | Golden test cho 20 dòng sshd mẫu; bản ghi hỏng thành Base Event | Golden, tích hợp |
| 1.6 | Migration ClickHouse (06-1 mục 6.1, 6.2, 6.4 bản một node), migration PostgreSQL (schema `detection`, `alertcase`, role theo ADR-0010) và gói `internal/storage/chquery` bắt buộc tham số tenant; depguard bật F-01, F-02 | 0.9 | Gói khác import `clickhouse-go` làm CI đỏ; mọi hàm đọc của `chquery` không gọi được khi thiếu tenant | Unit, CI |
| 1.7 | Event Sink: gom lô, INSERT `events_raw_local` với settings profile `siem_sink` (một node: `insert_quorum=1`), commit sau khi ghi, chia đôi lô hỏng, DLQ, công bố watermark lên `sink.watermark` | 1.6 | Ca bắt buộc 06-5 mục 3.2 (lô 2 hỏng giữa lô 1 và 3) xanh; watermark không vượt mốc bắt đầu của INSERT đang chạy | Tích hợp ClickHouse thật, `synctest` cho watermark |
| 1.8 | Detection Scheduler tối thiểu: `detection.schedule`, thuê có hạn, cửa sổ theo watermark, luật SSH brute force viết tay bằng SQL (TD-05), checkpoint; đường ra qua `Emitter` (06-10 mục 9) produce `signals` và `alert` | 1.6, 1.7 | Kill worker giữa produce và lưu checkpoint → không thiếu, không thừa cảnh báo sau bỏ trùng; Event Sink dừng thì luật chờ, không bỏ sót | Tích hợp |
| 1.9 | Alert & Case tối thiểu: đọc `alert`, upsert `alertcase.alerts`, `GET /v1/alerts` bằng token tĩnh (TD-04) | 1.3 | Cùng `alert_id` với 3 `signal_id` khác nhau → 1 dòng, `hit_count=3`; cùng `signal_id` 3 lần → `hit_count=1` (06-7 mục 3) | Unit, tích hợp PostgreSQL |
| 1.10 | E2E trong CI: Compose một node (TD-03), `loggen` kịch bản `ssh-bruteforce` seed 42 → đúng 1 cảnh báo; kiểm toán số lượng F-04: số Ack = số dòng trong `events` sau bỏ trùng | 1.1–1.9 | Chạy < 10 phút trong CI, xanh 10 lần liên tiếp | E2E |
| 1.11 | Dashboard Grafana v0: EPS, lag theo group, parse lỗi, cảnh báo, độ trễ Ack | 1.4–1.9 | Dashboard nằm trong repo, nạp tự động vào lab | Kiểm thủ công trong demo |
| 1.13 | Test T-17 (`test/integration/logleak_test.go`, quy-tac-code.md mục 4) | 1.10 | Chuỗi đánh dấu trong bản ghi không xuất hiện trong log, metric, span (F-11) | E2E |
| 1.12 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-1.md` có kết quả 3 ca dưới | Diễn tập |
| 1.14 | Đối chiếu quy-trinh-ky-thuat.md với Claude Doc "Quy trình xây dựng sản phẩm end to end" (việc mở 6 của tài liệu đó) | | Chỗ lệch đã sửa hoặc ghi lại cho ddevtk quyết | |

**Diễn tập Phase 1:** (a) kill Normalizer giữa lô; (b) kill Event Sink sau INSERT trước commit; (c) ClickHouse dừng 5 phút khi `loggen` đang gửi. Cả ba: F-04 khớp, đúng 1 cảnh báo.

**Nợ dự kiến phát sinh:** TD-03, TD-04, TD-05 (mục 15).

## 7. Phase 2: Nhận log đầy đủ (4 tuần, v0.2.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 2.0 | Duyệt 06-4 đầy đủ, 06-8 mục 4.3 (thư viện kiểm toán) | | Đã duyệt | |
| 2.1 | Registry PostgreSQL: schema `registry`, gRPC `ResolveIdentity`, `GetSourceConfig`, `WatchSources`, REST tenant và nguồn (xác thực tạm bằng token quản trị, TD-06); trả TD-01 | 2.0 | Gateway và Normalizer chạy với Registry thật; YAML bị xoá | Tích hợp, test hợp đồng gRPC |
| 2.2 | Thư viện kiểm toán `internal/platform/audit` và schema `audit` | 2.0 | Registry ghi kiểm toán trong cùng giao dịch; test giao dịch lỗi → không có dòng kiểm toán | Unit, tích hợp |
| 2.3 | Thông tin xác thực nguồn: cấp chứng chỉ qua dịch vụ ký (VM 06-4 mục 9.4), token ingest, thu hồi đẩy qua `WatchSources` | 2.1 | Thu hồi → kết nối đóng trong ≤ 5 s | Tích hợp |
| 2.4 | Kênh UDP, TCP, RELP (có Ack), HTTP `/v1/ingest/events` và `/v1/ingest/seq` với `Idempotency-Key`, OTLP/HTTP logs `/v1/logs` (06-11 mục 2.1; chốt VM-15) | 2.1 | Gửi lại lô HTTP cùng khoá → cùng `event_id`; RELP không Ack khi Kafka chậm; exporter `otlphttp` của OTel Collector nhận `200` chỉ sau khi Kafka xác nhận | Unit, tích hợp, fuzz framing và OTLP |
| 2.5 | Hạn mức và hàng đợi theo tenant, backpressure theo kênh | 2.4 | NFR-08: `globex` gấp 5 hạn mức, `acme` giảm < 5% | Test tải noisy neighbour |
| 2.6 | Nhiều gateway sau LB (Compose: HAProxy chế độ TCP), dừng an toàn SIGTERM | 2.4 | Rolling restart 3 gateway khi đang gửi RELP: không mất bản đã Ack | Diễn tập |
| 2.7 | Nhịp tim nguồn, `source_health`, cảnh báo nguồn im lặng qua outbox | 2.1 | Dừng một nguồn → `SourceSilent` sau đúng `expected_interval_seconds` ± 1 phút | Tích hợp |
| 2.8 | Trả TD-02: `loggen` không cần thẻ tenant; test tenant từ danh tính (T-01) | 2.4 | Chứng chỉ `acme` gửi `tenant="globex"` → sự kiện thuộc `acme`, `tenant_mismatch` tăng | E2E (KT-02) |
| 2.9 | Bộ đo tải: `loggen` 50k EPS trong 30 phút, báo cáo NFR-01, NFR-02 (F-06) | 2.5 | Báo cáo trong `docs/do-tai/phase-2.md`; p99 Ack < 1 s | Test tải |
| 2.10 | Cấu hình mẫu OTel Collector (Linux, Windows) và Fluent Bit trong `deploy/collector/`, chạy bộ ca 06-11 mục 2.3 (VM-6); thay đánh giá Vector của bản 0.1 (ADR-0009) | 2.4 | Bốn ca 06-11 mục 2.3 xanh, `missing = 0`; job hằng đêm trong CI | Tích hợp, chaos |
| 2.11 | Quyết định VM-2 (nguồn rất nóng) | 2.9 | Một dòng trong 06-4 | Test tải nguồn 20k EPS |
| 2.13 | Đối soát và canary (HLD mục 8.13): Gateway, Normalizer, Sink ghi `audit.counts`; bảng `pipeline_counts`; Platform Monitor tính `missing`, gửi canary mỗi giây vào tenant `platform` | 2.4 | `missing = 0` sau ân hạn 15 phút trên tải 2.9; tắt Sink 10 phút → `missing > 0` được báo rồi về 0 sau khi Sink chạy lại (F-12) | Tích hợp, E2E |
| 2.12 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-2.md` | |

**Diễn tập Phase 2:** kill -9 một gateway giữa lúc 50k EPS (RELP và HTTP không mất sau Ack, F-04); một broker Kafka dừng; Registry dừng 10 phút (kết nối cũ chạy tiếp, nguồn mới bị từ chối).

## 8. Phase 3: Chuẩn hoá và kho (4 tuần, v0.3.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 3.0 | Duyệt 06-1 đầy đủ, 06-5 mục 2–3 | | Đã duyệt | |
| 3.1 | RFC ngữ pháp parser khai báo (06-9 việc mở 1); bước Go `syslog`, `cef`, `leef`, `json`, `kv`, `regex`…; parser `sshd` (trả TD-09), `nginx`, `sysmon`, `ext-edr-cef` viết dạng khai báo trong `content/` | 3.0 | Golden test mỗi parser chạy qua `siemctl content test`; benchmark trong CI, chậm > 10% thì đỏ (F-05) | Golden, benchmark, fuzz |
| 3.2 | Mapping OCSF cho Network Activity, HTTP Activity, Process Activity, DNS Activity theo 06-1 mục 5 | 3.1 | 100% kịch bản `loggen` ra đúng `class_uid` | E2E |
| 3.3 | Làm giàu GeoIP (giấy phép đã chốt) và ngữ cảnh tài sản theo tenant có khoảng hiệu lực (HLD mục 8.8 bước 6), gắn `siem.asset.criticality` theo thời gian sự kiện | 3.1 | Sự kiện có `src_country`; nạp lại tệp hỏng giữ bảng cũ; sự kiện trước `valid_from` không nhận ngữ cảnh mới | Unit, tích hợp |
| 3.4 | DLQ cho hai topic, `siemctl dlq list`, `siemctl dlq replay` | 1.7 | Phát lại DLQ sau khi sửa parser ra sự kiện đúng, không trùng | Tích hợp |
| 3.5 | Thời gian lưu: gói lưu trữ, TTL, volume lạnh | 2.1 | Dòng hết hạn bị xoá cả part; chuyển sang `cold` đúng ngày | Tích hợp có đồng hồ giả lập |
| 3.6 | VM-1: chọn bản ClickHouse LTS, đo nén, chốt `ORDER BY` bằng bộ 10 truy vấn mẫu, cập nhật HLD mục 13.2; VM-10 (`async_insert`) và VM-11 (chi phí text index ở 100k EPS) | 0.9 | Bảng số đo và `EXPLAIN indexes = 1` trong 06-1; thông lượng INSERT có và không có `idx_raw` | Test tải |
| 3.7 | VM-5 (row policy) và VM-7 (dedup token qua MV) | 3.6 | Kết luận trong 06-1; nếu row policy không chạy như thiết kế thì có phương án thay | Tích hợp |
| 3.8 | Test cách ly ở kho (F-03 phần kho): `siem_search` và `siem_detect` không đọc được tenant khác dù SQL thiếu điều kiện | 3.7 | Bộ test chạy trong CI | Tích hợp |
| 3.9 | Lược đồ chạy trên `ReplicatedMergeTree` (2 replica trong Compose); Event Sink ghi bảng local với `insert_quorum=2`, `Distributed` chỉ để đọc (HLD mục 8.3); VM-12 | 3.6 | E2E xanh trên profile 2 replica; tắt một replica → ghi dừng và Ack dừng, không mất sau Ack | E2E, chaos |
| 3.10 | `siemctl events` tra nhanh cho vận hành (qua `chquery`, bắt buộc tenant) để tra parse lỗi trước khi có Event Search | 1.6 | Tìm được Base Event theo `parse_error` | Tích hợp |
| 3.12 | Content Service (06-9): `.siempack`, kiểm chữ ký và băm, kích hoạt, quay lui, `WatchActivations`, bản lưu cục bộ; `siemctl content` (lint, build, test, pack, sign, push); khoá ký của nhà cung cấp | 3.1 | Ca 06-9 mục 12: gói sửa một byte bị từ chối (KT-13); kích hoạt khi 50k EPS không mất sự kiện, áp xong ≤ 5 phút (NFR-14) | Tích hợp, E2E |
| 3.13 | VM-13: ghim phiên bản OCSF; test kiểm sự kiện mẫu theo tệp lược đồ đã ghim | 3.2 | Phiên bản ghi trong ADR-0002 và 06-1 | Unit |
| 3.11 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-3.md` | |

**Diễn tập Phase 3:** thả 1% bản ghi độc (JSON lồng sâu, regex bom, CEF sai) vào 50k EPS; thông lượng giảm < 10%, không partition nào treo.

## 9. Phase 4: Truy cập và tra cứu (5 tuần, v0.4.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 4.0 | Duyệt 06-3, 06-8; ADR API Gateway (Envoy hay Go) | | ADR Accepted | |
| 4.1 | OpenAPI `api/openapi/v1.yaml` với `x-siem-permission`; sinh route gateway; `oasdiff` trong CI (F-08 phần REST) | 4.0 | Điểm cuối thiếu quyền làm CI đỏ | CI, test hợp đồng |
| 4.2 | Identity & Access: người dùng, argon2id, TOTP, mã khôi phục, phiên phía server, CSRF, khoá tài khoản | 4.0 | Bộ test 06-8 mục 7 dòng "Phiên" xanh | Unit, tích hợp |
| 4.3 | Vai trò và gán theo tenant, `AuthzService`, `ext_authz`, JWS principal, JWKS | 4.2 | Thu hồi phiên có hiệu lực ≤ 5 s; header `x-siem-*` giả bị xoá | Tích hợp qua gateway |
| 4.4 | Token API có phạm vi; trả TD-04 và TD-06 | 4.3 | Token tĩnh bị xoá khỏi cấu hình | Tích hợp |
| 4.5 | Event Search: ngôn ngữ truy vấn, `sqlbuild`, giới hạn, `EXPLAIN ESTIMATE`, kiểm toán từng truy vấn | 3.8, 4.3 | Fuzz `sqlbuild` 30 phút không ra SQL có giá trị ghép chuỗi; 100% truy vấn có dòng kiểm toán | Unit, fuzz, tích hợp |
| 4.6 | Việc nền, lưu kết quả 24 giờ, xuất có quyền riêng | 4.5 | Truy vấn 7 ngày chạy nền xong, đọc theo trang | Tích hợp |
| 4.7 | API kiểm toán, niêm phong ngày, `siemctl audit verify` | 2.2 | Sửa một dòng trong DB → verify báo lệch đúng ngày, đúng tenant (KT-11) | Tích hợp |
| 4.8 | Web Console tối thiểu: đăng nhập + MFA, danh sách cảnh báo, trang tra cứu **(công nghệ frontend chọn ở 4.0)** | 4.3, 4.5 | Đoạn D của kịch bản chạy trên console | E2E trình duyệt (Playwright) |
| 4.9 | Bộ test cách ly đầy đủ F-03 qua API, Event Search, việc nền, con trỏ | 4.5, 4.6 | 100% ca rỗng hoặc 403/404, chạy mỗi lần push | E2E |
| 4.10 | Đo NFR-06 trên dữ liệu chuẩn (30 ngày `loggen` một tenant) | 4.5 | p95 < 3 s cho bộ truy vấn 24 giờ | Test tải |
| 4.11 | Tuần cứng hoá, diễn tập, review bảo mật nội bộ biên API | tất cả | `docs/dien-tap/phase-4.md`; danh sách phát hiện review có chủ | |

**Diễn tập Phase 4:** Identity & Access dừng (gateway đóng, không mở); ClickHouse quá tải do 20 truy vấn nặng (tenant khác vẫn tra được trong giới hạn).

## 10. Phase 5: Phát hiện (5 tuần, v0.5.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 5.0 | Duyệt 06-6 đầy đủ, 06-10, 06-9 phần luật | | Đã duyệt | |
| 5.1 | Thư viện luật lấy từ gói nội dung: phiên bản bất biến, gán theo tenant, chế độ `test`/`signal`/`alert`/`off`, ghi đè tham số (06-9 mục 4), REST, kiểm toán | 5.0, 4.3, 3.12 | Sửa luật tạo phiên bản mới; cảnh báo ghi đúng phiên bản; ghi đè ngoài khoảng bị từ chối | Unit, tích hợp |
| 5.2 | Bộ lập lịch đầy đủ: công bằng theo tenant, `gaps`, `max_window`, `siemctl detect backfill`; trả TD-05 | 5.1 | Test công bằng 06-6 mục 12 xanh | Tích hợp, tải |
| 5.3 | Biên dịch Sigma: logsource, trường, toán tử, condition, correlation đơn giản | 5.1 | Báo cáo trên bộ SigmaHQ: ≥ 80% luật của logsource đã có parser biên dịch được, mọi lỗi có lý do | Unit, bộ luật mẫu |
| 5.4 | Vòng đời luật: Nháp, Chạy thử (`test_results`), Bật; trang console | 5.1, 4.8 | Đoạn E: chạy thử hiện số kết quả mỗi ngày trước khi bật | E2E |
| 5.5 | Detection Matcher (ADR-0006): nhóm tiêu thụ `events.norm`, chỉ mục luật theo `(tenant_id, class_uid)`, giới hạn thời gian mỗi luật, tự tạm tắt; đo VM-4 | 5.1 | Đổi tập luật khi đang 50k EPS: không thiếu cảnh báo; luật panic hoặc chậm không làm giảm thông lượng Event Sink (KT-14) | Tích hợp, tải |
| 5.6 | IoC: lưu, nhập CSV, nhãn ở Normalizer, luật `ioc-match`, đối chiếu lùi | 5.1, 3.3 | Đoạn E: IoC mới tìm ra sự kiện 3 ngày trước trong ≤ 1 giờ | E2E |
| 5.7 | Ngoại lệ theo tenant; suppression có hạn từ hàng đợi; giới hạn cảnh báo (06-10 mục 5, 6) | 5.1 | Máy quét lỗ hổng trong ngoại lệ không sinh cảnh báo quét cổng; suppression hết hạn ngừng áp ≤ 60 s; vượt giới hạn thì luật chuyển `test` | Tích hợp, `synctest` |
| 5.8 | Đo chất lượng F-07: `test/detection/cases.yaml`, dương tính và âm tính, cổng CI | 5.2 | Recall 100% trên kịch bản hồi quy; báo sai mỗi luật ≤ ngưỡng trong `cases.yaml` | E2E |
| 5.9 | VM-3: đo độ trễ watermark và thời gian INSERT dài nhất, chốt biên lệch đồng hồ và ngưỡng loại sink im lặng | 3.6 | Giá trị và số đo trong 06-6 | Test tải |
| 5.11 | Tầng tín hiệu và luật rủi ro (06-10, ADR-0007): Event Sink ghi `signals`, mẫu `risk-threshold`, `risk-multi-tactic`, `risk-critical-asset`, trang thực thể | 5.2, 5.5 | Ca 06-10 mục 12 xanh; F-07 báo số cảnh báo trước và sau khi bật tầng rủi ro, recall không giảm | Tích hợp, E2E |
| 5.12 | Sức khoẻ luật (06-10 mục 7): `needs_attention`, luật im lặng bất thường, `rate_limited`, `matcher_disabled` trên trang luật | 5.11 | Luật tham chiếu lớp sự kiện tenant không có → `needs_attention` sau lần kiểm hằng ngày | Tích hợp |
| 5.10 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-5.md` | |

**Diễn tập Phase 5:** Detection Engine dừng 10 phút (bắt kịp, không thiếu cảnh báo, KT-08); ClickHouse dừng 20 phút (ghi `gaps`, backfill xong trong 30 phút sau khi hồi phục).

## 11. Phase 6: Cảnh báo, vụ việc, ext_edr (4 tuần, v0.6.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 6.0 | Duyệt 06-7; chốt 06-2 bản 1.0 cùng người phụ trách ext_edr | 06-2 việc mở 1, 5 | Hai bên ký duyệt hợp đồng 1.0, gồm khoá CEF bắt buộc | |
| 6.1 | Vụ việc: gộp, máy trạng thái, SLA, ghi chú, bằng chứng, số vụ việc theo tenant | 6.0 | Bảng test gộp và chuyển trạng thái 06-7 mục 9 xanh | Unit, tích hợp |
| 6.2 | REST vụ việc và màn hình hàng đợi, chi tiết vụ việc trên console | 6.1, 4.8 | Analyst xử lý trọn đoạn F trên console | E2E trình duyệt |
| 6.3 | Integration Service: đọc outbox, email, webhook có HMAC, định tuyến theo giờ trực | 6.1 | Gửi lại sau lỗi không thành hai thông báo (cùng delivery id) | Tích hợp với SMTP giả và webhook giả |
| 6.4 | ext_edr theo hợp đồng 0.2/1.0: nguồn loại `ext-edr` (một chứng chỉ mỗi bản cài), parser `ext-edr-cef`, luật `ext-edr-passthrough`, nhận bản thử, bảng đối soát theo nguồn và ngày | 6.0, 5.5, 3.1 | Gửi cùng thông điệp 3 lần → 1 sự kiện, 1 cảnh báo (KT-09); các ca 06-2 mục 8 xanh | E2E |
| 6.5 | Fixture CEF chung (06-2 mục 8) chạy trong CI cả hai repo, phía ext_edr qua bộ chuyển CEF của Alert Management và Alert sink | 6.4 | Đổi fixture không qua RFC làm CI đỏ ở cả hai bên | CI |
| 6.6 | Diễn tập đối soát 7 ngày với ext_edr lab (06-2 mục 7) | 6.4 | Số `externalId` thành cảnh báo khớp 100% số cảnh báo ext_edr đã gửi theo bộ lọc; mọi chênh lệch có giải thích (KT-10) | Diễn tập |
| 6.7 | Tự giám sát: log của mini-siem vào tenant `platform`, luật cho đăng nhập sai liên tục, đổi quyền ngoài giờ | 6.1 | Hai luật có kịch bản dương tính | E2E |
| 6.8 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-6.md` | |

**Diễn tập Phase 6:** PostgreSQL chuyển primary khi đang nhận cảnh báo (không mất, không trùng); SMTP chết 2 giờ (thông báo đi sau khi hồi phục, không trùng).

## 12. Phase 7: Vận hành và beta (5 tuần, v1.0.0-beta.N)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 7.0 | Duyệt 06-5 mục 4 (Archiver), sơ đồ triển khai D10 trong `workspace.dsl` | | Đã duyệt | |
| 7.1 | Helm chart profile chuẩn: bí mật ngoài image, NetworkPolicy chỉ mở đúng đường, tài khoản DB theo dịch vụ | 7.0 | `helm install` lên cụm sạch, mọi dịch vụ ready; quét cấu hình không có cổng quản trị mở ra ngoài | Cài thử trên cụm lab |
| 7.2 | HA: Kafka 3, ClickHouse 2×2 + Keeper 3, PostgreSQL HA, mỗi dịch vụ ≥ 2 bản; trả TD-03 | 7.1 | Mất 1 node mỗi loại khi 50k EPS: không mất (F-04), NFR-11 | Diễn tập |
| 7.3 | Sao lưu và khôi phục: PostgreSQL PITR, ClickHouse `BACKUP` ra S3, kịch bản khôi phục | 7.2 | NFR-10: RPO ≤ 5 phút, RTO ≤ 1 giờ, đo trong diễn tập | Diễn tập |
| 7.4 | Tầng lạnh S3, Archiver, khôi phục Parquet | 7.0 | Xuất khớp số dòng; khôi phục 1 ngày tra cứu được | Tích hợp |
| 7.5 | Runbook (D12) cho mọi cảnh báo vận hành | 7.2 | Mỗi cảnh báo Prometheus có đường dẫn runbook | Kiểm bằng script |
| 7.6 | Chaos hằng tuần: kill pod, chia cắt mạng, đầy đĩa | 7.2 | Xanh 4 tuần liên tiếp | Chaos |
| 7.7 | Thay khoá CA lab bằng dịch vụ ký riêng hoặc HSM; trả TD-07 | 2.3 | Khoá CA không nằm trên máy chạy dịch vụ | Review |
| 7.8 | Đưa 1–2 tenant beta: danh sách việc onboarding, hướng dẫn cấu hình nguồn, báo cáo SLA hằng tuần | 7.2 | Tenant beta chạy 2 tuần không sự cố mức 1 | Vận hành thật |
| 7.9 | Kiểm chứng phương án silo cho khách lớn (ĐH#8) trên giấy và một lần dựng thử | 7.2 | Ghi chú thiết kế, không bắt buộc mã | |
| 7.10 | Tuần cứng hoá và diễn tập | tất cả | `docs/dien-tap/phase-7.md` | |

## 13. Phase 8: Phát hành 1.0 (3 tuần, v1.0.0)

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 8.1 | Review bảo mật độc lập và kiểm thử xâm nhập | 7.x | Không còn lỗi mức Cao; lỗi Trung bình có kế hoạch | |
| 8.2 | Chuỗi cung ứng theo [quy-trinh-ky-thuat.md mục 7](quy-trinh-ky-thuat.md#7-an-ninh-chuỗi-cung-ứng-và-sdlc-an-toàn): SLSA Build L3, SBOM CycloneDX và SPDX, ký cosign cho image, binary, Helm chart; kiểm được khi không có Internet | 7.1 | Mọi hiện vật phát hành có chữ ký và provenance kiểm được, kể cả trên bản không Internet | CI |
| 8.3 | Tài liệu cài đặt, nâng cấp; test nâng cấp từ bản beta có dữ liệu lên v1.0 | 7.1 | Nâng cấp không mất dữ liệu, migration expand/contract | E2E nâng cấp |
| 8.4 | Ma trận nghiệm thu: mỗi NFR, T-xx, F-xx có bằng chứng (đường dẫn báo cáo) | tất cả | Không ô nào trống | |
| 8.5 | Trả mọi nợ Đỏ, rà sổ nợ | | Không nợ Đỏ | |
| 8.6 | `RELEASE.md` theo [quy-trinh-ky-thuat.md mục 5](quy-trinh-ky-thuat.md#5-phát-hành-và-tương-thích): nhánh release, backport, LTS, cam kết tương thích, ngày hết hỗ trợ; `SECURITY.md` với quy trình 24/72 giờ (CMP-10) | | Tài liệu đã duyệt; E2E nâng cấp và hạ cấp N−1 xanh | E2E |

## 14. Việc tích hợp ext_edr

| Việc | Phase | Bên mini-siem | Bên ext_edr |
|---|---|---|---|
| 0.6 | 0 | Gửi 06-2 bản 0.2 | Phản hồi về khoá CEF (06-2 mục 3.2) và điểm `cn1` |
| 3.1 | 3 | Parser `ext-edr-cef` dạng khai báo trong gói nội dung | |
| 6.0 | 6 | Chốt hợp đồng 1.0 | Ký duyệt; bộ chuyển CEF giữ các khoá bắt buộc |
| 6.4 | 6 | Nguồn `ext-edr`, parser, luật chuyển tiếp, bản thử, bảng đối soát | Cấu hình đích SIEM, chứng chỉ cho mỗi bản cài, gửi bản thử |
| 6.5 | 6 | Fixture CEF chung | Chạy bộ chuyển CEF (Go và VRL) qua cùng fixture (việc mở 6 của kế hoạch ext_edr) |
| 6.6 | 6 | Báo cáo đối soát theo nguồn và ngày | Số cảnh báo đã gửi theo bộ lọc |
| sau 1.0 | | Hợp đồng 1.1: đồng bộ trạng thái vụ việc ngược về | Nhận và dùng để tinh chỉnh luật |

## 15. Sổ nợ dự kiến

Mức: Đỏ chặn thoát phase ghi ở cột Trả; Vàng phải trả trước 1.0; Xanh tuỳ.

| Mã | Nợ | Sinh ở | Trả ở | Mức |
|---|---|---|---|---|
| TD-01 | Registry tenant là tệp YAML | 1.4 | 2.1 | Đỏ ở Phase 2 |
| TD-02 | `loggen` gắn tenant trong STRUCTURED-DATA | có sẵn | 2.8 | Đỏ ở Phase 2 (trước test cách ly) |
| TD-03 | E2E chạy hạ tầng một node | 1.10 | 7.2 | Vàng |
| TD-04 | `GET /v1/alerts` dùng token tĩnh | 1.9 | 4.4 | Đỏ ở Phase 4 |
| TD-05 | Luật SSH brute force viết tay bằng SQL | 1.8 | 5.2 | Đỏ ở Phase 5 |
| TD-06 | REST Registry dùng token quản trị tĩnh | 2.1 | 4.4 | Đỏ ở Phase 4 |
| TD-07 | Khoá CA lab nằm trong tệp cục bộ | 0.8 | 7.7 | Đỏ ở Phase 7 |
| TD-08 | Bộ đếm truy vấn đồng thời trong bộ nhớ từng bản Event Search | 4.5 | 7.2 | Vàng |
| TD-09 | Parser `sshd` viết bằng Go trong Normalizer, chưa qua gói nội dung | 1.5 | 3.1 | Đỏ ở Phase 3 |
| TD-10 | `go.mod` còn Go 1.25 đã hết hỗ trợ | có sẵn | 0.11 | Đỏ ở Phase 0 |

## 16. Bộ case chạy lại

Mỗi case có từ phase ghi ở cột Từ và chạy lại ở mọi phase sau (E2E trong CI hoặc diễn tập).

| Mã | Case | Từ | Chạy ở |
|---|---|---|---|
| KT-01 | Đoạn A: brute force qua TLS → đúng 1 cảnh báo, F-04 khớp | 1 | CI mỗi lần push |
| KT-02 | Tenant giả trong nội dung → sự kiện vẫn thuộc tenant của danh tính | 2 | CI mỗi lần push |
| KT-03 | Lô bị từ chối giữa hai lô thành công → offset đúng, 1 bản DLQ | 1 | CI mỗi lần push |
| KT-04 | Kill gateway khi RELP và HTTP đang gửi → không mất sau Ack | 2 | CI hằng đêm |
| KT-05 | Tenant ồn ào → tenant khác giảm < 5% | 2 | CI hằng đêm |
| KT-06 | Đọc chéo tenant qua mọi đường → rỗng hoặc 403/404 | 3 (kho), 4 (đầy đủ) | CI mỗi lần push |
| KT-07 | Bản ghi hỏng thành Base Event và tra cứu được | 3 | CI mỗi lần push |
| KT-08 | Detection dừng 10 phút → bắt kịp, không thiếu cảnh báo | 5 | CI hằng đêm |
| KT-09 | Cùng cảnh báo 3 lần → 1 cảnh báo | 1 (detection), 6 (ext_edr) | CI mỗi lần push |
| KT-10 | Đối soát cảnh báo ext_edr (`externalId`) 100% theo bộ lọc của Alert sink | 6 | Diễn tập hằng tuần |
| KT-11 | Sửa dòng kiểm toán → `audit verify` phát hiện | 4 | CI hằng đêm |
| KT-12 | Thu hồi chứng chỉ → kết nối đóng ≤ 5 s | 2 | CI mỗi lần push |
| KT-13 | Gói nội dung sửa một byte hoặc ký bằng khoá tenant khác → bị từ chối (T-13) | 3 | CI mỗi lần push |
| KT-14 | Luật panic hoặc quá giờ trong Matcher → Event Sink không chậm (T-16) | 5 | CI hằng đêm |
| KT-15 | Chuỗi đánh dấu trong bản ghi không ra log, metric, span (T-17) | 1 | CI mỗi lần push |
| KT-16 | Tắt Event Sink 10 phút → đối soát báo `missing > 0`, về 0 sau khi chạy lại; canary trễ được báo | 2 | CI hằng đêm |

## 17. Fitness check theo phase

| Mã | Kiểm gì | Bật ở |
|---|---|---|
| F-01 | Ranh giới gói (depguard) | 1 |
| F-02 | Mọi truy vấn ClickHouse qua `chquery` có tenant | 1 |
| F-03 | Đọc chéo tenant bị từ chối | 3 (kho), 4 (API) |
| F-04 | Không mất sau Ack (đếm theo tenant và giờ) | 1 |
| F-05 | Parser không chậm đi > 10% | 3 |
| F-06 | Thông lượng và độ trễ NFR | 2 |
| F-07 | Chất lượng phát hiện | 1 (một luật), 5 (đầy đủ) |
| F-08 | Hợp đồng không vỡ (`buf breaking`, `oasdiff`, fixture) | 1 (protobuf), 4 (REST), 6 (ext_edr) |
| F-09 | `govulncheck`, Trivy | 0 |
| F-10 | `structurizr validate` và tên container trong DSL khớp HLD bảng 7.1 (`scripts/c4-check.sh`, bật từ 0); container trong DSL khớp danh sách target đăng ký trong `internal/app` (ADR-0005, thêm ở 1) | 0 |
| F-11 | Không lộ nội dung log của tenant ra log, metric, trace (T-17, KT-15) | 1 |
| F-12 | Đối soát đầu-cuối `missing = 0` sau ân hạn (HLD mục 8.13) | 2 |

## 18. Mã, commit và test

- Cây thư mục theo [HLD mục 18](03-kien-truc-backend.md#18-tổ-chức-mã-go) và [quy-trinh-ky-thuat.md mục 3](quy-trinh-ky-thuat.md#3-tổ-chức-codebase); quy tắc code ở [quy-tac-code.md](quy-tac-code.md). Làm một người nên commit thẳng `main` (quy-trinh-ky-thuat.md mục 3.4); mỗi commit chỉ chạm một khu vực (dòng `Khu vực:` của ticket), trừ commit đổi hợp đồng.
- Test chia theo kích cỡ ([quy-trinh-ky-thuat.md mục 4](quy-trinh-ky-thuat.md#4-kiểm-thử)): small (mỗi lần push), medium trên lab Compose qua `internal/platform/testkit` (mỗi lần push, < 8 phút), large E2E Compose (mỗi lần push cho KT đánh dấu "mỗi lần push", phần còn lại hằng đêm); fuzz hằng đêm.
- Test tải và diễn tập không chạy mỗi lần push; kết quả ghi vào `docs/do-tai/` và `docs/dien-tap/` kèm commit đã đo.
- Một việc trong bảng có thể là nhiều commit; ticket trong `.scratch/` đóng khi đủ cột Nghiệm thu.

## 19. Việc còn mở của kế hoạch

1. Quy mô đội thật và tốc độ: ước lại thời lượng sau Phase 1.
2. Công nghệ frontend của Web Console (chốt ở 4.0).
3. Có cần Phase 4 và 5 song song không, tuỳ số người.
4. Tenant beta là ai và từ khi nào; ảnh hưởng ưu tiên giữa Phase 6 và 7.
5. Quyết định ĐH#1..12 có hạn chốt ghi ở cột Phụ thuộc của việc dùng chúng; quyết định nào chưa có hạn thì phải chốt trước phase dùng nó.
6. Bản 0.2 thêm việc vào Phase 0, 1, 2, 3, 5 (0.11–0.15, 1.13, 2.13, 3.12, 3.13, 5.11, 5.12) mà chưa đổi thời lượng; ước lại cùng việc mở 1.
7. Phase 9 (mục 20) bắt đầu khi nào sau 1.0, và có làm trước Correlation (ĐH#10) không.

## 20. Sau 1.0: Phase 9, collector có quản lý

Thiết kế ở [06-11 phần B](06-thiet-ke-chi-tiet/06-11-quan-ly-collector.md#3-phần-b-kiến-trúc-quản-lý-phase-9), quyết định ở ADR-0009. Thời lượng **(tạm)** 6 tuần; ước lại khi bắt đầu.

| Việc | Mục tiêu và bàn giao | Phụ thuộc | Nghiệm thu | Test |
|---|---|---|---|---|
| 9.0 | Duyệt 06-11 phần B; kiểm lại trạng thái OpAMP Supervisor (packages, restart trên Windows) | | Đã duyệt; 06-11 việc mở 1 có kết luận | |
| 9.1 | Bản build collector bằng `ocb`, khoá phiên bản thành phần; ký, SBOM, provenance như binary chính | 9.0 | Bản build chỉ có thành phần ở 06-11 mục 3.1 | CI |
| 9.2 | Fleet Manager: đăng ký bằng token và CSR, cấp chứng chỉ qua Registry, máy chủ OpAMP, schema `fleet` | 9.0 | Token hết hạn hoặc hết lượt bị từ chối; chứng chỉ thu hồi đóng kết nối ≤ 5 s | Tích hợp |
| 9.3 | Cấu hình theo nhóm, danh sách cho phép, triển khai theo lô 5% | 9.2 | Cấu hình có exporter trỏ ra ngoài bị từ chối (T-14); cấu hình hỏng chỉ đến lô đầu và tự dừng | Tích hợp, E2E |
| 9.4 | Trạng thái collector ghép OpAMP và `source.heartbeat`, trạng thái `silent` | 9.2 | Collector sống mà không gửi log → `silent` đúng ngưỡng | Tích hợp |
| 9.5 | Trình cài MSI, deb, rpm; kho gói có ký | 9.1 | Cài trên máy sạch, đăng ký, gửi log trong ≤ 10 phút | E2E |
| 9.6 | Tuần cứng hoá và diễn tập: tắt Fleet Manager 1 giờ khi 100 collector đang gửi | tất cả | `missing = 0` (06-11 mục 7) | Diễn tập |
