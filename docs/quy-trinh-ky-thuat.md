# Quy trình kỹ thuật mini-siem

**Trạng thái:** Bản 1.0, Chấp nhận (ddevtk, 12/12/2026). Lựa chọn ghi **(tạm)** và bảng Việc còn mở vẫn chờ quyết định riêng.

**Thay đổi 12/12/2026:** bản đầu, rút từ báo cáo [quy trình kỹ thuật và ràng buộc](nghien-cuu/2026-12-11-quy-trinh-ky-thuat-va-rang-buoc.md) (NC-4) phần "Đề xuất" A, C, D, E, F. `docs/plan.md` mục 3 và 5 sửa cùng ngày. Chưa sửa theo: `CLAUDE.md` mục "Thiết kế trước mã" (trỏ tới mục 2 ở đây).

**Thay đổi 13/12/2026 (10):** mục 3.1: migration PostgreSQL theo khuôn một tệp của `goose` (`-- +goose Up`/`Down`) cộng `bootstrap.sql` cho role và schema, vì `goose` không đọc tệp `{up,down}` tách. Sửa theo: LLD 06-13 mục 4.2, ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026 (9):** đóng việc mở 6: đối chiếu với Claude Doc quy trình xong. Vòng đời và quản lý thay đổi khớp (5 loại thay đổi của Claude Doc mục 6.1 ứng với 3 bậc ở mục 2.1); chỗ repo thiếu đã sửa ở `plan.md` mục 5, 6 và `07` mục 1, 6, 16, 18; chỗ Claude Doc cũ hơn repo và câu hỏi cho ddevtk ghi ở Comments của ticket. Sửa theo: ticket `.scratch/phase-1/issues/14-doi-chieu-quy-trinh.md`.

**Thay đổi 13/12/2026 (8):** mục 3.1 thêm `internal/ids` (giữ tiền tố định danh, trước ghi ở `contract`). Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md` (code-review).

**Thay đổi 12/12/2026 (7):** mục 3.1, 4: `testkit` dùng lab Compose thay testcontainers (ddevtk chốt seam Phase 1); gói PostgreSQL tên `pgdb` vì `pgx` trùng thư viện. Sửa theo: LLD [06-12](06-thiet-ke-chi-tiet/06-12-nen-tang-ung-dung.md), ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (6):** việc mở 6 dời hạn sang tuần đầu Phase 1. Sửa theo: ticket `.scratch/phase-0/issues/16-dong-phase-0.md`.

**Thay đổi 12/12/2026 (5):** ddevtk duyệt, lên bản 1.0; việc mở 7 (bật báo lỗ hổng riêng tư khi repo public). Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026 (4):** mục 2.2 trỏ tới khuôn ở `docs/mau/`; `SECURITY.md` đã có (mục 7.5). Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026 (3):** mục 3.5, 8 ghi các cổng `make` của Phase 0 và cách ghim công cụ. Sửa theo: việc 0.7.

**Thay đổi 12/12/2026 (2):** làm một người nên commit thẳng `main`, không nhánh, không PR; CI chạy khi push; Claude là tác giả, ddevtk là người duyệt duy nhất; bỏ CODEOWNERS và mẫu PR, 11 tiêu chí chuyển vào khuôn LLD và RFC; theo dõi việc bằng `.scratch/`. Sửa theo: grill Phase 0 vòng 1 Q1, Q4, vòng 2 Q1, vòng 3 Q1, Q2 (12/12/2026). Mục sửa: 2.1, 2.2, 2.5, 3.4, 3.5, 4, 8, 9.

**Vị trí:** [`plan.md`](plan.md) là bản tóm tắt dùng hằng ngày (phase, cổng, nhịp, sổ nợ, fitness check). Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end" giữ vòng đời và định nghĩa xong. Tài liệu này cụ thể hoá phần kỹ thuật cho repo: khi nào viết tài liệu thiết kế, repo tổ chức thế nào, test và phát hành ra sao, vận hành và an ninh chuỗi cung ứng. Cách viết từng dòng mã ở [`quy-tac-code.md`](quy-tac-code.md). Khi tài liệu này khác `plan.md` hay Claude Doc, ghi vào mục 9 và hỏi ddevtk; không tự chọn bên nào thắng.

---

## Mục lục

1. [Nguyên tắc](#1-nguyên-tắc)
2. [Thiết kế trước mã](#2-thiết-kế-trước-mã)
3. [Tổ chức codebase](#3-tổ-chức-codebase)
4. [Kiểm thử](#4-kiểm-thử)
5. [Phát hành và tương thích](#5-phát-hành-và-tương-thích)
6. [Vận hành và SRE](#6-vận-hành-và-sre)
7. [An ninh chuỗi cung ứng và SDLC an toàn](#7-an-ninh-chuỗi-cung-ứng-và-sdlc-an-toàn)
8. [CI](#8-ci)
9. [Việc còn mở](#9-việc-còn-mở)

---

## 1. Nguyên tắc

| # | Nguyên tắc | Vì sao |
|---|---|---|
| QT-1 | Quyết định kiến trúc được máy kiểm khi có thể: luật `depguard`, `forbidigo`, test kiến trúc, fitness check F-xx | Quy tắc chỉ nằm trong tài liệu sẽ trôi; Kubernetes, Prometheus, Mimir, Loki đều mã hoá ranh giới thành luật lint (NC-4 mục 3.2) |
| QT-2 | Có ngưỡng rõ để **không** phải viết tài liệu | Không có ngưỡng, quy trình thành thủ tục; Google, Rust, HashiCorp đều ghi ngưỡng bỏ qua (NC-4 mục 1.2) |
| QT-3 | Phần đáng giá nhất của tài liệu thiết kế là phương án đã loại và cách vận hành, không phải mô tả triển khai | NC-4 mục 1.2 ý (c) |
| QT-4 | Đề xuất có hạn chốt | Tránh đề xuất treo; FCP của Rust, PRR freeze của Kubernetes |
| QT-5 | Mọi thứ phát hành được kiểm chứng nguồn gốc: binary, image, gói nội dung | Khách SOC cài tại chỗ phải tự kiểm được thứ họ chạy; CRA và SSDF yêu cầu |
| QT-6 | Đo trước khi tin: mọi cam kết (NFR, SLO, tương thích) có test hoặc metric chứng minh | Cùng tinh thần F-xx của `plan.md` |

## 2. Thiết kế trước mã

### 2.1 Ba bậc tài liệu

| Bậc | Khi nào | Tài liệu | Người duyệt |
|---|---|---|---|
| 0 | Dưới khoảng 1 ngày công, không chạm hợp đồng, không chạm biên tin cậy, không đổi hành vi người dùng thấy | Thân commit | ddevtk |
| 1 | Đổi hành vi bên trong một container; thêm bảng, metric, cấu hình nội bộ | Sửa LLD của container đó (hoặc một mini design doc 1–3 trang trong LLD) | Chủ LLD |
| 2 | Chạm hợp đồng (protobuf, OpenAPI, DDL, mapping OCSF, định dạng gói nội dung, hợp đồng ext_edr), tenant, biên tin cậy, lược đồ lưu trữ, hoặc nhiều container | RFC trong `docs/rfc/`, sau đó ADR và sửa LLD | Người duyệt thiết kế và người duyệt vận hành (mục 2.4) |

Quy tắc thực dụng của HashiCorp áp ở bậc 0: nếu làm ít tốn thời gian hơn viết, cứ làm, miễn là không chạm hợp đồng hay biên tin cậy.

### 2.2 RFC

Tệp `docs/rfc/NNNN-ten-ngan.md`, số tăng dần, không dùng lại. Trạng thái ghi ở đầu tệp và trong `docs/rfc/README.md`:

```mermaid
stateDiagram-v2
    [*] --> draft
    draft --> review: tác giả báo xin duyệt
    review --> final_comment: người duyệt đồng ý về hướng
    final_comment --> accepted: hết 5 ngày làm việc, không phản đối chặn
    final_comment --> review: có phản đối chặn
    review --> rejected
    review --> withdrawn
    accepted --> superseded: RFC mới thay
```

- **Final comment period:** 5 ngày làm việc, bắt đầu khi người duyệt ghi "vào FCP" kèm hướng xử lý đề nghị (chấp nhận, từ chối). Lấy từ FCP 10 ngày của Rust, rút ngắn vì nhóm nhỏ hơn.
- RFC `accepted` không sửa nội dung lớn; đổi lớn là RFC mới, trạng thái RFC cũ thành `superseded`.
- Mỗi RFC `accepted` sinh ít nhất một ADR (mục 2.3), và sửa LLD trong cùng commit hoặc commit kế tiếp.

**Khuôn RFC** (tệp chép được: [`mau/rfc.md`](mau/rfc.md); khuôn LLD: [`mau/lld.md`](mau/lld.md)):

| Mục | Nội dung |
|---|---|
| Tóm tắt | Một đoạn; người đọc dừng ở đây vẫn biết đề xuất là gì |
| Bối cảnh | Vấn đề, số đo hiện tại, NFR-xx bị ảnh hưởng |
| Mục tiêu, không phải mục tiêu | |
| Đề xuất | Sơ đồ, trình tự có nhánh lỗi |
| Hợp đồng | Bản nháp `.proto`, OpenAPI, DDL đã qua lint và chạy được (tiêu chí 3) |
| Phương án đã cân nhắc | Ít nhất hai, kèm lý do loại |
| Đa tenant và bảo mật | Tenant lấy từ đâu, kiểm ở đâu; T-xx mới (tiêu chí 5) |
| Sẵn sàng vận hành | Mục 2.4 |
| Kế hoạch test | Theo kích cỡ (mục 4) |
| Rollout và rollback | Cờ, migration expand/contract, lệch phiên bản (mục 5) |
| Câu hỏi còn mở | Câu nào chặn mã thì có spike ≤ 2 ngày |

### 2.3 ADR

- Ở `docs/adr/NNNN-ten.md`, khuôn MADR 4.0 có mục **Xác nhận** (Confirmation): cách kiểm tra quyết định đang được tuân thủ, trỏ tới F-xx, luật `depguard`/`forbidigo`, hoặc test kiến trúc. ADR không có cách xác nhận bằng máy thì ghi rõ vì sao.
- Trạng thái: Đề xuất, Chấp nhận (ghi người duyệt, ngày), Từ chối, Bỏ, Bị thay bởi ADR-xxxx.
- ADR đã Chấp nhận không sửa nội dung (`CLAUDE.md`); chỉ được thêm dòng "Bị thay bởi".
- Chỉ mục và khuôn ở [`adr/README.md`](adr/README.md).

### 2.4 Sẵn sàng vận hành

Mỗi LLD và RFC có mục này, chuyển thể bảng Production Readiness Review của Kubernetes (NC-4 mục 1.1). **Người duyệt mục này khác tác giả**, để có góc nhìn của người phải vận hành nó.

| Câu hỏi | Ví dụ trả lời chấp nhận được |
|---|---|
| Bật, tắt, rollback thế nào? Rollback có mất dữ liệu không? | Cờ theo tenant; tắt cờ thì quay về đường cũ; bảng mới để nguyên (expand) |
| Metric nào báo phải rollback? Ngưỡng bao nhiêu? | `siem_detect_rule_errors_total` tăng > 1%/phút sau khi bật |
| SLI và SLO bị ảnh hưởng? | Độ trễ sự kiện tới cảnh báo p99 tăng tối đa 5 s |
| Khi Kafka, ClickHouse, PostgreSQL, Registry, Content Service chết hoặc chậm thì thành phần làm gì? | Bảng "Hành vi khi lỗi" của LLD |
| Tài nguyên nào cạn trước ở 50k EPS? | RAM của Matcher theo số luật × tenant |
| Bản N và N−1 chạy cùng lúc trong lúc nâng cấp thì sao? | Trường protobuf mới bị bản cũ bỏ qua; bảng mới chưa có người đọc |
| Ai bị cảnh báo, runbook nào? | `docs/runbooks/matcher-lag.md` |

### 2.5 Tiêu chí đủ thiết kế

Một LLD hoặc RFC đủ để bắt đầu mã khi trả lời được, trên giấy, cả 11 câu (NC-4 mục 1.3). Danh sách này nằm ở đầu khuôn LLD và khuôn RFC (`docs/mau/`):

1. Vấn đề, mục tiêu, **không phải mục tiêu**; NFR-xx nào bị ảnh hưởng và đo bằng gì.
2. Ít nhất hai phương án đã cân nhắc, kèm lý do loại.
3. Hợp đồng có bản nháp chạy được lint: `.proto` qua `buf lint`, OpenAPI qua linter, DDL chạy được trên ClickHouse và PostgreSQL thật.
4. Trình tự có nhánh lỗi; với mỗi phụ thuộc (Kafka, ClickHouse, PostgreSQL, Registry, Content Service): khi nó chết hoặc chậm thì thành phần làm gì.
5. Tenant lấy từ đâu ở từng bước và bị kiểm ở đâu; người dùng chỉ có quyền một vài tenant thấy gì (NT-13); mô hình đe doạ có T-xx mới cho mọi biên tin cậy bị chạm.
6. Rollout và rollback: cờ bật tắt, migration expand/contract, nâng và hạ phiên bản lệch nhau giữa các target.
7. Quan sát: SLI, metric, log (không chứa nội dung log của tenant ở INFO), cảnh báo nào kèm runbook nào.
8. Kế hoạch test theo kích cỡ (mục 4), ca hỏng nào được test.
9. Dung lượng: ước lượng tài nguyên ở mức NFR (50k EPS), cái gì cạn trước.
10. Câu hỏi còn mở không chặn mã; câu nào chặn thì đã có spike tối đa 2 ngày.
11. Có người duyệt thiết kế ký, và người duyệt vận hành khác tác giả ký mục 2.4.

## 3. Tổ chức codebase

Một module Go, một binary server nhiều target (ADR-0005), theo mẫu Mimir, Loki, Tempo, Temporal (NC-4 mục 3).

### 3.1 Cây thư mục

```text
mini-siem/
├── cmd/
│   ├── mini-siem/                  # binary server duy nhất; main.go chỉ gọi internal/app
│   ├── siemctl/                    # CLI quản trị: tenant, nguồn, chứng chỉ, nội dung, DLQ, backfill, kiểm toán
│   └── loggen/                     # sinh log và kịch bản tấn công; ground truth cho F-04, F-07
├── internal/
│   ├── app/                        # đăng ký target và nhóm target, đồ thị phụ thuộc module, vòng đời
│   ├── ingest/                     # Ingest Gateway
│   ├── normalize/                  # Normalizer
│   ├── sink/                       # Event Sink, watermark, đếm đối soát
│   ├── detect/                     # Detection Scheduler và Matcher (tách gói con theo target)
│   ├── alertcase/                  # Alert & Case
│   ├── search/                     # Event Search
│   ├── registry/                   # Tenant, Source và Asset Registry
│   ├── content/                    # Content Service, đọc và kiểm .siempack
│   ├── iam/                        # Identity & Access
│   ├── integration/                # Integration
│   ├── archive/                    # Archiver
│   ├── monitor/                    # Platform Monitor: đối soát, canary
│   ├── fleet/                      # Fleet Manager (Phase 9)
│   ├── tenant/                     # kiểu tenant.ID; lấy từ danh tính kết nối, mang qua context
│   ├── ids/                        # event_id, signal_id, alert_id tất định, giữ tiền tố định danh (06-1 mục 3)
│   ├── contract/                   # hằng số hợp đồng viết tay: tên topic, phiên bản envelope, mã lỗi
│   ├── storage/chquery/            # client ClickHouse duy nhất, bắt buộc tenant (F-01, F-02)
│   └── platform/                   # dùng chung, không chứa nghiệp vụ
│       ├── config/  logging/  metrics/  tracing/  health/
│       ├── kafkax/  pgdb/  mtls/  outbox/  audit/  secret/
│       └── testkit/                # topic, database, schema tên ngẫu nhiên trên lab Compose cho test medium
├── api/
│   ├── proto/siem/<miền>/v1/       # module buf; buf.yaml, buf.gen.yaml ở gốc
│   └── openapi/v1.yaml             # REST công khai
├── gen/                            # mã sinh từ proto, commit vào repo, không sửa tay
├── content/                        # nội dung nhà cung cấp: parsers/, rules/, mappings/, lists/, tests/, regression.yaml
├── migrations/
│   ├── postgres/bootstrap.sql, postgres/<schema>/NNNNN_ten.sql   # khuôn một tệp của goose (LLD 06-13)
│   └── clickhouse/NNNN_ten.{up,down}.sql
├── test/
│   ├── integration/                # nhiều container trong một tiến trình, phụ thuộc thật
│   ├── e2e/                        # Compose + loggen, kiểm F-04, F-07
│   └── chaos/                      # kịch bản tiêm lỗi (toxiproxy, kill, mất broker)
├── deploy/
│   ├── compose/                    # lab và bản tại chỗ
│   ├── helm/                       # profile chuẩn trên Kubernetes
│   ├── installer/                  # gói cài không Internet
│   └── collector/                  # bản build và cấu hình mẫu OTel Collector (06-11)
├── docs/
│   ├── adr/  rfc/  06-thiet-ke-chi-tiet/  runbooks/  postmortem/  dien-tap/  nhat-ky/  nghien-cuu/
│   └── kien-truc/workspace.dsl
├── tools/go.mod                    # công cụ dev (buf, golangci-lint, govulncheck…), tách khỏi go.mod sản phẩm
├── scripts/                        # script lab, kiểm hợp đồng; chạy qua Makefile
├── .github/
│   ├── workflows/
│   ├── CODEOWNERS
│   └── pull_request_template.md
├── .golangci.yml  buf.yaml  buf.gen.yaml  Makefile
└── README.md  CLAUDE.md  SECURITY.md  CONTRIBUTING.md  RELEASE.md  CHANGELOG.md
```

### 3.2 Quy tắc thư mục

| Quy tắc | Vì sao |
|---|---|
| Không có `pkg/`. Mọi mã ở `internal/` cho tới khi có client bên ngoài cần import; lúc đó tách module riêng (như `api/` của Vault, Teleport) | Tài liệu chính thức "Organizing a Go module" không dùng `pkg/` cho server (NC-4 mục 2.5) |
| `cmd/<binary>/main.go` chỉ đọc cờ và gọi `internal/app`; không có logic | Để test được mọi thứ không qua `main` |
| Mỗi container một thư mục dưới `internal/`, tên gói là danh từ của miền, không `util`, `common`, `helper` | Google Style Guide (NC-4 mục 2.5) |
| `internal/platform` không import gì của container | Để nền dùng chung không kéo theo nghiệp vụ |
| Mã sinh ở `gen/`, commit vào repo; CI kiểm sinh lại không có diff | Người review thấy được hợp đồng đổi gì; build không cần `buf` |
| Fuzz corpus ở `testdata/fuzz/` cạnh gói được fuzz | Quy ước của `go test -fuzz` |
| Test medium cùng gói, đặt tên `*_integration_test.go` với build tag `integration`; test nhiều container ở `test/integration/` | Loki dùng build tag (NC-4 mục 2.2); `go test ./...` thường vẫn nhanh |
| Migration có cả `up` và `down`, đánh số liên tục theo schema; không sửa migration đã phát hành | Hạ cấp N−1 phải chạy được (mục 5.3) |
| Công cụ dev trong `tools/go.mod`, chạy bằng `go tool -modfile=tools/go.mod` | `go.mod` sản phẩm không mang phụ thuộc của công cụ; SBOM gọn hơn (cách ext_edr đang làm) |

### 3.3 Ranh giới kiểm bằng công cụ

Mỗi luật có thông điệp nói vì sao và mã ADR hoặc T-xx; thêm target mới phải thêm luật của nó.

| Luật | Công cụ | Lý do |
|---|---|---|
| `internal/<container>` không import `internal/<container khác>` | `depguard` | F-01; các container giao tiếp qua Kafka, gRPC, không qua mã |
| Chỉ `internal/app` import mọi container | `depguard` | Đăng ký target ở một chỗ (ADR-0005) |
| Chỉ `internal/storage/chquery` import `github.com/ClickHouse/clickhouse-go` | `depguard` | F-02: mọi truy vấn có tenant |
| Chỉ `sink`, `search`, `detect`, `archive`, `monitor` import `chquery` | `depguard` | Ai đọc ghi kho sự kiện là quyết định kiến trúc (HLD mục 10) |
| Cấm `math/rand` ngoài test và `cmd/loggen` | `depguard` | Token, khoá, định danh phải không đoán được; dùng `crypto/rand` |
| Cấm `regexp` của thư viện khác RE2 (ví dụ `dlclark/regexp2`) | `depguard` | T-09: regex của parser phải có thời gian tuyến tính |
| Cấm `os.Exit`, `log.Fatal` ngoài `cmd/` | `forbidigo` | Chỉ thoát trong `main` (quy-tac-code.md mục 3) |
| Cấm `fmt.Sprintf` để dựng SQL trong `chquery` và mọi gói PostgreSQL | `forbidigo` | Chống tiêm SQL; dùng tham số đặt tên |

### 3.4 Quyền sở hữu

Trong lúc chỉ có một người viết mã (ddevtk):

- Commit thẳng lên `main`, không nhánh, không PR. Conventional Commits; `make check` xanh ở máy trước mỗi commit; push ngay sau commit xanh để CI chạy trên bản thật. CI đỏ trên `main` thì sửa cho xanh trước mọi việc khác.
- Claude viết bản tài liệu và mã (tác giả); ddevtk là người duyệt duy nhất, cho cả thiết kế lẫn sẵn sàng vận hành (mục 2.4). Trạng thái ghi "Chấp nhận (ddevtk, dd/mm/yyyy)" hoặc "Đã duyệt (ddevtk, dd/mm/yyyy)".
- Không dùng `CODEOWNERS` hay mẫu PR. 11 tiêu chí của mục 2.5 nằm trong khuôn LLD và RFC.
- Việc theo dõi bằng tệp markdown trong `.scratch/` ([agents/issue-tracker.md](agents/issue-tracker.md)); commit xong việc ghi `Issue: .scratch/…` trong thân commit.
- Khi có người thứ hai: quay lại nhánh ngắn, squash merge qua PR, `CODEOWNERS` cho `api/`, `migrations/`, `.github/workflows/`; sửa mục này trước.

### 3.5 Lệnh Make

| Lệnh | Việc | Cần Docker |
|---|---|---|
| `make check` | Mọi bước CI chạy khi push (mục 8); hiện gồm `fmt-check`, `toolchain-check`, `proto`, `vet`, `lint`, `vuln`, `secrets`, `docs-check`, `test` | có |
| `make lint` | `lint-go` (golangci-lint), `lint-md` (markdownlint, chỉ luật cấu trúc), `lint-actions` (actionlint, zizmor bắt buộc pin SHA) | có (Markdown, zizmor chạy bằng image) |
| `make secrets` | gitleaks trên cây làm việc và toàn bộ lịch sử git | có |
| `make docs-check` | Mọi sơ đồ Mermaid trong tài liệu dựng được (mermaid-cli) | có |
| `make toolchain-check` | `go`/`toolchain` của `go.mod` và `tools/go.mod` khớp nhau, khớp Go đang chạy, thuộc hai bản còn hỗ trợ | không |
| `make test` | Test small, `-race` | không |
| `make test-integration` | Test medium trên lab Compose (`make lab-up`) | có |
| `make proto` | `buf lint`, `buf breaking` với `main` (CI: với commit trước lần push), sinh mã không có diff; `make proto-gen` sinh lại `gen/` | không |
| `make migrate-check` | Chạy migration lên, xuống, lên trên PostgreSQL và ClickHouse thật | có |
| `make content-test` | `siemctl content lint`, `build`, `test` (06-9 mục 7) | có |
| `make e2e` | Compose + kịch bản `loggen` ngắn (F-04, F-07) | có |
| `make vuln` | `govulncheck`, quét image | có |
| `make lab-up`, `make lab-check`, `make lab-down`, `make lab-certs` | Dựng lab rồi kiểm (`scripts/lab-check.sh`: service healthy, cổng, phiên bản, cấu hình bền Kafka), dọn lab kèm volume, sinh CA lab và chứng chỉ mẫu | có |

## 4. Kiểm thử

### 4.1 Theo kích cỡ

Phân loại theo tài nguyên test dùng (cách của Google), song song với phạm vi. Tỉ lệ nhắm khoảng 80% small, 15% medium, 5% large.

| Kích cỡ | Được dùng | Bắt buộc | Chạy |
|---|---|---|---|
| Small | Một tiến trình, không mạng, không ngủ thật | Test dạng bảng, `-race`; `testing/synctest` cho mọi mã có thời gian (lập lịch, watermark, SLA, retry, batch flush, hạn mức, suppression hết hạn) | Mỗi lần push |
| Medium | Một máy, localhost, container | Kafka, ClickHouse, PostgreSQL thật của lab Compose, mỗi test topic, database, schema riêng; không mock cơ sở dữ liệu | Mỗi lần push, song song |
| Large | Nhiều tiến trình, Compose hoặc cụm | E2E với `loggen`; tải; chaos | Mỗi lần push (bản ngắn < 10 phút), đêm (đầy đủ), tuần (tải) |

### 4.2 Kỹ thuật bắt buộc

| Kỹ thuật | Nhắm vào | Chạy |
|---|---|---|
| Fuzz (Go native) | Mỗi parser (syslog 3164/5424, CEF, LEEF, NDJSON, RELP, OTLP), bước parser khai báo, mapper OCSF, bộ biên dịch Sigma → SQL, decoder envelope, đọc `.siempack` | Seed corpus mỗi lần push; 10 phút mỗi target mỗi đêm |
| Property | "Mọi SQL sinh ra có vị từ `tenant_id`" (F-03); `alert_id`, `signal_id` tất định; parse rồi in lại cho cùng giá trị | Mỗi lần push |
| Contract | `buf breaking`, `oasdiff`, golden file OCSF, migration tiến lùi, fixture hợp đồng ext_edr | Mỗi lần push (F-08) |
| Hồi quy phát hiện | Recall và số tín hiệu trên bộ dữ liệu cố định (F-07) | Mỗi lần push chạm `content/` hoặc `internal/detect` |
| Benchmark | Đường nóng: parse, encode, batch insert, khớp luật; `benchstat` so với `main` | commit chạm đường nóng; chặn khi chậm đi quá ngưỡng của F-05 |
| Tải | 50k EPS, p99 tới Kafka (F-06) | Hằng tuần từ Phase 2 |
| Chaos | Kill gateway khi chịu tải, mất broker, ClickHouse chậm, mạng chập chờn, Keeper mất; bất biến "không mất sau Ack" và `missing = 0` | Hằng đêm từ Phase 2; 4 tuần xanh liên tiếp ở Phase 7 |

**Chưa làm:** deterministic simulation testing kiểu FoundationDB, TigerBeetle. mini-siem giao độ bền cho Kafka, ClickHouse, PostgreSQL; phần logic phân tán riêng nhỏ (Ack sau khi ghi, commit offset sau INSERT, `SKIP LOCKED`, outbox). Tiêm lỗi đúng vào các điểm "đã ghi nhưng chưa commit" có hiệu quả hơn. Xét lại nếu Correlation tự viết state store (NC-4 mục 4.2).

### 4.3 Quy tắc

- Test bảo vệ một yêu cầu hay mối đe doạ ghi mã trong tên hoặc comment: `TestQuery_RejectsMissingTenant_F03`, `// T-17`.
- Test chập chờn: cách ly bằng nhãn `flaky` trong 1 chu kỳ, có issue, sửa hoặc xoá trước khi chu kỳ kết thúc. CI báo tỉ lệ chập chờn theo tuần.
- Không `time.Sleep` để chờ điều kiện trong test; dùng `synctest` hoặc thăm dò có hạn.
- Chỉ dùng thư viện chuẩn `testing` và `github.com/google/go-cmp/cmp`; không dùng thư viện assert (quy-tac-code.md mục 11). `t.Fatalf` khi bước sau phụ thuộc bước trước, `t.Errorf` để báo hết các sai khác trong một lần chạy.

## 5. Phát hành và tương thích

### 5.1 Phiên bản

- SemVer 2.0.0 cho binary và image. Trước 1.0 theo phase của `plan.md` (v0.1.0 … v1.0.0-beta.N).
- Gói nội dung có SemVer riêng và khai báo phiên bản phần mềm tối thiểu (06-9 mục 3.1).
- Bản build collector theo phiên bản OTel Collector gốc cộng hậu tố (06-11 mục 3.1).

### 5.2 Nhánh và nhịp

- Sau GA: một bản minor mỗi quý. Mỗi minor có một người chịu trách nhiệm phát hành (release shepherd).
- Cắt `vX.Y.0-rc.0` và nhánh `release-X.Y` từ `main`. Sửa lỗi merge vào `main` trước, rồi backport bằng nhãn `backport release-X.Y` và workflow tự tạo PR cherry-pick. Tag chỉ từ nhánh release.
- Mỗi năm một bản LTS, hỗ trợ bản vá bảo mật ít nhất 12 tháng **(tạm)**, cho khách cài tại chỗ. Ngày hết hỗ trợ ghi trong `RELEASE.md` ngay khi phát hành (CRA, CMP-10).
- Các minor khác: chỉ minor mới nhất và minor trước đó nhận bản vá.

### 5.3 Cam kết tương thích

Ghi trong `RELEASE.md`, theo mẫu Mimir (NC-4 mục 5.1):

| Cam kết | Kiểm bằng |
|---|---|
| API REST `/v1` không phá tương thích trong cùng major | `oasdiff` (F-08) |
| Protobuf trên bus và gRPC nội bộ: chỉ thêm trường số mới | `buf breaking` (F-08) |
| Cờ và cấu hình deprecated giữ qua 2 bản minor, có metric `siem_deprecated_config_in_use{name}` | Test cấu hình; metric |
| Đọc được dữ liệu ghi trong ít nhất 24 tháng (kho, bản lưu Parquet) | Test đọc fixture của các phiên bản cũ; CMP-02 |
| Nâng cấp trực tiếp từ N−1 (minor) và từ LTS trước | E2E nâng cấp trong workflow phát hành |
| Hạ cấp về N−1 chạy được | Migration expand ở N, contract ở N+1; E2E hạ cấp |
| Trong lúc nâng cấp cuốn chiếu, target bản N và N−1 cùng chạy | Test lệch phiên bản ở `test/integration` |
| Tính năng Experimental không có cam kết, tắt mặc định, ghi rõ trong tài liệu | Cờ có tiền tố `experimental.` |

### 5.4 Migration và cờ tính năng

- Đổi lược đồ theo expand → migrate → contract, mỗi bước một bản phát hành.
- Cờ tính năng là cấu hình theo tenant nạp lại lúc chạy (Registry), chia bốn loại: phát hành, thử nghiệm, vận hành (ngắt khẩn cấp), quyền. Mỗi cờ có chủ và ngày dọn; cờ quá hạn dọn là mục nợ TD-xx.

### 5.5 Ghi chú phát hành

`CHANGELOG.md` sinh từ Conventional Commits, người phát hành biên tập lại. Mỗi bản ghi rõ: thay đổi phá tương thích, cấu hình deprecated, migration cần chạy, lỗ hổng đã vá (kèm CVE).

## 6. Vận hành và SRE

### 6.1 SLO và ngân sách lỗi

- SLO ở HLD mục 14. Ngân sách lỗi = 1 − SLO, tính theo cửa sổ 30 ngày trượt.
- **Chính sách ngân sách lỗi (đề xuất):** dùng hết 50% ngân sách trong cửa sổ thì ưu tiên việc độ tin cậy của thành phần đó trong chu kỳ kế tiếp; dùng hết 100% thì ngừng phát hành tính năng của thành phần đó (trừ bản vá) tới khi ngân sách hồi lại. Chính sách cần ddevtk ký trước Phase 7 (mục 9 việc mở 2).
- Mất dữ liệu sau Ack (F-04, `missing > 0` sau ân hạn) hoặc rò tenant (F-03) không tính vào ngân sách: mỗi lần là một sự cố mức cao nhất.

### 6.2 Cảnh báo và runbook

- Mỗi cảnh báo vận hành dẫn tới được một hành động, và có runbook ở `docs/runbooks/<tên-cảnh-báo>.md`. Không có runbook thì không merge luật cảnh báo.
- Khuôn runbook: triệu chứng; ảnh hưởng tới khách; cách xác nhận (truy vấn, dashboard); các bước xử lý theo thứ tự an toàn trước; khi nào gọi người tiếp theo; cách đóng.
- Cảnh báo chia hai mức: **trang** (gọi người ngay: nhận log dừng, `missing > 0`, rò tenant, đĩa sắp đầy) và **vé** (xử lý trong giờ làm việc: luật cần chú ý, chứng chỉ còn 14 ngày).

### 6.3 Sự cố và postmortem

- Postmortem không đổ lỗi ở `docs/postmortem/AAAA-MM-DD-ten.md`, bắt buộc với mọi sự cố mất dữ liệu, rò tenant, hoặc tiêu quá 25% ngân sách lỗi trong một lần, **kể cả khi chưa có khách** (trên lab, trên tenant beta).
- Mỗi hành động theo dõi là một issue có chủ và hạn; hành động biến bài học thành luật máy kiểm (`forbidigo`, test, F-xx) được ưu tiên.
- Sự cố liên quan dữ liệu cá nhân theo runbook thông báo của CMP-08.

### 6.4 Diễn tập và trực

- Mỗi phase kết thúc bằng diễn tập lỗi ghi ở `docs/dien-tap/phase-N.md` (`plan.md` mục 4).
- Từ beta: lịch trực có giới hạn tải (không quá khoảng 25% thời gian một người, theo sách SRE); mỗi ca trực có bàn giao viết.

## 7. An ninh chuỗi cung ứng và SDLC an toàn

### 7.1 Ánh xạ NIST SSDF

SSDF 1.1 (SP 800-218); theo dõi bản 1.2 đang dự thảo (NC-4 mục 6).

| Nhóm SSDF | Hiện vật trong repo |
|---|---|
| PO: chuẩn bị tổ chức | `SECURITY.md`, `quy-tac-code.md`, tài liệu này, đào tạo bảo mật cho người mới |
| PS: bảo vệ phần mềm | Nhánh `main` bảo vệ, review bắt buộc, lịch sử không viết lại; tag ký; `CODEOWNERS`; bí mật CI tối thiểu |
| PW: sản xuất phần mềm an toàn | Mô hình đe doạ STRIDE theo từng LLD (D5); review; `gosec` qua golangci-lint, CodeQL; fuzz; `govulncheck` |
| RV: xử lý lỗ hổng | Chính sách công bố lỗ hổng, GitHub Security Advisories riêng tư, xin CVE, bản vá trên mọi nhánh còn hỗ trợ |

### 7.2 Mức kiểm soát

- **OWASP ASVS 5.0** mức 2 cho API Gateway, IAM, Web Console; mức 3 cho các yêu cầu xác thực và phân quyền của IAM. Tự đánh giá OWASP SAMM mỗi năm.
- **SLSA Build L3** cho image và binary phát hành: build trong reusable workflow, provenance qua attestation của GitHub. Source track: `main` bảo vệ, review bắt buộc.

### 7.3 Hiện vật phát hành

| Hiện vật | Ký | Kèm theo |
|---|---|---|
| Image `mini-siem` (distroless) | cosign keyless (OIDC của CI, ghi vào Rekor) | SBOM CycloneDX và SPDX, provenance SLSA |
| Binary `mini-siem`, `siemctl` (tar cho bản không Internet) | cosign keyless | SBOM, provenance, `SHA256SUMS` |
| Gói nội dung `.siempack` | Ed25519, khoá con của nhà cung cấp (06-9 mục 6) | `keys.json`, `revoked.json` |
| Gói collector (MSI, deb, rpm) | Ký theo nền tảng (Authenticode, GPG kho apt/yum) cộng cosign | SBOM |
| Helm chart | cosign | |

Bản không Internet phải kiểm được chữ ký mà không gọi ra ngoài: gói cài kèm bundle chữ ký Sigstore và gốc tin cậy (mục 9 việc mở 3).

### 7.4 Kiểm soát trong CI

- Pin mọi GitHub Action theo SHA; quyền `GITHUB_TOKEN` mặc định rỗng, mỗi job khai báo quyền cần; quét workflow bằng `zizmor`, `actionlint`.
- `gitleaks` mỗi lần push; `govulncheck` mỗi lần push và hằng ngày trên `main` và mọi nhánh release còn hỗ trợ; quét image (F-09).
- Renovate cập nhật phụ thuộc hằng tuần, gom theo nhóm; phụ thuộc mới phải qua kiểm nguồn gốc (tác giả, số người dùng, giấy phép, lịch sử bảo mật) ghi trong thân commit thêm phụ thuộc.
- OpenSSF Scorecard hằng tuần; điểm giảm là một vé.
- Build với `-trimpath`, `-buildvcs=true`; phiên bản Go cố định ở ba chỗ đi cùng nhau: dòng `toolchain` của `go.mod`, của `tools/go.mod`, và image build trong Dockerfile.
- Giấy phép phụ thuộc kiểm tự động; cấm GPL, AGPL trong binary phát hành **(tạm)**, mọi ngoại lệ cần ADR.

### 7.5 Xử lý lỗ hổng

- `SECURITY.md`: kênh báo riêng tư, cam kết phản hồi trong 2 ngày làm việc, đánh giá trong 7 ngày.
- Lỗ hổng bị khai thác: quy trình đủ để cảnh báo sớm trong 24 giờ và thông báo trong 72 giờ như CRA yêu cầu (CMP-10), dù chưa bán vào EU, vì khách SOC lớn sẽ hỏi.
- Bản vá phát hành trên mọi nhánh còn hỗ trợ; ghi chú phát hành ghi CVE, mức CVSS, cách giảm thiểu khi chưa nâng.

## 8. CI

| Khi | Việc | Chặn |
|---|---|---|
| Mỗi lần push | `make lint`, `make test`, `make test-integration`, `make proto`, `make migrate-check`, `make content-test` (khi chạm `content/`), `make e2e` (bản ngắn), `gitleaks`, `govulncheck`, build image, kiểm toolchain còn hỗ trợ | có |
| Mỗi lần push chạm đường nóng | Benchmark, `benchstat` so với `main` | có, khi vượt ngưỡng F-05 |
| Hằng đêm | Fuzz 10 phút mỗi target; E2E đầy đủ; chaos (từ Phase 2); `govulncheck` mọi nhánh còn hỗ trợ | mở vé |
| Hằng tuần | Tải 50k EPS (từ Phase 2); OpenSSF Scorecard; Renovate; báo cáo test chập chờn | mở vé |
| Phát hành | Build có provenance, ký, SBOM, E2E nâng cấp và hạ cấp, ký và đăng gói nội dung, đăng Helm chart | có |

Phase 0 chỉ có các bước đã có lệnh (mục 3.5); các bước khác của hàng "Mỗi lần push" thêm vào `make check` khi phase tạo ra lệnh tương ứng. Công cụ Go ghim trong `tools/go.mod`; công cụ khác chạy bằng image ghim digest khai ở đầu Makefile. Workflow `.github/workflows/ci.yml` chỉ gọi `make check`.

`make check` chạy được trên máy dev và là đúng tập lệnh mà CI gọi khi push lên `main`, để "xanh ở máy" nghĩa là "xanh ở CI".

## 9. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | ~~Khi nhóm chỉ có một kỹ sư: ai đóng vai người duyệt thứ hai, người duyệt vận hành và người duyệt CODEOWNERS.~~ Đã chốt 12/12/2026: Claude là tác giả, ddevtk duyệt mọi thứ, không CODEOWNERS (mục 3.4) | Xong |
| 2 | Chính sách ngân sách lỗi (mục 6.1) cần ddevtk ký | Trước Phase 7 |
| 3 | Cách kiểm chữ ký cosign khi không có Internet (bundle Sigstore, gốc tin cậy đóng kèm); thử trên bản cài không Internet | Phase 7 |
| 4 | Thời hạn hỗ trợ LTS (12 tháng là tạm); đối chiếu chính sách của Grafana, Elastic khi có nguồn | Trước 1.0 |
| 5 | Danh sách giấy phép bị cấm trong binary phát hành cần pháp chế xác nhận | Phase 1 |
| 6 | ~~Đối chiếu tài liệu này với Claude Doc "Quy trình xây dựng sản phẩm end to end" (vòng đời, DoD, quản lý thay đổi) và sửa chỗ lệch.~~ Xong 13/12/2026: danh sách lệch và chỗ Claude Doc cần sửa ở ticket `.scratch/phase-1/issues/14-doi-chieu-quy-trinh.md` | Xong |
| 7 | Bật báo lỗ hổng riêng tư của GitHub (`SECURITY.md`); GitHub chỉ cho bật trên repo public, repo đang private | Khi repo chuyển public |
