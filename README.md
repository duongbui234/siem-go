# mini-siem

SIEM đa tenant viết bằng Go: nhận log và sự kiện bảo mật của nhiều khách hàng (tenant), chuẩn hoá về OCSF, lưu trữ, tra cứu, phát hiện tấn công và quản lý cảnh báo, vụ việc. Nhận thêm cảnh báo từ ext_edr.

Sản phẩm đang ở **Phase 1 (Lát cắt mỏng)**: một dòng log đi từ `loggen` qua syslog TLS tới cảnh báo đọc được qua API. Phase 0 (yêu cầu, kiến trúc, quyết định nền) đã xong 12/12/2026. Kế hoạch phase, tài liệu bắt buộc và cách làm việc ở [`docs/plan.md`](docs/plan.md); việc cụ thể từng phase ở [`docs/07-ke-hoach-trien-khai.md`](docs/07-ke-hoach-trien-khai.md).

## Nguyên tắc nền

- **Tenant lấy từ danh tính kết nối** (chứng chỉ mTLS hoặc token), không bao giờ từ nội dung log.
- **Không mất dữ liệu sau Ack:** chỉ xác nhận cho nguồn sau khi Kafka đã ghi; kiểm toán số lượng theo tenant.
- **Một kho sự kiện:** ClickHouse; PostgreSQL làm kho điều khiển (tenant, nguồn, cảnh báo, vụ việc).
- **Lược đồ OCSF** có phiên bản; thay đổi chạm hợp đồng đi qua RFC và ADR.

Các quyết định này sẽ thành ADR-0001 đến 0004 trong `docs/adr/`.

## Kiến trúc đích

```text
nguồn log của tenant ─┐  syslog UDP/TCP/TLS · RELP · HTTP
ext_edr (CEF/LEEF) ───┤
                      ▼
               Ingest Gateway ── tenant từ mTLS/token ── Tenant & Source Registry
                      │ ingest.raw
                      ▼
                 Normalizer: parse → OCSF → GeoIP/IoC
                      │ events.norm
          ┌───────────┴─────────────┐
     Event Sink → ClickHouse    Detection Engine ── alert ──► Alert & Case Service
                      │                                          (PostgreSQL)
                 Event Search ─┐                                     │
                               └──── API Gateway + Identity & Access ┘
                                              │
                                         Web Console
```

Kiến trúc backend chi tiết (container, luồng có nhánh lỗi, topic Kafka, lược đồ ClickHouse và PostgreSQL, giao diện, HA, bảo mật) ở [`docs/03-kien-truc-backend.md`](docs/03-kien-truc-backend.md); thiết kế chi tiết từng thành phần ở [`docs/06-thiet-ke-chi-tiet/`](docs/06-thiet-ke-chi-tiet/README.md). Sơ đồ C4 dạng mã sẽ nằm ở `docs/kien-truc/workspace.dsl` (Phase 0).

## Lộ trình

| Phase | Nội dung | Phiên bản |
|---|---|---|
| 0 | Nền: PRD, NFR, C4, mô hình tenant, mô hình đe doạ, 4 ADR đầu, CI, lab | |
| 1 | Lát cắt mỏng: syslog TLS → sshd → ClickHouse → 1 luật → cảnh báo | v0.1.0 |
| 2 | Nhận log đầy đủ, hạn mức theo tenant | v0.2.0 |
| 3 | Chuẩn hoá OCSF và kho | v0.3.0 |
| 4 | Truy cập và tra cứu | v0.4.0 |
| 5 | Phát hiện | v0.5.0 |
| 6 | Cảnh báo, vụ việc, hợp đồng ext_edr | v0.6.0 |
| 7 | Vận hành và beta | v1.0.0-beta.N |
| 8 | GA | v1.0.0 |

## Hiện có

| Thành phần | Việc | Trạng thái |
|---|---|---|
| `loggen` | Sinh log 4 nguồn (sshd, nginx, Sysmon, firewall CEF), 4 kịch bản tấn công kèm ground truth; dùng để kiểm thử tải và chất lượng phát hiện | Có, nợ TD-02 |

## Chạy thử

Nếu dùng Docker, bắt đầu với [bài học Docker qua mini-siem gồm 21 mục](docs/docker-mini-siem.md). Đọc mục 9 và 14 trước khi tạo lại Kafka hoặc dọn lab để tránh mất dữ liệu.

Cần Go 1.25+.

```sh
make            # xem các lệnh
make check      # gofmt + vet + test -race
make loggen     # sinh log mẫu 10 giây

go run ./cmd/loggen -h
go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
```

## Đóng góp

Làm một người nên commit thẳng `main`, không nhánh, không PR; `make check` xanh trước mỗi commit, commit theo Conventional Commits. Quy ước đầy đủ ở [`CLAUDE.md`](CLAUDE.md) và [`docs/plan.md`](docs/plan.md). Báo lỗ hổng theo [`SECURITY.md`](SECURITY.md).

## Giấy phép

Độc quyền, mọi quyền được bảo lưu ([`LICENSE`](LICENSE)). Đây là giấy phép tạm trong lúc chờ luật sư; không có quyền sử dụng nào được cấp.
