# ADR-0005. Một binary, nhiều target

- **Trạng thái:** Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** Chấp nhận, nội dung không đổi. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q8.

## Bối cảnh và vấn đề

HLD có khoảng 15 container (Ingest Gateway, Normalizer, Event Sink, Detection Scheduler, Detection Matcher, Alert & Case, Event Search, Registry, Content Service, IAM, Integration, Archiver, Platform Monitor, sau này Correlation, Fleet Manager). Sản phẩm phải chạy ở ba hình thức: lab một máy, bản tại chỗ ở khách với đội vận hành nhỏ, và SaaS nhiều tenant trên Kubernetes (HLD mục 17). Câu hỏi là đóng gói các container thành một hay nhiều binary và image.

## Yếu tố quyết định

- Khách tại chỗ vận hành ít thứ nhất có thể: một image, một số phiên bản, một SBOM, một chữ ký (NFR-16: cài tại chỗ ≤ 30 phút).
- SaaS cần chia tải từng thành phần độc lập.
- Ranh giới giữa container phải giữ được dù chung binary.
- Bề mặt tấn công của mỗi tiến trình.

## Phương án đã cân nhắc

1. Một binary `mini-siem`, chọn vai trò bằng `-target=<tên>|<nhóm>|all` (mẫu Mimir, Loki, Tempo, Temporal).
2. Mỗi container một binary và một image (mẫu Kubernetes; ext_edr đang làm vậy).

## Quyết định

Chọn **một binary `mini-siem` nhiều target**:

- Target là tên container dạng kebab (`ingest-gateway`, `detection-matcher`…, HLD mục 7). Nhóm `ingest`, `pipeline`, `control` cho bản tại chỗ, `all` cho lab và test e2e (HLD mục 17).
- `internal/app` đăng ký target, nhóm và phụ thuộc giữa module; chỉ khởi tạo module của các target đang chạy, để tiến trình không mở cổng hay kết nối của target khác.
- Ranh giới giữa container giữ bằng `depguard` như khi tách binary.
- `siemctl` (CLI quản trị) và `loggen` là binary riêng vì người dùng và vòng đời khác.

### Hệ quả

- Tốt: một image distroless, một SBOM, một chữ ký, một số phiên bản cho cả hệ thống; khách tại chỗ chạy ba tiến trình theo nhóm thay vì mười lăm.
- Tốt: cùng binary chạy microservices trên Kubernetes; profile chỉ khác ở cờ `-target`.
- Xấu: lỗ hổng trong phụ thuộc của bất kỳ module nào nằm trong mọi tiến trình; giảm thiểu bằng chỉ khởi tạo module của target đang chạy, và `govulncheck` báo theo đường gọi thật.
- Xấu: image lớn hơn image của từng container.
- Xấu: các container không có vòng đời phát hành riêng; mọi target lên phiên bản cùng nhau.

### Xác nhận

- `depguard`: chỉ `internal/app` import mọi `internal/<container>`; container không import nhau (F-01).
- Test trong `internal/app`: với mỗi target, khởi động với phụ thuộc giả và kiểm chỉ đúng các cổng và kết nối của target đó được mở.
- F-10: danh sách container trong `workspace.dsl` khớp danh sách target đăng ký trong `internal/app` (sửa F-10 từ "khớp `cmd/`").

## Ưu nhược của từng phương án

### Một binary nhiều target

- Ưu: vận hành và chuỗi cung ứng đơn giản cho bản tại chỗ; Mimir, Loki, Tempo, Temporal, Teleport đều chọn (NC-4 mục 3.2).
- Nhược: bề mặt tấn công chung; phát hành cùng nhịp. Mimir ghi rõ chế độ khối `-target=all` không dành cho quy mô lớn; mini-siem chỉ dùng `all` cho lab.

### Mỗi container một binary

- Ưu: image nhỏ, bề mặt tấn công riêng; hợp khi các thành phần có vòng đời và nơi chạy khác hẳn nhau (Kubernetes: control plane và node).
- Nhược: khách tại chỗ quản lý mười lăm image và phiên bản; mười lăm SBOM và chữ ký.

## Thông tin thêm

- [NC-4 mục 3](../nghien-cuu/2026-12-11-quy-trinh-ky-thuat-va-rang-buoc.md), HLD mục 7, 17, 18; [quy-trinh-ky-thuat.md mục 3](../quy-trinh-ky-thuat.md#3-tổ-chức-codebase).
- Xét lại nếu một thành phần cần nơi chạy khác hẳn (ví dụ chạy ở mạng khách), như collector đã được tách (ADR-0009).
