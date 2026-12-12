# ADR-0009. Không agent riêng ở 1.0; collector OTel quản lý bằng OpAMP sau 1.0

- **Trạng thái:** Chấp nhận (ddevtk, 12/12/2026). Thay lựa chọn tạm "Vector làm edge collector" của HLD 0.1 (ĐH#5, chưa từng thành ADR).
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** Chấp nhận, nội dung không đổi. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q12.

## Bối cảnh và vấn đề

Wazuh mạnh vì có agent riêng: thu log, FIM, inventory, SCA, phản ứng, quản lý tập trung (NC-2). Câu hỏi là mini-siem có viết agent riêng không, và nếu không thì log từ máy chủ và máy trạm của khách vào bằng gì, có Ack đầu-cuối và không mất khi gateway quá tải. Phía endpoint, ACME đã có ext_edr (agent EDR Windows của nhóm khác), gửi cảnh báo sang mini-siem qua CEF (06-2).

## Yếu tố quyết định

- Lõi SIEM (nhận, chuẩn hoá, kho, phát hiện, cảnh báo) phải xong trước 1.0; agent riêng là một sản phẩm nữa, đa nền tảng, có quyền cao trên máy khách.
- "Không mất sau Ack" phải đúng tới tận nguồn: collector cần đệm đĩa và gửi lại khi gateway trả 503.
- Quản lý đội collector (cấu hình, phiên bản, sức khoẻ) là nhu cầu thật của MSSP.
- Không trùng việc với ext_edr.

## Phương án đã cân nhắc

1. Không agent riêng ở 1.0; dùng collector chuẩn (OpenTelemetry Collector khuyến nghị, Fluent Bit, rsyslog) với cấu hình mẫu đã kiểm thử; sau 1.0, một bản build OTel Collector quản lý bằng OpAMP (Fleet Manager).
2. Viết agent riêng kiểu Wazuh ngay từ đầu.
3. Vector làm collector chuẩn (HLD 0.1).
4. Không bao giờ có collector được quản lý.

## Quyết định

Chọn **phương án 1**, chi tiết ở [06-11](../06-thiet-ke-chi-tiet/06-11-quan-ly-collector.md):

- Từ Phase 2: Ingest Gateway nhận OTLP/HTTP logs và HTTP NDJSON có số thứ tự; cấu hình mẫu OTel Collector (filelog, windowseventlog, `file_storage`, hàng đợi đĩa, thử lại không giới hạn) kiểm bằng bộ ca của 06-11 mục 2.3 (VM-6).
- Phase 9 (sau 1.0): "mini-siem collector" là bản build OTel Collector rút gọn chạy dưới OpAMP Supervisor; Fleet Manager là máy chủ OpAMP; đăng ký bằng token và CSR qua HTTPS riêng.
- Endpoint EDR, phản ứng, quét lỗ hổng: dùng ext_edr. FIM và inventory xét sau 1.0.

### Hệ quả

- Tốt: không phải viết, ký, phát hành agent đa nền tảng trước 1.0; tập trung vào lõi SIEM.
- Tốt: OTel Collector có vị trí đọc bền, hàng đợi đĩa, và giao thức quản lý mở; khách đã dùng OTel thì không cài thêm gì.
- Xấu: trước Phase 9, khách tự triển khai và cấu hình collector; mini-siem chỉ cấp cấu hình mẫu và tài liệu.
- Xấu: OpAMP còn Beta, Supervisor alpha, chưa nâng cấp gói và chưa restart trên Windows (NC-3 mục 4.4); Phase 9 phải bù bằng trình cài riêng tới khi upstream có.
- Xấu: cấu hình mặc định của OTel Collector có thể mất dữ liệu (hàng đợi trong RAM, bỏ batch sau 300 s); cấu hình mẫu phải sửa các chỗ đó và tài liệu phải nói rõ.

### Xác nhận

- Job CI hằng đêm chạy bộ ca 06-11 mục 2.3 với cấu hình mẫu trong `deploy/collector/`: gateway trả 503 trong 30 phút, `kill -9` collector, xoay vòng tệp, đầy đĩa; đối soát `missing = 0`.
- Test tương thích kênh OTLP/HTTP của Ingest Gateway với exporter `otlphttp` của phiên bản OTel Collector đã ghim.
- Từ Phase 9: test T-14 (cấu hình có exporter trỏ ra ngoài bị Fleet Manager từ chối).

## Ưu nhược của từng phương án

### Collector chuẩn, OpAMP sau 1.0

- Ưu: tận dụng hệ sinh thái OTel; không chặn lõi SIEM.
- Nhược: quản lý đội đến muộn; phụ thuộc tiến độ upstream của OpAMP.

### Agent riêng kiểu Wazuh

- Ưu: kiểm soát toàn bộ; FIM, SCA, phản ứng trong một gói.
- Nhược: một sản phẩm nữa, đa nền tảng, quyền cao; trùng ext_edr; chặn lõi SIEM nhiều tháng.

### Vector

- Ưu: nhanh, cấu hình gọn, VRL mạnh.
- Nhược: nguồn `syslog` không có Ack đầu-cuối; không có giao thức quản lý đội (NC-3 mục 4.3).

### Không bao giờ quản lý collector

- Ưu: không phải làm gì.
- Nhược: MSSP phải tự quản lý hàng trăm collector; mất lợi thế so với Wazuh.

## Thông tin thêm

- [NC-2](../nghien-cuu/2026-12-11-wazuh-kien-truc-va-codebase.md), [NC-3 mục 4](../nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md), HLD mục 4, 8.14; kiến trúc tổng thể mục 9.
- Xét lại thời điểm bỏ trình cài riêng khi Supervisor hỗ trợ packages (06-11 việc mở 1).
