# ADR-0008. Nội dung là gói có phiên bản và chữ ký

- **Trạng thái:** Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (3):** Chấp nhận; ghim hai khoá gốc (đang dùng và dự phòng) để mất hay lộ một khoá không buộc phát hành gấp. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q11; 06-9 mục 6.

**Thay đổi 12/12/2026 (2):** thêm chữ ký tách miền, `sequence` chống quay lui khi nhập, chỉ mục kênh có hạn, đóng gói tất định và giải nén có giới hạn vào mục Quyết định và Xác nhận. ADR còn ở trạng thái Đề xuất nên sửa thẳng. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) mục 6 (nano phát hành gói nội dung có chữ ký theo cùng hướng, đã chạy thật).

## Bối cảnh và vấn đề

Parser, luật, ánh xạ Sigma, danh sách tham chiếu và GeoIP đổi nhanh hơn phần mềm: một firewall đổi định dạng log, một lỗ hổng mới cần luật trong ngày. HLD 0.1 để parser là mã Go trong Normalizer và luật trong PostgreSQL của Detection; đổi parser cần bản phát hành phần mềm, và không có cách đóng gói nội dung cho khách tại chỗ không có Internet. Wazuh tách ruleset khỏi phần mềm (NC-2); Google SecOps, Sentinel, Elastic có content hub và ghi đè theo tenant (NC-1 mục 7.2).

## Yếu tố quyết định

- NFR-14: nội dung mới áp dụng trong ≤ 5 phút, không khởi động lại, không mất sự kiện.
- T-13: gói nội dung giả mạo hoặc bị sửa có thể chèn luật độc hoặc tắt phát hiện.
- Bản cài không Internet phải cập nhật được nội dung.
- Tenant và tổ chức MSSP ghi đè được tham số mà vẫn nhận cập nhật của nhà cung cấp.

## Phương án đã cân nhắc

1. Gói nội dung `.siempack` có phiên bản, chữ ký Ed25519, test đi kèm; Content Service phân phối; parser khai báo trên các bước có sẵn bằng Go.
2. Parser và luật biên dịch cứng trong binary (HLD 0.1).
3. Parser viết bằng ngôn ngữ nhúng (VRL, Lua, WASM) do nội dung cung cấp.

## Quyết định

Chọn **gói nội dung có phiên bản và chữ ký**, chi tiết ở [06-9](../06-thiet-ke-chi-tiet/06-9-quan-ly-noi-dung.md):

- Ba nhà phát hành (nhà cung cấp, tổ chức MSSP, tenant), mỗi bên một khoá ký. Binary ghim **hai** khoá công khai gốc của nhà cung cấp: khoá đang dùng và khoá dự phòng. Khoá bí mật gốc giữ ngoại tuyến, ngoài repo. Xoay khoá gốc: ký `keys.json` mới bằng khoá dự phòng, bản phát hành sau ghim cặp mới; không cần phát hành gấp khi mất hay lộ một khoá.
- Parser là khai báo (bước tách định dạng viết bằng Go, theo phiên bản phần mềm; phần riêng từng nguồn là nội dung), không chạy mã tuỳ ý.
- Tenant ghi đè tham số trong khoảng cho phép; đổi logic phải tách nhánh.
- Kích hoạt có kiểm toán, quay lui được, áp dụng ở ranh giới lô; tiến trình lưu bản cục bộ để chạy khi Content Service chết.
- Chữ ký Ed25519 có tách miền theo loại tệp (gói, chỉ mục kênh, danh sách khoá, GeoIP).
- Chống quay lui ngay từ 1.0 bằng `sequence` tăng dần theo `(publisher, name)`: **nhập** chặn bản cũ và bản ký lại cùng số; **kích hoạt** bản cũ đã nhập vẫn được, cần quyền `content:rollback`. Chỉ mục kênh trực tuyến có `expires_at` chống đóng băng. TUF vẫn là hướng sau 1.0.
- Gói đóng tất định; giải nén chỉ nhận tệp thường ở đường dẫn tương đối sạch.

### Hệ quả

- Tốt: phát hành luật và parser không cần bản phần mềm; bản không Internet nhập tệp `.siempack`.
- Tốt: mọi thứ chạy trong đường xử lý có nguồn gốc kiểm được (QT-5).
- Xấu: thêm một container (Content Service), một định dạng, một quy trình ký và quản lý khoá.
- Xấu: ngữ pháp parser khai báo phải đủ mạnh cho nguồn khó (nhiều dòng, Windows XML); thiết kế bằng RFC ở Phase 3 (06-9 việc mở 1).
- Xấu: Normalizer cũ đọc gói mới có thể không biên dịch được; cần `requires.mini_siem` và báo lỗi một phần.

### Xác nhận

- Test T-13: gói sửa một byte, gói thêm tệp ngoài manifest, gói ký bằng khoá tenant khác đều bị từ chối.
- Test T-13: gói `sequence` cũ chưa từng nhập, gói ký lại cùng `sequence` với nội dung khác, chữ ký của loại tệp khác, mục tar là symlink hoặc chứa `..` đều bị từ chối (06-9 mục 12 tiêu chí 8–10).
- CI phát hành: build hai lần từ cùng commit cho cùng SHA-256.
- CI nội dung (06-9 mục 7) chặn merge khi luật thiếu test, MITRE, `risk_score`.
- Test e2e kích hoạt gói mới khi `loggen` chạy 50k EPS: không mất sự kiện (F-04), áp xong ≤ 5 phút (NFR-14).

## Ưu nhược của từng phương án

### Gói có chữ ký

- Ưu: tách nhịp nội dung khỏi phần mềm; kiểm được nguồn gốc; dùng được khi không có Internet.
- Nhược: thêm thành phần và quy trình khoá.

### Biên dịch cứng

- Ưu: đơn giản, kiểm kiểu lúc biên dịch.
- Nhược: mỗi parser mới là một bản phát hành; khách tại chỗ chậm nhận luật.

### Ngôn ngữ nhúng

- Ưu: linh hoạt nhất.
- Nhược: chạy mã do bên ngoài cung cấp trong đường xử lý của mọi tenant; khó giới hạn tài nguyên (T-09, T-13); thêm runtime.

## Thông tin thêm

- [NC-1 mục 7.2](../nghien-cuu/2026-12-11-kien-truc-siem-hang-dau.md), [NC-2](../nghien-cuu/2026-12-11-wazuh-kien-truc-va-codebase.md), HLD mục 4, 8.2, 8.12.
