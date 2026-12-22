# 14: Đối chiếu quy trình kỹ thuật với Claude Doc quy trình

**Status:** ready-for-human
**Loại:** docs
**Khu vực:** ops

**What to build:** Quy trình kỹ thuật trong repo khớp với Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end" về vòng đời, DoD, quản lý thay đổi; chỗ lệch được sửa ở một phía, có ghi lý do.

**Blocked by:** None (can start immediately)

- [x] Đọc Claude Doc quy trình, liệt kê chỗ lệch với quy trình kỹ thuật và `plan.md`
- [x] Sửa phía repo (dòng Thay đổi) hoặc ghi lại chỗ Claude Doc cần sửa để ddevtk quyết
- [x] Đóng việc mở 6 của quy trình kỹ thuật

## Comments

**13/12/2026, Claude.** Đọc Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end" (rev 11, cập nhật 11/12/2026, chỉ đọc) và đối chiếu với `docs/quy-trinh-ky-thuat.md`, `docs/plan.md`, `docs/07-ke-hoach-trien-khai.md`, `docs/no-ky-thuat.md`, `CLAUDE.md`. Claude Doc viết ngày 11/12, trước các quyết định của ddevtk ngày 12/12 (commit thẳng `main`, `.scratch/`, lab Compose thay testcontainers, ddevtk duyệt duy nhất), nên phần lớn chỗ lệch là Claude Doc cũ hơn repo.

Status để `ready-for-human`: ba tiêu chí đã làm, còn câu hỏi Q1–Q3 và việc sửa Claude Doc là của ddevtk (agent không sửa Claude Doc).

### Đã sửa phía repo

| Chỗ | Lệch | Sửa |
|---|---|---|
| `07` mục 1, 6 (việc 1.4), 16, 18 | Còn "issue GitHub", "PR", "CI mỗi PR", "medium với testcontainers"; nghiệm thu 0.10 nói không còn tài liệu nào đòi PR | Commit thẳng `main`, ticket `.scratch/`, "CI mỗi lần push", lab Compose qua `testkit`; dòng Thay đổi 13/12/2026 (5) |
| `plan.md` mục 6 | DoD mức commit thiếu so với Claude Doc 8.1: metric, log có cấu trúc, không log bí mật ở INFO, comment tiếng Việt, checklist bảo mật 6 dòng (trước nằm trong mẫu PR, mẫu PR đã bỏ 12/12) | Thêm vào "Việc xong khi"; sáu điểm ghi ở Comments của ticket. DoD mức phase và phát hành trỏ về Claude Doc 8.2, 8.3 |
| `plan.md` mục 5 | Thiếu ba câu hỏi trước khi nhận tính năng mới (Claude Doc 6.1) | Thêm một dòng |
| `quy-trinh-ky-thuat.md` mục 9 | Việc mở 6 | Đóng, dòng Thay đổi 13/12/2026 (9) |

Khớp, không cần sửa: vòng đời 6 giai đoạn và G1–G5 (`plan.md` mục 2); 5 loại thay đổi của Claude Doc 6.1 ứng với 3 bậc của quy trình kỹ thuật 2.1 (nhỏ → bậc 0; thêm thành phần cùng loại → bậc 1; chạm hợp đồng, kiến trúc, bảo mật → bậc 2); RFC rồi ADR, ADR không sửa; expand, migrate, contract; tuần cứng hoá, 20% cho nợ; mã NFR/T/ADR/TD/F; dòng Thay đổi và Việc còn mở.

### Chỗ Claude Doc cần sửa (cũ hơn repo), để ddevtk sửa

1. Mục 1, bảng "Những chỗ trong repo phải sửa": đã làm hết ở Phase 0 (`plan.md` mục 9); "làm thành một PR" thành "đã làm 12/12/2026".
2. Mục 3.1: D6 có 10 ADR Chấp nhận (không phải 4); thêm hàng KT, HLD, QT, KH, LLD như `plan.md` mục 3.
3. Mục 4: thiếu Phase 9 (collector có quản lý, sau 1.0); Phase 3 nay gồm gói nội dung có chữ ký, Content Service (ADR-0008).
4. Mục 5.1: milestone, issue và nhãn GitHub thành `.scratch/phase-N/` với dòng `Status:`, `Loại:`, `Khu vực:` (`plan.md` mục 5).
5. Mục 5.2: trunk-based, nhánh ngắn, squash merge qua PR thành commit thẳng `main`, push sau commit xanh; quay lại PR khi có người thứ hai (quy trình kỹ thuật 3.4).
6. Mục 5.3: cổng "PR" và "main" gộp thành "mỗi lần push" (quy trình kỹ thuật 8); "testcontainers" thành lab Compose qua `testkit`.
7. Mục 5.4: integration chạy mỗi lần push (không phải sau merge); fuzz chạy seed corpus mỗi lần push, 10 phút mỗi target hằng đêm.
8. Mục 5.5: "checklist 6 dòng trong mẫu PR" thành Comments của ticket (`plan.md` mục 6).
9. Mục 5.7: "LLD merge trong PR riêng" thành "commit riêng"; tự duyệt 3 câu thay bằng 11 tiêu chí đủ thiết kế trong khuôn `docs/mau/lld.md`.
10. Mục 6.2, hàng Envelope Kafka: envelope trên bus là protobuf, quy tắc là "chỉ thêm trường số mới", kiểm bằng `buf breaking` (quy trình kỹ thuật 5.3), không phải JSON có `schema_version`.
11. Mục 7.1: mã TD khác repo. Claude Doc TD-03 là "chưa có tương quan luồng"; repo TD-03 là Compose một node (`07` mục 15). Bảng mẫu nên trỏ về `docs/no-ky-thuat.md` thay vì chép.
12. Mục 7.4: repo có F-01..F-12 (`07` mục 17): F-10 kiểm thêm danh sách target, thêm F-11 (T-17), F-12 (`missing = 0`). Mẫu checklist 8.4 ghi "F-01 đến F-10".
13. Mục 8.4: "mô tả milestone hoặc `docs/phase/phase-N.md`" thành `.scratch/phase-N/spec.md`.
14. Mục 9.2, 9.3: việc của Phase 0 đã xong; việc mở 2 (con số trong NFR) đã chốt.

### Câu hỏi cho ddevtk

- **Q1 (người duyệt ngoài).** Claude Doc cổng G2, mục 1 và việc mở 3 đòi một người ngoài review D4, D5, và người rà soát bảo mật ở G5. Quy trình kỹ thuật 3.4 và việc mở 1 (chốt 12/12) để ddevtk duyệt mọi thứ. Phase 0 đã qua G2 mà D4, D5 chưa có người ngoài review. Giữ yêu cầu người ngoài (ghi G2 thành nợ có hạn) hay bỏ khỏi Claude Doc? Đề xuất: bỏ ở G2, giữ ở G5 vì `plan.md` Phase 8 đã có "rà soát bảo mật độc lập".
- **Q2 (sổ nợ).** Mức nợ hai nơi định nghĩa khác nhau. Claude Doc 7.1: Đỏ là rủi ro mất hoặc lộ dữ liệu, hoặc chặn thoát phase hiện tại; Vàng là làm chậm việc hằng tuần. `docs/no-ky-thuat.md` (duyệt ở ticket 10 Phase 0): Đỏ chặn phase ở cột "Trả ở", Vàng trả trước 1.0. Claude Doc còn có cột lãi, gốc và mục 7.3 "điều kiện bắt buộc trả" mà repo không có. Đề xuất: giữ cột của repo, thêm 7.3 vào đầu `docs/no-ky-thuat.md`, sửa Claude Doc trỏ về repo.
- **Q3 (cam kết ngừng hỗ trợ và tải).** Claude Doc 6.3 có "giữ ít nhất 2 minor **hoặc 90 ngày**, tuỳ cái nào dài hơn", header `Deprecation`/`Sunset` (RFC 8594), metric dùng theo tenant, và "dữ liệu đã lưu luôn đọc được suốt thời gian lưu của gói". Quy trình kỹ thuật 5.3 chỉ có 2 minor, metric `siem_deprecated_config_in_use` và "đọc được dữ liệu 24 tháng". Claude Doc 5.3 còn có tải ngắn 20.000 EPS mỗi đêm mà quy trình kỹ thuật 8 không có (chỉ tải 50k hằng tuần). Có đưa các mục này vào quy trình kỹ thuật không? Đây là cam kết với khách nên agent không tự thêm.

Kiểm: `make check` xanh (exit 0; markdownlint 0 lỗi sau khi bắt được MD012 trong chính ticket này). Grep lại `PR\b`, `testcontainers` trong `07`: chỉ còn dòng Thay đổi, nghiệm thu 0.10 nói về việc bỏ PR (việc 1.4 còn "Kafka testcontainers", đã sửa).

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`. Ba việc đã xong. Câu Q1–Q3 và danh sách sửa Claude Doc nói về quy trình của sản phẩm thương mại, đã hết hiệu lực theo ADR-0011 (Đề xuất).
