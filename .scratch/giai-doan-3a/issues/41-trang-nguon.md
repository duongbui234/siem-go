# 41: Trang nguồn

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, source
**Thiết kế:** mục 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0046](../../../docs/adr/0046-tai-khoan-rieng-cho-api.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.10, 4
**Bài học:** `docs/bai-hoc/giai-doan-3a/41-hien-bi-mat-mot-lan.md`, hiện một bí mật đúng một lần mà không để nó nằm trong lịch sử, bộ đệm hay log

**What to build:** Thêm một máy gửi log từ trình duyệt: tạo nguồn, chép token hiện một lần, chép mẫu cấu hình, rồi thấy nó bắt đầu gửi.

**Blocked by:** 27 (LLD 09)

**Kiểm nhanh:** tạo một nguồn ở `/sources`, gửi một dòng bằng token đó, thấy nó đổi sang "đang gửi"

- [ ] Token hiện đúng một lần; tải lại trang thì không còn; phản hồi có `Cache-Control: no-store`; F-11 không thấy nó ở log hay kiểm toán
- [ ] Lần gửi cuối, tỉ lệ `parse_error`, và "gửi không có mã lô" cho từng nguồn; nguồn ngoài phạm vi thì không thấy
- [ ] Tạo, sửa nguồn, thu hồi token dùng chung hàm với `siemctl`, nên quy tắc và dòng kiểm toán giống nhau
- [ ] Quyền mới của `siem_api` ở bảng nguồn và token đúng ADR-0046; `siem_app` vẫn chỉ đọc (T-05)
- [ ] `TestWeb_EvilStrings_T04`, chạy được khi tắt JavaScript
- [ ] "Gửi không có mã lô" đi qua `siem.source_stats` do `app` ghi (`ingest` không import `pgx`); giờ gửi cuối đọc `source_seen`
- [ ] Thu hồi token là một chiều (trigger); T-05 trong mô hình đe doạ sửa theo
