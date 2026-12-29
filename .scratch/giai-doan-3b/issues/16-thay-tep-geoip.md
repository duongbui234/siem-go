# 16: Thay tệp GeoIP khi đang chạy, tải mỗi tháng, tệp hỏng thì giữ cũ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** enrich, siemctl, monitor, web
**Thiết kế:** mục 3B.3; G3B-6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/16-doi-khi-dang-doc.md`, đổi con trỏ nguyên tử, vì sao không `mmap`

**What to build:** `siemctl content update geoip` và việc tải mỗi tháng (tắt được, lệnh cài nói rõ); kiểm tệp mới rồi mới đổi; trang sức khoẻ báo thiếu, hỏng, cũ quá 60 ngày; trang hiện vị trí có liên kết DB-IP.

**Blocked by:** 15

**Kiểm nhanh:** cắt đôi tệp GeoIP rồi gửi 10.000 dòng: đủ 10.000

- [ ] `TestEnrich_TruncatedFile_INV15`: cắt ở 20 vị trí, log vẫn vào
- [ ] `TestEnrich_SwapUnderLoad` chạy với `-race`
- [ ] Số dải giảm quá nửa thì giữ tệp cũ
- [ ] Tải theo luật T-37: chặn địa chỉ trỏ vào trong; trần 512 MB
- [ ] Không IP nào trong log bị gửi đi; `docs/mo-hinh-de-doa.md` có đường ra mới
