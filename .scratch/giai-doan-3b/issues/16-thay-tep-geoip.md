# 16: Thay tệp GeoIP khi đang chạy, tải mỗi tháng, tệp hỏng thì giữ cũ

**Status:** done
**Loại:** feat
**Khu vực:** enrich, siemctl, monitor, web
**Thiết kế:** mục 3B.3; G3B-6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/16-doi-khi-dang-doc.md`, đổi con trỏ nguyên tử, vì sao không `mmap`

**What to build:** `siemctl content update geoip` và việc tải mỗi tháng (tắt được, lệnh cài nói rõ); kiểm tệp mới rồi mới đổi; trang sức khoẻ báo thiếu, hỏng, cũ quá 60 ngày; trang hiện vị trí có liên kết DB-IP.

**Blocked by:** 15

**Kiểm nhanh:** cắt đôi tệp GeoIP rồi gửi 10.000 dòng: đủ 10.000

**Đã thử 30/12/2026:** cả đường ống trên lab, tệp thử nhỏ. Cắt đôi lúc đang chạy rồi gửi 10.000 dòng: đủ, và vẫn có nước theo bản trong RAM. Khởi động với tệp đã cụt rồi gửi 10.000 dòng: đủ, không có nước. Đường tải, kiểm và đổi tệp chạy với hai tệp DB-IP thật đọc từ đĩa thay cho mạng.

**Chưa thử:** tải thật từ `download.db-ip.com` bằng mã này; thư thật cho ba khoá `geoip-*`; `siemctl content update geoip` qua `deploy/single/siemctl.sh` trên container; lệnh cài trên máy trống; đỉnh RAM của cả `-target=all` đang có tải trong trần 1 GB (TD-83); trang sức khoẻ chưa mở bằng trình duyệt.

- [x] `TestEnrich_TruncatedFile_INV15`: cắt ở 20 vị trí, log vẫn vào
- [x] `TestEnrich_SwapUnderLoad` chạy với `-race` (tên đủ: `TestEnrich_SwapUnderLoad_INV15`)
- [x] Số dải giảm quá nửa thì giữ tệp cũ (đo bằng số nút của cây tìm, cả lúc tải lẫn lúc nạp)
- [x] Tải theo luật T-37: chặn địa chỉ trỏ vào trong; trần 512 MB (bài thử hạ trần xuống nhỏ, không dựng tệp 512 MB)
- [x] Không IP nào trong log bị gửi đi; `docs/mo-hinh-de-doa.md` có đường ra mới (T-71, T-72)
