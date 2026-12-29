# 04: Cài xong có quản trị, phiên bản đúng và một sự kiện tìm thấy

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, auth, ops
**Thiết kế:** mục 3B.10, bước 7–10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/04-phien-ban-dang-chay.md`, đọc phiên bản đang chạy thay vì tin lệnh vừa chạy

**What to build:** Bước 7 tới 10: tạo quản trị với mật khẩu ngẫu nhiên in một lần và bắt đổi, bật tiến trình Go ở mạng máy chủ, so phiên bản đang chạy với bản vừa cài, `smoke`, in việc cần làm tiếp kèm dòng "bản cài này không chịu được mất máy".

**Blocked by:** 03

**Kiểm nhanh:** `siemctl install` trên máy trống kết thúc bằng địa chỉ web và mật khẩu in một lần

- [x] `TestInstall_VerifyRunningVersion` (ca nano 20): container cũ còn chạy thì lệnh cài báo hỏng
- [x] Không bao giờ báo xong khi chưa tìm thấy sự kiện thử
- [x] Mật khẩu quản trị đầu tiên bắt đổi ở lần đăng nhập đầu
- [x] `/readyz` và web ghi rõ bản cài không chịu được mất máy

## Comments

Ngày 30/12/2026. Cả bốn ô có test và đã chạy thật trên một dự án, dải mạng, cổng và thư mục tạm riêng (LLD 11b mục 3.13). Dự án thử đã xoá.

- Phiên bản đang chạy: đường đúng đã chạy thật; đường sai (container cũ, cổng trả bản khác) mới có `TestInstall_VerifyRunningVersion` với Docker giả.
- Dòng "không chịu được mất máy" của `/readyz` và web có từ trước; ticket này thêm nó vào đầu ra của lệnh cài.

Chưa thử thật: máy trống ("Kiểm nhanh" của ticket chạy trên máy đã có Docker và hai image), `-name`/`-ip` trên mạng thật.

Ngoài phạm vi, cần ddevtk xem: chưa có sao lưu (TD-76), chưa có image phát hành (TD-75).
