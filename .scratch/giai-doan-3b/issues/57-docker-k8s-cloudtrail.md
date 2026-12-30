# 57: Parser Docker, Kubernetes audit, CloudTrail

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** content
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.8; mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/57-split-array.md`, một dòng, nhiều sự kiện

**What to build:** Ba parser; CloudTrail dùng `split_array`, ra lớp 6003.

**Blocked by:** 10, 39; phần ánh xạ Sigma chờ 43, 44

**Kiểm nhanh:** gửi một lô CloudTrail 50 bản ghi: 50 sự kiện

- [ ] Sáu cổng cho ba parser; `siemctl parser list` in đủ số parser của ADR-0032
- [x] Đo trần 1.000 phần tử bằng mẫu CloudTrail

## Comments

**30/12/2026.** Ba parser và mẫu đã commit, đủ sáu cổng. `siemctl parser list` còn thiếu `iis`, `postgresql`, `mysql` của ticket 56, nên ô đầu chưa đánh dấu.

- Cỡ bản ghi CloudTrail đo trên 14.198 bản ghi công khai của `splunk/attack_data`: trung vị 1.118 byte, lớn nhất 4.502. Trần dòng 256 KiB (khoảng 230 bản ghi) chạm trước trần 1.000 phần tử. Cả 14.198 bản ghi đọc được, không bản nào rơi ngoài ca.
- Docker: mẫu sự kiện lấy từ `docker events` thật của một container thử; dòng `json-file`, Kubernetes audit và CloudTrail viết theo tài liệu, chưa thử với cụm hay tài khoản thật.
- Sigma: thêm 62 luật dịch được (CloudTrail 49 trên 55, Kubernetes audit 13 trên 16).
- Khác thiết kế đầu, đã sửa LLD 14 mục 3.8: Docker chỉ `exec_start` thành tiến trình; CloudTrail thêm hai ca đăng nhập của tài khoản gốc.
- Yếu hơn, chờ xem: TD-120 (phiên mượn vai và lời gọi API của tài khoản gốc không có `user.name`), TD-121 (nguồn qua thẳng có thể dịch ra luật câm cho trường chưa thấy trong mẫu).

**Phần của người:** gửi một lô CloudTrail 50 bản ghi vào bản cài (đã thử trong `TestProcess_CloudTrail50`, chưa qua cửa HTTP thật).
