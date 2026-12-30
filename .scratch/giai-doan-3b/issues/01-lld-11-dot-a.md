# 01: LLD 11 và phép thử của đợt A

**Status:** done
**Loại:** docs
**Khu vực:** normalize, enrich, content, dashboard, siemctl
**Thiết kế:** mục 3B.1–3B.3, 3B.7–3B.10, 8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không

**What to build:** LLD cho đợt A: bộ chạy parser, bản chụp parser, GeoIP, tệp luật, dashboard, bộ cài. Chạy phép thử 1, 6, 7 của mục 8 trước khi chốt chỗ phụ thuộc vào chúng. Viết ADR cho giá trị mới của TD-39 và hỏi ddevtk.

**Blocked by:** không

**Kiểm nhanh:** `make check` xanh; LLD đủ mười câu đầu của tiêu chí

- [x] Phép thử 1: bản khai báo của `sshd` so với bản Go trên cả `Process`, ghi số ([LLD 11](../../../docs/thiet-ke/11-noi-dung-va-cai-dat.md) mục 3.0)
- [x] Phép thử 7: tra hai IP trong `Process` tốn bao nhiêu, ghi số
- [x] Phép thử 6: chỉ làm được phần một máy; phần cần máy thứ hai ghi là chưa thử
- [x] ADR cho TD-39 ở trạng thái đề xuất, đã hỏi ddevtk
- [x] LLD 11 ghi mọi chỗ khác kế hoạch kèm cái mất

## Comments

30/12/2026 (Claude). Đóng muộn: LLD và mã đợt A đã vào `main` trước đó.

- LLD 11 chia thành [11](../../../docs/thiet-ke/11-noi-dung-va-cai-dat.md), [11b cài đặt](../../../docs/thiet-ke/11b-cai-bang-mot-lenh.md), [11b MMDB và dashboard](../../../docs/thiet-ke/11b-mmdb-va-dashboard.md), [11c](../../../docs/thiet-ke/11c-tep-luat-va-git.md), [11d](../../../docs/thiet-ke/11d-geoip.md).
- Phép thử 7 ghi ở LLD 11d; phép thử 6 (nửa một máy) ghi ở LLD 11 mục 11.
- ADR cho TD-39 là ADR-0050, đang chờ ddevtk (ticket 07).
- Ô "mọi chỗ khác kế hoạch" được soát bằng cách so các khối 3B.1–3B.3, 3B.7–3B.10 với ghi chú của ticket đợt A, không phải so từng dòng mã.
