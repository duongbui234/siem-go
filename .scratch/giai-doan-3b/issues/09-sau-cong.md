# 09: Parser chỉ được chạy khi qua sáu cổng

**Status:** done
**Loại:** feat
**Khu vực:** normalize, siemctl
**Thiết kế:** mục 3B.1; ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/09-bang-kiem-bang-may.md`, viết sáu cổng thành hàm thuần dùng chung cho CI và `siemctl`

**What to build:** Sáu cổng chạy bằng máy, cùng một mã cho CI, `siemctl parser test`, lúc thêm qua web hay REST. `siemctl parser list|test|add`.

**Blocked by:** 08

**Kiểm nhanh:** `siemctl parser test hang-la.yaml` in đạt hỏng từng cổng

- [x] Cổng 4 kiểm ba điều: đổi chỗ IP nguồn và đích; giờ và hành động không phải hằng số; 50 dòng rác ra 50 Base Event
- [x] Cổng 5: ít nhất 80% IP, người dùng, máy trong mẫu nằm ở một trường
- [x] Cổng 6: mẫu cũ vẫn ra trường cũ
- [x] `TestContentParsers_F21`: mọi parser đi kèm qua sáu cổng, thiếu mẫu là đỏ
- [x] Quá 10 giây là hỏng cổng 2

## Comments

30/12/2026 (Claude). Gói `internal/normalize/gate`, lệnh `siemctl parser test|samples`, cột `GATES` ở `parser list`, mẫu của `sshd` ở `content/parsers/samples/`. LLD 11 mục 3.5.

- "Giờ và hành động không phải hằng số": giờ được kiểm đúng như vậy (ít nhất hai giờ khác nhau). Hành động thì không tự kiểm được mà không chặn nhầm loại log chỉ có một việc, nên mẫu **phải khai** `activity_id`, và `status_id` khi parser ghi nó, rồi cổng 3 so từng dòng. Yếu hơn ở chỗ: viết sai cả parser lẫn mẫu giống nhau thì qua.
- Cổng 4 và 5 chưa nói gì về tiến trình, vì `ocsf` chưa có trường tiến trình (ticket 12).
- Cổng chạy lúc `add` và `update`, không chạy trong `normalizer`.
- Thêm trần 5.000 lệnh regex mỗi tệp (LLD 11 mục 11 giao cho ticket này).
- Hai parser header syslog viết bằng Go không có tệp nên cột `GATES` là `-`.
