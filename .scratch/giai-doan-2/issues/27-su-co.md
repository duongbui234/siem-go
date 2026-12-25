# 27: Mọi sự cố nằm ở một chỗ

**Status:** needs-triage
**Loại:** feat
**Khu vực:** monitor, lease, siemctl
**Thiết kế:** mục 3.1, 4 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/27-cte-mot-cau.md`, `jsonb_to_recordset`, một câu SQL làm nhiều việc, vì sao so sánh hai danh sách nên để database làm

**What to build:** `siemctl issues` nói đang có gì hỏng, từ lúc nào, nặng hay nhẹ. Mọi sự cố của nửa đầu (bản lưu trễ hay đầy, sao lưu cũ, WAL kẹt, mất log hẳn, hạn giữ lệch) tự có mặt mà không phải sửa từng việc. Chưa gửi cho ai.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `siemctl issues` sau khi dừng kho đối tượng của lab

- [ ] `TestIssues_FailedJobClosesNothing_INV06`: việc không chạy được thì sự cố cũ của nó đứng yên
- [ ] `TestIssues_OriginOwnsItsIssues`: việc này không đóng được sự cố của việc khác
- [ ] Lặp lại y hệt thì không mở thêm; nhẹ thành gấp thì ghi giờ; hết thì tự đóng
- [ ] Tài khoản `siem_app` không xoá được sự cố nào
- [ ] `siemctl issues`, `siemctl issues -all` cho 7 ngày qua; `siem_issues_open`

## Comments
