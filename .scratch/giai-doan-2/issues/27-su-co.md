# 27: Mọi sự cố nằm ở một chỗ

**Status:** done
**Loại:** feat
**Khu vực:** monitor, lease, siemctl
**Thiết kế:** mục 3.1, 4 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/27-cte-mot-cau.md`, `jsonb_to_recordset`, một câu SQL làm nhiều việc, vì sao so sánh hai danh sách nên để database làm

**What to build:** `siemctl issues` nói đang có gì hỏng, từ lúc nào, nặng hay nhẹ. Mọi sự cố của nửa đầu (bản lưu trễ hay đầy, sao lưu cũ, WAL kẹt, mất log hẳn, hạn giữ lệch) tự có mặt mà không phải sửa từng việc. Chưa gửi cho ai.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `siemctl issues` sau khi dừng kho đối tượng của lab

- [x] `TestIssues_FailedJobClosesNothing_INV06`: việc không chạy được thì sự cố cũ của nó đứng yên
- [x] `TestIssues_OriginOwnsItsIssues`: việc này không đóng được sự cố của việc khác
- [x] Lặp lại y hệt thì không mở thêm; nhẹ thành gấp thì ghi giờ; hết thì tự đóng
- [x] Tài khoản `siem_app` không xoá được sự cố nào
- [x] `siemctl issues`, `siemctl issues -all` cho 7 ngày qua; `siem_issues_open`

## Comments

**26/12/2026, Claude:** xong. Bài của `retention-check` có từ nửa đầu nay kiểm thêm: việc đó không biết gì về bảng sự cố, mà hạn giữ lệch vẫn hiện ở `siemctl issues`.

- Thêm so với ticket: mỗi việc một giao dịch; việc đã gỡ khỏi cấu hình thì sự cố của nó đóng; `siemctl issues` thoát lỗi khi việc canh đã dừng.
- `siem_app` chỉ sửa được năm cột, nên không giấu hẳn được một sự cố.
- Việc nền không chạy thì chưa thành sự cố: ticket 28.

**26/12/2026, Claude, sau rà soát mã:** một nguyên nhân một tin: ClickHouse chết thì chỉ `store-late` thành tin, luật và việc nền trễ vì nó vẫn hiện ở `siemctl issues` (LLD 06 mục 3.1). Đồng hồ máy bị chỉnh lùi thì việc nền chạy tiếp ngay thay vì đứng im bằng đúng quãng lùi. Sự cố mở ra đã gấp thì log là ERROR.
