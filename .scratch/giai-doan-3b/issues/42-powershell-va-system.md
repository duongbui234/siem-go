# 42: Hai kênh Windows thêm: PowerShell và System

**Status:** done
**Loại:** feat
**Khu vực:** content, deploy
**Thiết kế:** mục 3B.2; G3B-10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/42-them-kenh.md`, một bộ đọc, thêm kênh bằng tệp

**What to build:** Parser cho kênh PowerShell và System; mẫu Fluent Bit thu hai kênh.

**Blocked by:** 13, 38

**Kiểm nhanh:** gửi sự kiện 4104: tìm được nội dung script

- [x] Nói rõ log PowerShell có thể chứa mật khẩu; bước che bí mật áp cho nó
- [x] Sáu cổng cho hai parser

## Comments

30/12/2026 (Claude). Xong: parser `powershell`, `windows-system`, gộp vào `windows` 1.2.0; mẫu Fluent Bit thu thêm `Microsoft-Windows-PowerShell/Operational`, `Windows PowerShell`, `System`; năm mẫu `mask` cho cách viết mật khẩu của PowerShell (LLD 13 mục 3.2).

Đã thử: sáu cổng 6/6 cho `powershell`, `windows-system`, `windows`; `TestTrial_PowerShellScript_T39` (nội dung script ở `unmapped`, mật khẩu bị che ở dòng gốc, `ocsf_json`, `unmapped`; biến còn nguyên); ba lần thử phá ở bài 42.

Chưa thử, và giới hạn:

- Chưa chạy trên Windows thật, kể cả ba kênh mới của Fluent Bit (TD-79). Mẫu tự viết theo dạng sự kiện của Windows.
- "Kiểm nhanh" mới thử tới parser: chưa gửi 4104 qua bản cài đang chạy rồi tìm.
- Che theo mẫu: biến tên khác, chuỗi ghép, lệnh mã hoá, tham số theo vị trí thì lọt. Ai đọc được sự kiện thì đọc được script.
- `include` mang theo `mask`, nên các mẫu PowerShell chạy trên mọi sự kiện của nguồn `windows`, kể cả 4688 và Sysmon.
- `windows-system` chỉ có lớp 0: cài dịch vụ (7045) tìm và viết luật theo `unmapped`, chưa có lớp OCSF.
