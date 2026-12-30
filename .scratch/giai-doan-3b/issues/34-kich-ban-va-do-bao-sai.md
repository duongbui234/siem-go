# 34: Chín kịch bản tấn công và báo cáo bắt đúng, bỏ sót, kêu nhầm

**Status:** done
**Loại:** test
**Khu vực:** loggen, content
**Thiết kế:** mục 3B.9; NFR-13, F-07 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/34-dap-an-cua-loggen.md`, sinh ca thử từ dữ liệu bằng `t.Run`

**What to build:** Năm kịch bản mới (IP xấu, tạo quản trị rồi xoá log, đọc `lsass`, dữ liệu qua DNS, leo quyền `sudo`) có đáp án; báo cáo ba số kèm cỡ mẫu.

**Blocked by:** 33

**Kiểm nhanh:** `make rules-check` in ba số cho từng luật

- [x] `TestScenarios_OneAlertRightIP_NFR13`: mỗi đợt đúng một cảnh báo, đúng thực thể
- [x] Báo cáo ghi rõ đây là số trên log giả

## Comments

- 30/12/2026: chín đợt, 14 cảnh báo trong đáp án, không cảnh báo nào ngoài đáp án. `port-scan` không có dòng đáp án: chưa parser đi kèm nào đọc CEF lúc đó. "Đúng một cảnh báo" nghĩa là đúng một cho mỗi cặp (luật, thực thể) của đợt; vài đợt đòi hai, ba luật cùng kêu.
- 14/30 luật có kịch bản đo "bắt đúng"; 16 luật còn lại in "chưa đo". Năm luật chưa đo được cả cột kêu nhầm vì không có sự kiện cùng loại ngoài đợt của nó.
- Số chỉ trên log giả. Chưa đo trên log thật, chưa chạy bài thoát "24 giờ log thường rồi chèn chín đợt" (dòng 14 của bảng thoát giai đoạn 3B).
- Nhiễu nền Sysmon của `loggen` đổi từ JSON trong syslog sang XML, nên `loggen -sources` mặc định gửi vào một nguồn parser syslog thì dòng Sysmon thành dòng đọc không được. `make bench-search` đổi nguồn `bench-sysmon` sang parser `windows` và chưa chạy lại.
- 30/12/2026 (ticket 39): parser `cef` đọc được dòng tường lửa của `loggen`, nên đợt `port-scan` giờ đi qua parser và vào kho ở cả hai bài. **Vẫn không có dòng đáp án**: 30 luật đi kèm không luật nào xét `class_uid=4001`, nên không có cảnh báo nào để đòi. Muốn đóng chỗ này phải viết một luật quét cổng (nhiều `dst_endpoint.port` khác nhau cùng `src_endpoint.ip` trong một cửa sổ); đó là việc nội dung, chưa ai nhận.
- 30/12/2026 (ticket 62): đã có luật `quet-cong` và dòng đáp án cho `port-scan`; `make rules-check` in 15/31 luật có kịch bản đo "bắt đúng".
