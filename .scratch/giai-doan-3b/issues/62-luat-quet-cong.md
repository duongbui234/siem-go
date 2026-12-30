# 62: Luật quét cổng

**Status:** done
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3.8 của [LLD 11c](../../../docs/thiet-ke/11c-tep-luat-va-git.md); NFR-13 và dòng 14 của bảng thoát ở [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/62-luat-quet-cong.md`, đếm số giá trị khác nhau trong cửa sổ trượt

**What to build:** một luật đi kèm xét kết nối mạng, để đợt `port-scan` của `loggen` ra cảnh báo. Trước ticket này không luật nào đọc lớp 4001.

**Blocked by:** 39 (parser `cef`), 34 (đáp án của `loggen`)

**Kiểm nhanh:** `make rules-check`, dòng `quet-cong` in `20/20` bắt đúng, `0/20` bỏ sót, `0` kêu nhầm

- [x] Luật đạt mẫu khớp và không khớp, có kỹ thuật ATT&CK, `ignore_when`, `suspicious_when`
- [x] `port-scan` có dòng đáp án
- [x] Ngưỡng có bài thử: 20 cổng kêu, 19 cổng không

## Comments

- 30/12/2026: `quet-cong`, luật theo lịch, chế độ `record` như mọi luật thêm sau ADR-0032. Muốn đợt quét ra **cảnh báo** trên một bản cài thì người vận hành bật `alert`; bài NFR-13 bật mọi luật trước khi đo, như khi đo tám kịch bản kia.
- Cú pháp truy vấn hiện có diễn đạt được (`stats dc(...) by ... | where`), không phải mở rộng gì.
- Đã thử: mẫu của luật, `TestScenarios_PortScanThreshold`, `TestScenarios_Report` (20 đợt và 20.000 sự kiện nền), `TestScenarios_OneAlertRightIP_NFR13` trên ClickHouse và PostgreSQL của lab.
- Chưa thử: log tường lửa thật, nên ngưỡng 20 cổng trong 5 phút chưa đo được mức kêu nhầm (TD-93).
- Luật không thấy: quét chậm hơn ngưỡng; quét một cổng trên nhiều máy (cần một luật gom theo nguồn, đếm địa chỉ đích).
