# 27: Tín hiệu tức thời đi chung đường với luật theo lịch

**Status:** done
**Loại:** feat
**Khu vực:** detect, alert, app
**Thiết kế:** mục 3B.4; ADR-0036 mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/27-hai-nguon-mot-duong.md`, hai nguồn tín hiệu, một đường xử lý

**What to build:** `jobs` đọc topic `alert`: ngoại lệ, tín hiệu vào kho, nguội, cảnh báo, thông báo.

**Blocked by:** 26

**Kiểm nhanh:** gửi một dòng khớp: `GET /v1/alerts` có cảnh báo trong 30 giây. Đã chạy bằng `TestE2E_RealtimeAlert_NFR04` trên lab (kho và topic thật, một tiến trình): 100/100, trung vị 540 ms, chậm nhất 2,6 giây, máy gần như không tải. Chưa đo dưới tải 1.000 EPS.

- [x] Cảnh báo ra trong 30 giây, 99 trên 100 lần (NFR-04)
- [x] Giết `jobs` giữa ghi tín hiệu và commit: một tín hiệu, một cảnh báo (INV-05). Dựng bằng cách cho bước ghi hay bước commit hỏng rồi đọc lại bằng bộ đọc mới, không `kill -9` tiến trình thật
- [x] Thực thể rỗng thì mỗi sự kiện một cảnh báo (ADR-0036 mục 2)
- [x] Đường tín hiệu cũng dừng ở mức 90% hàng đợi. Dùng đúng bộ ghi tín hiệu của luật theo lịch; bài thử dựng lỗi "hàng đợi đầy" chứ không làm đầy topic thật
