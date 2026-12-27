# 34: Cửa sổ gối nhau: đợt vắt ranh giới không lọt

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, alert
**Thiết kế:** mục 3A.5 (cửa sổ gối nhau), 4 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); TD-15, F-07, bài thoát 7. Chi tiết nằm ở LLD 09, do ticket 27 viết
**Bài học:** `docs/bai-hoc/giai-doan-3a/34-chia-khoang-va-buoc.md`, tính tập cửa sổ bị chạm từ một khoảng thời gian; test tính chất: đợt dài không quá w trừ h luôn nằm trọn trong một cửa sổ

**What to build:** Mười hai lần thử mật khẩu vắt qua ranh giới 09:05 vẫn ra đúng một cảnh báo.

**Blocked by:** 32 (thời gian nguội)

**Kiểm nhanh:** `loggen` phát đợt 12 lần từ 09:03:50 tới 09:06:20 như ví dụ ở mục 4 của kế hoạch

- [ ] `TestRule_BurstAcrossBoundary_TD15`: ví dụ đó ra một cảnh báo; tắt gối nhau thì ra 0
- [ ] `TestRule_OverlapStillOneAlert_INV05_F07`: đợt 20 phút ra một cảnh báo, số bằng số sự kiện trong kho
- [ ] `step` từ một phần mười tới trọn `window`, mặc định nửa `window`; `do-mat-khau` khai `1m`
- [ ] Luật cũ chưa khai `step` tự có bước nửa cửa sổ từ lần nâng này; cửa sổ đã tính trước đó không ra cảnh báo lần hai
- [ ] E2E giết `jobs` giữa đợt: vẫn một cảnh báo. Cùng hai ca trên là bài thoát 7
- [ ] Luật vẫn đúng hạn (NFR-17) với số lần tính tăng lên; số đo ghi vào LLD 09; TD-15 chuyển sang "Đã trả"
