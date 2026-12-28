# 33: Chuyện mới trên cảnh báo đã có người xử lý

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** alert, notify, api, web
**Thiết kế:** [ADR-0047](../../../docs/adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md); mục 3A.5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.6
**Bài học:** `docs/bai-hoc/giai-doan-3a/33-dua-dong-thoi-lap-lai.md`, test đua đồng thời lặp 1.000 lần; đặt điều kiện vào chính câu `UPDATE` thay vì đọc rồi ghi

**What to build:** Đóng "đúng là tấn công" mà nó còn đánh tiếp thì có cảnh báo mới. Đóng "báo nhầm" thì im, nhưng chỉ với những nguồn đã có lúc đóng. Cảnh báo đã nhận mà lan sang nguồn khác thì quay về "mới".

**Blocked by:** 32 (thời gian nguội)

**Kiểm nhanh:** đóng một cảnh báo là `true_positive`, phát thêm một đợt: cảnh báo mới

- [ ] `TestCooldown_ClosedTruePositive_NewAlert`, `TestCooldown_ClosedFalsePositive_Silent`: cửa sổ trước, vắt qua và sau lúc đóng, đồng hồ giả
- [ ] `TestAlert_NewSourceReturnsToNew_Nano16`: đã nhận, thêm nguồn, về "mới" với đúng một tin; chạy lại cùng cửa sổ thì không đổi gì
- [ ] `TestCooldown_ClosedFalsePositive_NewSourceAlerts`: nguồn ngoài danh sách lúc đóng thì ra đúng một cảnh báo mới
- [ ] `TestAlert_CloseRacesNewSource_INV05`: đóng và thêm nguồn cùng lúc, 1.000 lần; không lần nào mất nguồn mới trong im lặng
- [ ] Chạy bằng `siem_app` với đúng quyền ticket 13 để lại: về "mới" được, đóng và mở lại không được
- [ ] Trang và REST hiện "thêm nguồn web, trước đó truc-1 đã nhận"; `kien-truc.md` và LLD 04 thôi nói trạng thái chỉ đi tới
- [ ] `closed_sources` ghi trong chính câu đóng của `alert.Store`; web gửi nguồn đã thấy, REST nhận `sources` tuỳ chọn; lệch thì 409
- [ ] `acknowledged_by` ghi khi nhận; tin "quay về mới" mang `ref_id` `<mã>:src:<nguồn>`
