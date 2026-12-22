# 08: Detection Scheduler và `Emitter`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detection

**What to build:** Luật SSH brute force chạy theo lịch trên dữ liệu đã đủ (theo watermark) và sinh tín hiệu cùng cảnh báo trên Kafka qua đường ra duy nhất `Emitter`; sập giữa chừng thì chạy lại sinh lại đúng các định danh cũ, và đợt tấn công cắt qua ranh giới cửa sổ chỉ thành 1 cảnh báo.

**Blocked by:** 06, 07

- [ ] Chốt tên cột thời điểm nhận (`ingest_time` ở 06-6 mục 3.3 hay `received_at` ở 06-1) và sửa LLD trong cùng commit, trước mã
- [ ] `detection.schedule` nhận việc bằng thuê có hạn và `SKIP LOCKED`; checkpoint theo (luật, phiên bản, tenant)
- [ ] Cửa sổ `to = min(W − 5 s, from + max_window)`, W là min watermark trên các sink còn sống; W đứng yên quá ngưỡng → khoảng trống `watermark_stalled`; test thuần cho phép tính cửa sổ
- [ ] Luật brute force viết tay bằng SQL qua `chquery` với `siem_detect` (06-6 mục 3.3); ghi TD-05 vào sổ nợ
- [ ] Tenant của tín hiệu và cảnh báo lấy bằng `tenant.FromJob`; dòng kết quả lệch tenant bị bỏ (T-20)
- [ ] `Emitter` (06-10 mục 9) produce `signals` và `alert` (chế độ `alert`); checkpoint, `detection.throttle_state`, nhả thuê trong một giao dịch sau khi produce đã xác nhận
- [ ] Test: đợt brute force cắt qua ranh giới cửa sổ → 1 `alert_id`, 2 tín hiệu; chạy lại cùng cửa sổ → cùng `signal_id`

## Comments

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`. Bộ lập lịch và luật đầu tiên làm lại theo kho mới, không có watermark qua Kafka và `Emitter`. Phần còn giá trị ở [ticket 12](../../lat-cat-1/issues/12-mot-luat-mot-cua-so.md) và [13](../../lat-cat-1/issues/13-bo-lap-lich.md). Đợt tấn công vắt qua ranh giới cửa sổ là TD-15, trả ở bước 3.
