# 13: Bộ lập lịch

**Status:** needs-triage
**Loại:** feat
**Khu vực:** detect
**Bài học:** `docs/bai-hoc/lat-cat-1/13-ticker-va-synctest.md`, "`time.Ticker`, và test thời gian mà không phải chờ"

**What to build:** Target `jobs` tự tìm cửa sổ có dữ liệu mới và chạy luật mỗi phút. Log tới muộn vẫn được tính, sự cố hạ tầng không làm mất cửa sổ nào, và phần không tính được thì để lại dấu vết.

**Blocked by:** 12

- [ ] Một nhịp đúng LLD mục 9.3; bảng ví dụ ở đó là một test, từng dòng một
- [ ] `TestTick_TransientKeepsMark_INV07`: PostgreSQL lỗi giữa nhịp, mốc không đổi; nhịp sau ra đủ, không trùng
- [ ] `TestTick_GapAfter24h_INV06`: ngừng 30 giờ có đúng một khoảng hở 6 giờ và cảnh báo của 24 giờ gần nhất
- [ ] `TestTick_TooOldWindow_INV06_T28`: nghìn cửa sổ quá cũ gộp thành một khoảng hở
- [ ] Vượt trần dòng: khoảng hở `limit`, cửa sổ sau vẫn chạy; panic: luật khác vẫn chạy (`_T16_NFR17`)
- [ ] `Touched` thử trên ClickHouse thật, có `EXPLAIN` cho thấy `idx_ingest_time` được dùng
- [ ] INSERT chậm: dòng có `ingest_time` trước mốc nhưng hiện ra sau nhịp vẫn được tính ở nhịp kế
- [ ] Nhịp dài hơn chu kỳ thì không chạy chồng; SIGTERM giữa nhịp: xong cửa sổ đang tính rồi thoát
- [ ] `/readyz` chỉ xanh sau nhịp đầu; metric ở mục 13
- [ ] TD-15, TD-16 vào sổ nợ

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
