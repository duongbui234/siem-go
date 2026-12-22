# 12: Diễn tập Phase 1 và đóng phase

**Status:** ready-for-agent
**Loại:** ops
**Khu vực:** ops

**What to build:** Ba ca hỏng của Phase 1 được thử thật và có kết quả ghi lại, rồi Phase 1 đóng với bằng chứng cho từng tiêu chí thoát.

**Blocked by:** 10, 11, 13

- [ ] Ca (a): kill Normalizer giữa lô; ca (b): kill Event Sink sau INSERT trước commit; ca (c): ClickHouse dừng 5 phút khi `loggen` đang gửi
- [ ] Cả ba: đúng 1 cảnh báo và F-04 khớp; kết quả ở `docs/dien-tap/phase-1.md`
- [ ] Mỗi tiêu chí thoát trong spec có bằng chứng ghi ở Comments; nợ Đỏ của Phase 1 không còn
- [ ] Retro 5 dòng ở nhật ký; ước lại thời lượng trong kế hoạch triển khai (mục 19 việc mở 1, 6)
- [ ] Tag `v0.1.0`; `plan.md` đổi phase hiện tại sang Phase 2; spec đặt `Status: done`

## Comments

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`. Ba ca diễn tập đều kill các dịch vụ không còn. Ca tương đương (giết sau 200, ClickHouse dừng) chạy tự động ở [ticket 14](../../lat-cat-1/issues/14-e2e-va-dien-tap.md).
