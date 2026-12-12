# 16: Đóng Phase 0

**Status:** done
**Loại:** docs
**Khu vực:** ops

**What to build:** ddevtk biết chắc Phase 0 đã xong: mỗi tiêu chí thoát có bằng chứng, và có retro.

**Blocked by:** 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13, 14, 15

- [x] Đi qua 4 tiêu chí thoát trong `spec.md`, mỗi cái kèm bằng chứng (commit, kết quả lệnh, trạng thái ADR)
- [x] Tiêu chí nào chưa đạt thì ghi thành mục nợ có hạn trả, theo quy tắc của `plan.md` mục 4
- [x] Retro 5 dòng trong nhật ký
- [x] `plan.md` đổi phase hiện tại sang Phase 1; `spec.md` đặt `Status: done`

## Comments

Bằng chứng 4 tiêu chí thoát (12/12/2026):

1. **ADR-0001..0004 Chấp nhận:** cả bốn tệp ghi `Trạng thái: Chấp nhận (ddevtk, 12/12/2026)` (commit `e9be7aa`, `3aca65b`). Thêm: ADR-0005..0010 cũng Chấp nhận (`fc23ab4`).
2. **NFR có số và cách đo:** `docs/02-yeu-cau-phi-chuc-nang.md` có NFR-01..18 (18 dòng), mỗi dòng có con số, điều kiện đo và phase có bằng chứng; Bản 1.0, Chấp nhận (ddevtk, 12/12/2026) (`6db8034`, `81eb7e9`).
3. **CI xanh trên `main`:** run cho `be716c6` success (https://github.com/duongbui234/mini-siem/actions/runs/48985513889); `make check` xanh ở máy trước mọi commit của phase.
4. **`make lab-up` trên máy sạch dưới 5 phút:** 123 s sau khi xoá image và volume của lab (ticket 08, ClickHouse 26.3, image ClickHouse lúc đó dùng chung với ext-lab nên không xoá); 25–26 s khi đã có image, với ClickHouse 26.8. Đo lại hôm nay không ra số "máy sạch" được: Docker dùng containerd snapshotter, xoá image chỉ xoá tham chiếu, lớp vẫn trong kho content dùng chung với dự án khác. Đánh giá: đạt, biên còn khoảng 177 s cho một image ClickHouse. Số đo trên runner sạch sẽ có ở việc 1.10 (E2E Compose trong CI); không ghi nợ.

Tài liệu D1–D6 đủ (`plan.md` mục 3). Retro ở `docs/nhat-ky/2026-12-12.md`. Việc mang sang: quy trình kỹ thuật việc mở 6 (đối chiếu với Claude Doc quy trình) dời hạn sang tuần đầu Phase 1.

ddevtk xác nhận giữ tiêu chí 4 là đạt, không ghi nợ (12/12/2026).

Review hai trục sau khi đóng (code-review từ `ebf0365^`): các chỗ sửa ghi ở dòng Thay đổi "review ticket 05–16" của HLD (11), 06-1 (5), 06-5 (4), 06-10 (4), 06-2 (đóng Phase 0), `rfc/README.md`. Còn chờ ddevtk: ghi "Phần Phase 1 đã duyệt" cho 06-10 (Phase 1 dùng mục 2.4 và 9).
