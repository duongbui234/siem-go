# 38: `siemctl smoke`: bảy chặng

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, monitor
**Thiết kế:** mục 3.10 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/38-bang-cac-chang.md`, bảng các bước là dữ liệu, dừng ở bước đầu tiên hỏng

**What to build:** Một lệnh cho biết cả đường đi có thông không, từ cửa nhận tới tin báo, và hỏng ở đâu thì chỉ đúng chỗ đó.

**Blocked by:** 33 (Cảnh báo của luật cũng đi ra ngoài); 34 (Sự kiện thử mỗi 10 giây)

**Kiểm nhanh:** `siemctl smoke`

- [x] `TestSmoke_EachStageCanFail`: phá từng chặng, lệnh chỉ đúng chặng đó và thoát mã 1
- [x] Luật thử chỉ nhận nguồn `smoke`; cảnh báo thử tự đóng

## Comments

**26/12/2026, Claude:** xong. Trên lab bảy chặng mất 40 giây, phần lớn là chờ luật chạy.

- Chưa khai kênh nào thì chặng 7 hỏng, có chủ ý: bản cài hằng ngày sẽ dừng ở đó tới khi có kênh đầu tiên (ticket 31, 32).
- Sáu chặng đầu đã chạy trên bản cài một máy dựng từ image (`make single-check`).

**26/12/2026, Claude, sau rà soát mã:** ô đầu ở trên đúng với năm chặng: bài E2E tắt tiến trình thật nên chỉ hỏng được ở chặng 1, 3, 4, 6, 7. Chặng 2 và 5 giờ có `TestSmoke_StopsAtTheBrokenStage`, phá đủ bảy chặng theo ba kiểu bằng chặng giả.
