# 38: `siemctl smoke`: bảy chặng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, monitor
**Thiết kế:** mục 3.10 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/38-bang-cac-chang.md`, bảng các bước là dữ liệu, dừng ở bước đầu tiên hỏng

**What to build:** Một lệnh cho biết cả đường đi có thông không, từ cửa nhận tới tin báo, và hỏng ở đâu thì chỉ đúng chỗ đó.

**Blocked by:** 33 (Cảnh báo của luật cũng đi ra ngoài); 34 (Sự kiện thử mỗi 10 giây)

**Kiểm nhanh:** `siemctl smoke`

- [ ] `TestSmoke_EachStageCanFail`: phá từng chặng, lệnh chỉ đúng chặng đó và thoát mã 1
- [ ] Luật thử chỉ nhận nguồn `smoke`; cảnh báo thử tự đóng

## Comments
