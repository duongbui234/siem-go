# 24: Bản lưu không vượt 10 GB

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** archive, ops
**Thiết kế:** mục 3.8, 3.11, 5 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/24-cong-don-co-tran.md`

**What to build:** Tổng dung lượng trên kho đối tượng không bao giờ quá 10 GB, mức miễn phí của Backblaze (ddevtk, 26/12/2026: "không được phép vượt 10gb"). Tệp sự kiện bị khoá 365 ngày nên gửi rồi là không rút lại được; vì vậy phải chặn **trước** khi gửi.

**Blocked by:** 16 (Xuất sự kiện đã kiểm), 22 (Bật trên bản cài hằng ngày)

**Kiểm nhanh:** `siemctl archive status` nói đã dùng bao nhiêu trên trần

Số đo ngày 26/12/2026, trung bình sáu ngày log của máy này: để nguyên thì 56 MB mỗi ngày, 20,8 GB một năm, trong đó log của WARP là 58%. Bỏ WARP và giảm log giả lập còn một phần mười thì 18 MB mỗi ngày, 7,1 GB một năm; ngày nào cũng bận như ngày bận nhất thì vẫn 13 GB, nên cần cả trần.

ddevtk duyệt cả ba việc ngày 26/12/2026:

- [ ] `compose.env` khai được unit không thu và nhịp của `loggen`; bản cài hằng ngày bỏ `warp-svc.service`, nhịp 0,1
- [ ] `archive.max_bytes`: sắp quá trần thì ngừng gửi sự kiện và mở sự cố, không gửi tệp dở, không bao giờ vượt; bản cài hằng ngày đặt 9 GB
- [ ] Gần tới trần thì báo trước khi chạm
- [ ] Phần của PostgreSQL có số đo, để biết 1 GB còn lại có đủ không
- [ ] **Cần ddevtk:** đặt trần lưu trữ thấp nhất ở Caps & Alerts của Backblaze; quy tắc tự xoá ở ticket 22

## Comments
