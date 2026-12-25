# 24: Bản lưu không vượt 10 GB

**Status:** done
**Loại:** feat
**Khu vực:** archive, ops
**Thiết kế:** mục 3.8, 3.11, 5 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/24-cong-don-co-tran.md`

**What to build:** Tổng dung lượng trên kho đối tượng không bao giờ quá 10 GB, mức miễn phí của Backblaze (ddevtk, 26/12/2026: "không được phép vượt 10gb"). Tệp sự kiện bị khoá 365 ngày nên gửi rồi là không rút lại được; vì vậy phải chặn **trước** khi gửi.

**Blocked by:** 16 (Xuất sự kiện đã kiểm), 22 (Bật trên bản cài hằng ngày)

**Kiểm nhanh:** `siemctl archive status` nói đã dùng bao nhiêu trên trần

Số đo ngày 26/12/2026, trung bình sáu ngày log của máy này: để nguyên thì 56 MB mỗi ngày, 20,8 GB một năm, trong đó log của WARP là 58%. Bỏ WARP và giảm log giả lập còn một phần mười thì 18 MB mỗi ngày, 7,1 GB một năm; ngày nào cũng bận như ngày bận nhất thì vẫn 13 GB, nên cần cả trần.

ddevtk duyệt cả ba việc ngày 26/12/2026:

- [x] `compose.env` khai được unit không thu và nhịp của `loggen`; bản cài hằng ngày bỏ `warp-svc.service`, nhịp 0,1
- [x] `archive.max_bytes`: sắp quá trần thì ngừng gửi sự kiện và mở sự cố, không gửi tệp dở, không bao giờ vượt; bản cài hằng ngày đặt 9 GB
- [x] Gần tới trần thì báo trước khi chạm
- [x] Phần của PostgreSQL có số đo, để biết 1 GB còn lại có đủ không
- [x] **Cần ddevtk:** xem dòng Storage ở Caps & Alerts của Backblaze ghi gì; quy tắc tự xoá ở ticket 22 đã xong

## Comments

**26/12/2026, Claude:** trang Caps & Alerts ghi Storage 0 USD, 10 GB: tài khoản không thẻ đã bị chặn sẵn ở đó, nên có đủ hai lớp. Cùng trang có thêm giới hạn lượt gọi mỗi ngày: ticket 25.

**26/12/2026, Claude:** Backblaze đòi có thẻ thanh toán mới cho sửa trần, mà ddevtk không thêm thẻ. Vậy lớp chặn thứ hai chỉ có nếu tài khoản không thẻ vốn đã bị giới hạn sẵn; tài liệu của họ không nói. Dòng Storage ghi "No Cap" thì phải siết thêm phần PostgreSQL, vì siem-go chỉ báo chứ không chặn phần đó.

**26/12/2026, Claude:** phần mã xong, đã chạy trên bản cài hằng ngày từ bản `v0.1.0-46-g42d6e65`. Còn ô cuối chờ ddevtk.

- Trong 11 phút đầu, journald có 17.376 dòng của WARP, siem-go không nhận dòng nào; log giả lập còn 0,1 mỗi giây.
- Bucket sự kiện 41,6 trên 9.000 MB; kho PostgreSQL 22,1 trên 1.000 MB, trong đó 12 MB là tệp thử của ticket 15, tự hết sau 30 ngày.
- Năm chỗ phá mã đều làm đỏ đúng bài. Đáng kể nhất: đếm bằng `archive_files`, hay chỉ đếm bản mới nhất, thì mạng chập chờn làm bucket quá trần mà không ai biết.
- Biến môi trường không điền được vào giữa một danh sách YAML của Vector, nên unit không thu đi qua một bước `filter` riêng.
- Cỡ sau một năm là ước tính từ sáu ngày log. Trần mới là thứ bảo đảm, không phải ước tính.
