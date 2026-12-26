# 31: Lá thư đầu tiên

**Status:** done
**Loại:** feat
**Khu vực:** notify, siemctl, monitor
**Thiết kế:** mục 3.1, 3.7, 4 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/31-outbox.md`, mẫu outbox, `FOR UPDATE SKIP LOCKED`, tự nối `net/smtp` để có hạn thời gian

**What to build:** Một sự cố mở ra thì có đúng một thư trong hộp thư, dù siem-go chết ngay sau khi gửi hay ngay trước khi ghi nhận. `siemctl notify add | test | list | retry | drop`.

**Blocked by:** 27 (Mọi sự cố nằm ở một chỗ); 30 (Khoá của bản cài)

**Kiểm nhanh:** `siemctl notify test mail`: một thư thật

- [x] **Cần ddevtk:** mật khẩu ứng dụng của hộp thư, nhập qua ô riêng. Thử một thư thật trước khi viết tiếp
- [x] `TestOutbox_KillBetweenSendAndMark`: có thể hai thư cùng mã, không bao giờ không thư nào
- [x] `TestChannel_NewTargetNeedsSecret_Nano18`; `TestNotify_AppCannotHide`
- [x] `TestNotify_EvilStrings_T04`: xuống dòng trong tiêu đề thư. `TestNotify_ErrorsHideURL_T11` chuyển sang ticket 32: chỉ kênh HTTP mới có URL bí mật
- [x] `TestIssues_EscalationReachesUrgentOnly`; còn mở sau 24 giờ thì nhắc một lần
- [x] Không dòng log nào nằm trong thư

## Comments

**26/12/2026, Claude:** phần mã xong, thử với máy chủ thư giả nói TLS thật. Còn đúng ô đầu: một thư thật.

Tôi viết mã trước khi có thư thật, trái với thứ tự ghi ở ô đó, vì phần lớn việc (outbox, khoá bí mật, quyền, lệnh) không phụ thuộc nhà cung cấp thư. Thứ có thể phải sửa sau khi thử thật là gói `notify/email.go`.

- Khai kênh cần thêm máy chủ thư: `siemctl notify add mail -kind email -target ban@gmail.com -server smtp.gmail.com:587`.
- Kênh đỏ, kênh nhận thay và gom tin là ticket 32.

**26/12/2026, Claude, sau rà soát mã:** mọi SQL lên `outbox` và `notify_channels` dồn về `notify`; Ctrl-C hay hết hạn thì tin thử thật sự bị bỏ; PostgreSQL chết thì log nói PostgreSQL, không đổ cho kênh. Thêm `00014_giu_tin.sql`: xoá kênh không cuốn theo tin. `outbox` chưa có trần, ghi thành TD-40.

**26/12/2026, Claude:** xong. Kênh `mail` đã khai trên bản cài hằng ngày qua Gmail (cổng 587); thư thử đi sau 4,5 giây và ddevtk thấy nó ở hộp chính, không phải Spam. Không phải sửa `notify/email.go`.
