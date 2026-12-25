# 31: Lá thư đầu tiên

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** notify, siemctl, monitor
**Thiết kế:** mục 3.1, 3.7, 4 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/31-outbox.md`, mẫu outbox, `FOR UPDATE SKIP LOCKED`, tự nối `net/smtp` để có hạn thời gian

**What to build:** Một sự cố mở ra thì có đúng một thư trong hộp thư, dù siem-go chết ngay sau khi gửi hay ngay trước khi ghi nhận. `siemctl notify add | test | list | retry | drop`.

**Blocked by:** 27 (Mọi sự cố nằm ở một chỗ); 30 (Khoá của bản cài)

**Kiểm nhanh:** `siemctl notify test mail`: một thư thật

- [ ] **Cần ddevtk:** mật khẩu ứng dụng của hộp thư, nhập qua ô riêng. Thử một thư thật trước khi viết tiếp
- [ ] `TestOutbox_KillBetweenSendAndMark`: có thể hai thư cùng mã, không bao giờ không thư nào
- [ ] `TestChannel_NewTargetNeedsSecret_Nano18`; `TestNotify_AppCannotHide`
- [ ] `TestNotify_EvilStrings_T04`: xuống dòng trong tiêu đề thư; `TestNotify_ErrorsHideURL_T11`
- [ ] `TestIssues_EscalationReachesUrgentOnly`; còn mở sau 24 giờ thì nhắc một lần
- [ ] Không dòng log nào nằm trong thư

## Comments
