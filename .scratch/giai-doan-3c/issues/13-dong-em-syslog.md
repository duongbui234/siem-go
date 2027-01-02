# 13: Đóng êm kết nối syslog, lúc tắt và sau mỗi giờ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, source, web, siemctl
**Thiết kế:** mục 3C.3, câu G3C-10 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/13-dong-mot-chieu.md`, `CloseWrite`: đóng chiều gửi mà vẫn đọc chiều nhận, với TCP và với TLS

**What to build:** Báo "tôi thôi gửi" rồi đọc tiếp tới khi bên kia đóng: tối đa 5 giây lúc tắt, 30 giây khi kết nối tới tuổi. Mỗi kết nối sống 48–72 phút, ngẫu nhiên. Tắt được theo từng nguồn.

**Blocked by:** 04, 12

**Kiểm nhanh:** tắt một `ingest` khi rsyslog đang gửi: rsyslog nối sang bản khác, đếm số dòng mất

- [ ] `TestConn_HalfCloseReadsPendingLines`: dòng tới trong 5 giây sau khi báo đóng vẫn vào Kafka
- [ ] Tuổi kết nối nằm trong 48–72 phút và các kết nối không đóng cùng lúc (`testing/synctest`)
- [ ] Nguồn đã tắt công tắc không bị đóng vì tuổi; lúc tiến trình tắt thì vẫn đóng êm
- [ ] rsyslog thật, cả TCP lẫn TLS: ghi số dòng mất qua ít nhất ba lần đóng. Số đo ngày 02/01/2027 chỉ dùng `ingest` giả, một lượt
- [ ] Tài liệu nói rõ: lời hứa 0 mất chỉ áp cho HTTP; syslog thì công bố số đo
