# 58: Syslog UDP, mất gói thì có đếm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, siemctl
**Thiết kế:** mục 3A.7 (syslog), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-35. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.11
**Bài học:** `docs/bai-hoc/giai-doan-3a/58-packetconn.md`, `net.PacketConn` không có kết nối: một goroutine đọc, chép byte ra trước khi đọc gói kế; bộ đệm của nhân

**What to build:** Tường lửa và bộ định tuyến chỉ biết UDP gửi được vào. Gói nào mất thì có số, vì UDP không nằm trong lời hứa "không mất".

**Blocked by:** 57 (syslog TCP)

**Kiểm nhanh:** `logger -d -n 127.0.0.1 -P 5514 thu`, tìm dòng đó, xem số gói đã bỏ

- [ ] `TestUDP_UndeclaredAddress_T35`; `TestUDP_NarrowestWins`
- [ ] Một gói là một bản ghi; gói rỗng, gói 64 KiB, gói có nhiều dòng
- [ ] Kafka nghẽn: đầy 8 MiB thì bỏ và đếm; gói nhân đã bỏ cũng được đếm, thành hai số riêng
- [ ] Mất 0,1% ở 1.000 gói mỗi giây trở lên thì có báo động; số đo lại sau khi có mã, so với phép thử 8
- [ ] `FuzzUDP`; địa chỉ gửi giả mạo được, và tài liệu nói thẳng điều đó
- [ ] Bộ đệm nhận thật dưới 8 MiB thì có cảnh báo lúc khởi động, kèm lệnh `sysctl`
- [ ] Tài liệu nói UDP chỉ đúng ở mạng của máy: qua cổng ánh xạ của Docker địa chỉ gửi bị đổi và mất gói không đếm được
