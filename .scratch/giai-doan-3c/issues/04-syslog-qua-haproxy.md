# 04: Syslog TLS và TCP qua HAProxy, địa chỉ lấy từ PROXY protocol

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, ingest, ops
**Thiết kế:** mục 3C.1, bảng luật đọc header của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md); T-30
**Bài học:** `docs/bai-hoc/giai-doan-3c/04-boc-net-listener.md`, tự bọc `net.Listener` và `net.Conn`; việc chậm để lần `Read` đầu làm

**What to build:** Gói `platform/proxyproto` bọc listener của hai cửa syslog và đọc header v2 **trước** TLS. HAProxy chuyển thẳng 6514 và 5514, không giải mã. Cửa HTTP có mTLS không nằm trong ticket này (TD-142).

**Blocked by:** 02

**Kiểm nhanh:** rsyslog gửi qua HAProxy: sự kiện mang địa chỉ của rsyslog

- [ ] `TestListener_TrustedHeader`, `TestListener_LocalCommand`
- [ ] `TestListener_SlowHeaderDoesNotBlockAccept`: một người gửi header nhỏ giọt không chặn người khác; quá 5 giây thì bị đóng
- [ ] `TestListener_UntrustedHeaderClosed_T30`: header từ địa chỉ lạ thì đóng, có đếm, không đọc tiếp byte nào
- [ ] `FuzzReadHeader`: byte bất kỳ không làm panic, không đọc quá 4 KiB
- [ ] Nguồn syslog TCP khai theo địa chỉ vẫn được nhận đúng khi đi qua HAProxy. Danh tính lấy từ header của HAProxy đã khai, không bao giờ từ nội dung log
- [ ] Kết nối im vẫn sống khi các hạn khác của HAProxy đã qua (`timeout tunnel` 2 giờ)

## Comments

02/01/2027: mã xong, thử với một HAProxy 3.4 và rsyslog thật: 500 bản ghi TCP, 500 TLS, đúng nguồn và địa chỉ. Kết nối im thử với hạn thu nhỏ (client và server 2 giây, tunnel 25 giây): im 15 giây vẫn sống, đứt ở giây 25. Còn lại: hai cửa syslog trong `deploy/lab/lb/haproxy.cfg`, chờ ghép cùng ticket 05.
