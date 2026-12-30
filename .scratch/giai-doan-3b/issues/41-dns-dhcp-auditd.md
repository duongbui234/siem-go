# 41: Parser BIND, dnsmasq, DHCP, auditd

**Status:** done
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/41-dns-va-dhcp.md`, lớp 4003 và 4004

**What to build:** Bốn parser; auditd không ghép nhiều dòng thành một sự kiện (ADR-0036 mục 7).

**Blocked by:** 39, 43 (trường `query.hostname`, LLD 13 mục 3.11)

**Kiểm nhanh:** gửi log truy vấn DNS rồi tìm theo `dns_query`

- [x] Sáu cổng cho bốn parser
- [x] Tài liệu parser nói rõ auditd mỗi dòng một sự kiện

## Comments

30/12/2026 (Claude). Xong: `bind` (truy vấn, hỏng, bị từ chối, chép vùng), `dnsmasq` (DNS và, qua `include`, DHCP), `dhcp` (ISC dhcpd và dnsmasq-dhcp, tám loại thông điệp; OCSF còn loại 9 Expire, chưa có dòng nào), `auditd` (`USER_AUTH`, `USER_LOGIN` 3002; còn lại lớp 0); mục `linux/auditd` của bộ dịch Sigma cùng `never_one_record` (54/54 luật `linux/auditd` của SigmaHQ `r2026-07-01` dịch được); `kv` đọc được byte `0x1D`, `#035` và dấu `'` trong `msg='…'`.

Đã thử: dòng thật của BIND 9.20.30, ISC dhcpd 4.4.3-P1, dnsmasq 2.91 chạy trong container; sáu cổng; luật auditd dịch ra chạy trên dòng mẫu qua parser thật. Chưa thử: auditd thật (TD-114); `DHCPRELEASE`, `DHCPINFORM` của ISC (viết theo tài liệu); phần "Kiểm nhanh" trên bản cài (mới thử tới parser, `query.hostname` có trong dòng kho của `rulesample`).

Nợ mới: TD-114, TD-115, TD-116.

Kho Sigma sau khi thêm `linux/auditd` (SigmaHQ r2026-07-01): dịch được 2.886 trên 2.982 (trước: 2.832 trên 2.928), trong đó auditd 54 trên 54; `make sigma-verify` vẫn 447 trên 450.
