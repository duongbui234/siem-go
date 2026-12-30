# 41: Parser BIND, dnsmasq, DHCP, auditd

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/41-dns-va-dhcp.md`, lớp 4003 và 4004

**What to build:** Bốn parser; auditd không ghép nhiều dòng thành một sự kiện (ADR-0036 mục 7).

**Blocked by:** 39, 43 (trường `query.hostname`, LLD 13 mục 3.11)

**Kiểm nhanh:** gửi log truy vấn DNS rồi tìm theo `dns_query`

- [ ] Sáu cổng cho bốn parser
- [ ] Tài liệu parser nói rõ auditd mỗi dòng một sự kiện
