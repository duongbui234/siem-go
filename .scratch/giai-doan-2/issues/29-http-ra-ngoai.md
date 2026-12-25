# 29: HTTP ra ngoài không chạm được mạng trong

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform/egress
**Thiết kế:** mục 3.8 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/29-dialer-control.md`, `net.Dialer.Control`, vì sao kiểm địa chỉ trước khi nối chứ không kiểm tên miền

**What to build:** Mọi lời gọi HTTP ra Internet của siem-go đi qua một cửa: địa chỉ nội bộ bị chặn, kể cả khi tên miền đổi IP giữa chừng hay máy chủ chuyển hướng về đó.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -run T37 ./internal/platform/egress`

- [ ] `TestEgress_BlocksInternal_T37`: bảng 20 địa chỉ, gồm dạng IPv6 của IPv4, tên miền đổi IP sau lần hỏi đầu, chuyển hướng về `169.254.169.254`
- [ ] Không theo chuyển hướng, không đọc proxy từ biến môi trường, hạn 20 giây
- [ ] `egress.allow` mở đúng một địa chỉ đã khai
- [ ] `depguard`: không gói nào khác tự tạo `http.Client` để ra ngoài

## Comments
