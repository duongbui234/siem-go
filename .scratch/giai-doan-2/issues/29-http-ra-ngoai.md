# 29: HTTP ra ngoài không chạm được mạng trong

**Status:** done
**Loại:** feat
**Khu vực:** platform/egress
**Thiết kế:** mục 3.8 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/29-dialer-control.md`, `net.Dialer.Control`, vì sao kiểm địa chỉ trước khi nối chứ không kiểm tên miền

**What to build:** Mọi lời gọi HTTP ra Internet của siem-go đi qua một cửa: địa chỉ nội bộ bị chặn, kể cả khi tên miền đổi IP giữa chừng hay máy chủ chuyển hướng về đó.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -run T37 ./internal/platform/egress`

- [x] `TestEgress_BlocksInternal_T37`: bảng 20 địa chỉ, gồm dạng IPv6 của IPv4, tên miền đổi IP sau lần hỏi đầu, chuyển hướng về `169.254.169.254`
- [x] Không theo chuyển hướng, không đọc proxy từ biến môi trường, hạn 20 giây
- [x] `egress.allow` mở đúng một địa chỉ đã khai
- [x] `forbidigo`: không gói nào khác tự tạo `http.Client` để ra ngoài

## Comments

**26/12/2026, Claude:** xong. 29 cách viết địa chỉ nội bộ bị chặn, gồm NAT64, 6to4 và IPv4 trong IPv6.

- Dùng `forbidigo` thay `depguard`: thứ cần cấm là `http.Client` và `http.Get`, không phải cả gói `net/http`.
- Có sẵn `DialContext` cho ticket 31 gửi thư qua cùng phép kiểm.
- Chưa có gì gọi ra ngoài.
