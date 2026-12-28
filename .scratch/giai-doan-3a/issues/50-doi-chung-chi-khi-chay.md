# 50: Đổi chứng chỉ mà không khởi động lại

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, ingest, api, monitor
**Thiết kế:** mục 3A.6 (TLS) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); TD-28. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.4
**Bài học:** `docs/bai-hoc/giai-doan-3a/50-getconfigforclient.md`, `tls.Config.GetConfigForClient` và `atomic.Pointer`: đổi cấu hình dưới chân kết nối đang mở

**What to build:** Chép chứng chỉ mới vào là 8086, 8444, 6514 dùng ngay. Sắp hết hạn thì có người biết trước ba tuần.

**Blocked by:** 49 (TLS cho web)

**Kiểm nhanh:** đổi chứng chỉ trong lúc `loggen` đang gửi: không kết nối nào đứt, kết nối mới thấy chứng chỉ mới

- [ ] `TestTLS_BadNewFileKeepsOld`: tệp hỏng, khoá và chứng chỉ không khớp, tệp mới ghi dở; bản cũ dùng tiếp
- [ ] Không khớp quá 5 phút thì mở sự cố; còn dưới 21 ngày thì mở sự cố (dưới 3 ngày là gấp); hết hạn rồi thì nói rõ nguồn nào đang bị từ chối
- [ ] Ô chứng chỉ ở trang sức khoẻ có số cho cả ba cổng, đọc từ `siem.cert_status` mà mỗi `ingest`, `api` ghi (migration `00039`)
- [ ] Kết nối syslog TLS đang mở không bị cắt; TD-28 chuyển sang "Đã trả"
