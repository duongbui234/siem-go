# 50: Đổi chứng chỉ mà không khởi động lại

**Status:** done
**Loại:** feat
**Khu vực:** platform, ingest, api, monitor
**Thiết kế:** mục 3A.6 (TLS) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); TD-28. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.4
**Bài học:** `docs/bai-hoc/giai-doan-3a/50-getconfigforclient.md`, `tls.Config.GetConfigForClient` và `atomic.Pointer`: đổi cấu hình dưới chân kết nối đang mở

**What to build:** Chép chứng chỉ mới vào là 8086, 8444, 6514 dùng ngay. Sắp hết hạn thì có người biết trước ba tuần.

**Blocked by:** 49 (TLS cho web)

**Kiểm nhanh:** đổi chứng chỉ trong lúc `loggen` đang gửi: không kết nối nào đứt, kết nối mới thấy chứng chỉ mới

- [x] `TestTLS_BadNewFileKeepsOld`: tệp hỏng, khoá và chứng chỉ không khớp, tệp mới ghi dở; bản cũ dùng tiếp
- [x] Không khớp quá 5 phút thì mở sự cố; còn dưới 21 ngày thì mở sự cố (dưới 3 ngày là gấp); hết hạn rồi thì nói rõ nguồn nào đang bị từ chối
- [x] Ô chứng chỉ ở trang sức khoẻ có số cho cả ba cổng, đọc từ `siem.cert_status` mà mỗi `ingest`, `api` ghi (migration `00039`)
- [x] Kết nối syslog TLS đang mở không bị cắt; TD-28 chuyển sang "Đã trả"

## Ghi chú khi làm (29/12/2026)

- Đã thử trên container thật (`make single-check`, dự án Compose riêng): xoá `certs/ingest.crt`, chạy lại `setup.sh`, cả ba cổng đổi sau 14 giây, không container nào khởi động lại, `siem.cert_status` mang hạn mới của cả ba cổng, việc `certs` chạy được bằng vai thật.
- **Chưa thử:** dòng "Kiểm nhanh" với `loggen` đang gửi. Kết nối syslog đang mở lúc đổi mới thử bằng `TestIngest_ReloadsCertificate_T21` (cửa nhận thật trên lab, một kết nối, hai dòng). Trang `/health` mới thử bằng bài test của Go, chưa mở trên bản cài.
- Hai tin `cert-expiry:`, `cert-file:` mới chạy với máy nhận giả của bài diễn tập, chưa có thư thật.
- "Nguồn nào đang bị từ chối" là mọi nguồn chưa thu hồi có loại danh tính đi qua cổng đó (token cho cửa HTTP, chứng chỉ cho syslog), không phải danh sách những ai vừa bị từ chối.
- Khác LLD bản đầu (đã sửa LLD): `siem_api` không được `DELETE` trên `siem.cert_status`; việc `certs` đọc thêm dòng mới nhất của mỗi cổng, để tiến trình chết không tự đóng sự cố; `certs.sh` không cấp chứng chỉ sống lâu hơn CA.
- Chưa canh: hạn chứng chỉ client của từng nguồn, và hạn của CA khi chứng chỉ máy chủ do nơi khác cấp.
