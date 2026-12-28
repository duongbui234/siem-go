# 49: Mở web từ máy khác qua TLS

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** api, platform, ops
**Thiết kế:** mục 3A.6 (TLS) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-21, G3A-1. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.3
**Bài học:** `docs/bai-hoc/giai-doan-3a/49-x509-gioi-han-ten.md`, chuỗi chứng chỉ, giới hạn tên của CA, `crypto/x509` kiểm những gì; `tls.Config`

**What to build:** Điện thoại hay máy khác trong nhà mở được `https://<máy này>:8086`. CA của bản cài chỉ ký được cho đúng bản cài.

**Blocked by:** 46 (LLD 10)

**Kiểm nhanh:** `curl --cacert ca.crt https://<tên máy>:8086/login` từ một máy khác

- [ ] `TestListen_NonLoopbackNeedsTLS_T21`: chưa có chứng chỉ mà `api.listen_addr` không phải loopback thì không khởi động
- [ ] `TestCA_CannotSignOtherNames`: CA mới ký cho tên lạ và IP lạ, `crypto/x509` từ chối cả hai
- [ ] `setup.sh` nhận tên và IP của máy; bản cài cũ thay CA bằng một lệnh, Vector gửi tiếp không mất dòng nào
- [ ] Có TLS thì cookie có `Secure` và tiền tố `__Host-`; `Host` hợp lệ là tên đã khai trong chứng chỉ (T-49)
- [ ] Tối thiểu TLS 1.2; khoá riêng 0600; đường dẫn khoá sai quyền thì nói rõ
- [ ] Container gắn thư mục `certs/public/` thay cho từng tệp, nên tệp đổi tên vào là thấy
- [ ] `siemctl query` đi `https` với `SIEM_API_CA_FILE`; không đặt HSTS
- [ ] Hướng dẫn cài CA lên điện thoại và máy khác; nói rõ thêm tên ngoài giới hạn thì phải làm lại CA
