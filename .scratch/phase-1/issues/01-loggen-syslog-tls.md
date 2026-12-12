# 01: `loggen` gửi syslog TLS

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest

**What to build:** `loggen` gửi bản ghi syslog qua TLS có chứng chỉ client, khung octet-counting (RFC 5425), tới một địa chỉ cho trước, để mọi test và E2E của Phase 1 có nguồn log thật thay vì chỉ in ra màn hình.

**Blocked by:** None (can start immediately)

- [ ] Cờ `-addr`, `-tls-cert`, `-tls-key`, `-tls-ca`; thiếu một trong ba tệp TLS khi có `-addr` thì dừng với lỗi rõ trước khi gửi
- [ ] Gửi được tới `openssl s_server -Verify` dùng CA lab (`make lab-certs`); máy chủ thấy đúng chứng chỉ client và đúng khung octet-counting
- [ ] Cùng seed thì chuỗi bản ghi và ground truth (`-truth`) giống hệt khi ghi ra tệp hay gửi qua mạng
- [ ] Mất kết nối giữa chừng: báo lỗi và thoát mã khác 0, không treo; mọi thao tác chặn select cùng `ctx.Done()`
- [ ] Test tích hợp với máy chủ TLS trong test (chứng chỉ sinh trong test); điểm hỏng: CA lạ thì bắt tay thất bại
- [ ] TD-02 vẫn nợ: tenant còn nằm trong STRUCTURED-DATA; ghi rõ trong doc comment rằng gateway không dùng giá trị đó
