# 13: `loggen` gửi HTTP

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** loggen
**Thiết kế:** mục 3.12 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/13-http-client.md`, `http.Client`, dùng lại kết nối, đọc hết và đóng thân phản hồi, thử lại có giãn cách

**What to build:** Một lệnh sinh kịch bản dò mật khẩu và gửi qua HTTP, tự gửi lại đúng từng byte khi gặp 429, 503 hay mất kết nối.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race ./internal/loggen/... ./cmd/loggen/...`

- [ ] `TestHTTPSender_RetriesSameBytes_INV11`: 503 hai lần, ba thân nhận được giống hệt nhau
- [ ] `TestHTTPSender_StopsOn401`; 15 phút không xong thì mã 1 và in số lô còn lại
- [ ] Token đọc từ tệp, không có cờ nào nhận token thẳng
- [ ] Cờ `-ca-file`, `-resend`, `-batch`, `-clients`, `-scenario-once`, `-scenario-start`
- [ ] Tệp đáp án có `src_ip` và số dòng đã nhận 200
- [ ] Đã chạy `loggen … -resend 3`: số `event_id` khác nhau trong kho bằng số dòng đã sinh

## Comments
