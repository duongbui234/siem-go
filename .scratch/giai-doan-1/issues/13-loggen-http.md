# 13: `loggen` gửi HTTP

**Status:** done
**Loại:** feat
**Khu vực:** loggen
**Thiết kế:** mục 3.12 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/13-http-client.md`, `http.Client`, dùng lại kết nối, đọc hết và đóng thân phản hồi, thử lại có giãn cách

**What to build:** Một lệnh sinh kịch bản dò mật khẩu và gửi qua HTTP, tự gửi lại đúng từng byte khi gặp 429, 503 hay mất kết nối.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race ./internal/loggen/... ./cmd/loggen/...`

- [x] `TestHTTPSender_RetriesSameBytes_INV11`: 503 hai lần, ba thân nhận được giống hệt nhau
- [x] `TestHTTPSender_StopsOn401`; 15 phút không xong thì mã 1 và in số lô còn lại
- [x] Token đọc từ tệp, không có cờ nào nhận token thẳng
- [x] Cờ `-ca-file`, `-resend`, `-batch`, `-clients`, `-scenario-once`, `-scenario-start`
- [x] Tệp đáp án có `src_ip` và số dòng đã nhận 200
- [x] Đã chạy `loggen … -resend 3`: số `event_id` khác nhau trong kho bằng số dòng đã sinh

## Comments

- 24/12/2026: xong. Đã chạy thật trên bản cài tạm: `-resend 3 -duration 20s`, tắt `siem-go` khoảng 15 giây giữa chừng; `loggen` thử lại 25 lần, thoát mã 0; kho thêm đúng 1.059 `event_id` khác nhau (bằng số dòng loggen báo đã nhận) trong 3.177 dòng. Token sai và CA sai dừng ngay, mã 1; Ctrl+C gửi nốt rồi thoát mã 0.
- LLD 03 mục 3.12 được bổ sung những chỗ còn trống: lô lưng chừng đi sau 200 ms, 5xx khác 503 thì thử lại, 3xx thì dừng, `http://` chỉ tới máy cục bộ, Ctrl+C, hai loại dòng trong tệp đáp án.
- Thử `Expect: 100-continue` rồi bỏ: không có nó, 401 vẫn về đủ 150 trên 150 lần với thân 0,4 tới 4 MB.
