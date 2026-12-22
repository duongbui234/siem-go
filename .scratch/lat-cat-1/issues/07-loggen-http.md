# 07: loggen gửi HTTP

**Status:** needs-triage
**Loại:** feat
**Khu vực:** loggen
**Bài học:** `docs/bai-hoc/lat-cat-1/07-http-client.md`, "HTTP client: dùng lại kết nối, `100-continue`, gửi lại"

**What to build:** `loggen` gửi log qua HTTP có token, và phát được đúng một kịch bản với giờ bắt đầu cố định để test lặp lại được.

**Blocked by:** 02

- [ ] Các cờ ở LLD mục 12.3; cờ mâu thuẫn (`-http-url` cùng `-out`, `-scenario-once` thiếu `-scenario-start`) báo lỗi trước khi gửi gì
- [ ] Token chỉ đọc từ tệp; không xuất hiện trong log của loggen
- [ ] Test với `httptest.Server`: 503 rồi 200 thì lô được gửi lại nguyên vẹn, chờ theo `Retry-After`; 401 thì dừng với mã thoát khác 0
- [ ] Máy chủ trả 429 trước khi đọc thân: client không gửi thân (kiểm bằng số byte máy chủ nhận)
- [ ] Cùng `-seed`, `-scenario-start`: cùng từng byte log và tệp đáp án
- [ ] In lúc kết thúc: số dòng gửi, số được báo nhận, số lô gửi lại

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
