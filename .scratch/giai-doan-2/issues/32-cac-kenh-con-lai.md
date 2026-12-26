# 32: Telegram, Slack, webhook, và kênh nhận thay

**Status:** done
**Loại:** feat
**Khu vực:** notify
**Thiết kế:** mục 3.7 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/32-http-thu-lai.md`, thử lại có lùi dần, 429 và `Retry-After`, đọc hết rồi đóng thân trả lời

**What to build:** Sự cố gấp kêu trên điện thoại. Kênh nào hỏng thì kênh khác nhận thay, kể cả những tin kênh đó còn nợ, và việc kênh hỏng cũng là một sự cố.

**Blocked by:** 29 (HTTP ra ngoài); 31 (Lá thư đầu tiên)

**Kiểm nhanh:** `siemctl notify test dien-thoai`: một tin Telegram thật

- [x] **Cần ddevtk:** một bot Telegram, token nhập qua ô riêng. Thử một tin thật trước khi viết tiếp
- [x] `TestChannel_RedHandsOverBacklog`: hỏng ba lần liền thì kênh đỏ, kênh khác nhận cả tin cũ
- [x] Quá 20 tin chờ thì gom thành một; 429 thì chờ đúng số giây được bảo
- [x] Chữ ký HMAC của webhook; `<!channel>` của Slack và Markdown của Telegram không có tác dụng (T-04)
- [x] Slack chỉ thử với máy chủ giả
- [x] `TestNotify_ErrorsHideURL_T11`: lỗi của `net/http` chép cả URL, mà URL của Slack và Telegram là bí mật (từ ticket 31)

## Comments

**26/12/2026, Claude:** mã xong, thử với máy chủ giả. Còn đúng ô đầu: một tin Telegram thật.

- Bị từ chối thẳng một lần (sai token, bot bị chặn, sai mật khẩu thư) là đỏ ngay, không đợi đủ ba lần.
- Khi có token: `siemctl notify add dien-thoai -kind telegram -target <mã cuộc trò chuyện>`, rồi `siemctl notify test dien-thoai`.

**26/12/2026, Claude, sau rà soát mã:** cả địa chỉ của webhook giờ là bí mật: `siemctl notify add <tên> -kind webhook` hỏi địa chỉ rồi khoá ký, không nhận `-target`. Tắt một kênh thì tin nó còn nợ sang kênh khác. Bên nhận bảo chờ bao lâu thì cả tin lẫn kênh chờ đúng chừng ấy.

**26/12/2026, Claude:** xong. Kênh `dien-thoai` đã khai trên bản cài hằng ngày; tin thử đi sau 4 giây và ddevtk thấy nó trên Telegram. `siemctl smoke` đạt đủ 7 chặng, báo qua cả hai kênh sau 30,7 giây.
