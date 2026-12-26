# 30: Khoá của bản cài

**Status:** done
**Loại:** feat
**Khu vực:** platform/secretbox, recovery, siemctl, ops
**Thiết kế:** mục 3.7 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/30-aead.md`, `crypto/cipher`, AES-GCM và dữ liệu đi kèm, vì sao nonce không được lặp

**What to build:** Bí mật của kênh gửi nằm trong PostgreSQL ở dạng đã mã hoá bằng một khoá chỉ có trên máy. Chép bí mật đó sang kênh khác, hay đổi đích của kênh, thì không mở được nữa.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race ./internal/platform/secretbox`

- [x] Mã hoá gắn với mã kênh và đích; sửa một byte hay đổi đích thì từ chối
- [x] `setup.sh` sinh `SIEM_INSTALL_KEY` trong `secrets.env`, 0600; bản cài cũ được thêm khoá khi lên bản mới, không đè khoá đang có
- [x] Khoá có trên phiếu khôi phục; `kit check` đòi nó
- [x] T-47 vào mô hình đe doạ
- [x] **Cần ddevtk:** in lại phiếu khôi phục, vì phiếu hiện tại chưa có mục này

## Comments

**26/12/2026, Claude:** phần mã xong; còn ô cuối chờ ddevtk, sau khi bản cài hằng ngày lên bản này.

- Khoá đi bằng `SIEM_INSTALL_KEY` thay cho một đường dẫn `install.key_file`: mọi bí mật khác của bản cài đã đi đường đó.
- Thêm so với ticket: PostgreSQL giữ một dấu của khoá, nên gõ nhầm khoá lúc dựng lại máy thì `migrate up` từ chối ngay. Phiếu chưa kiểm, quá 90 ngày, hay in từ trước khi có mục này là một sự cố nhẹ (ADR-0044 đã hứa điều đó).
- Chạy các bài song song làm lộ một lỗi có sẵn: phép kiểm sức khoẻ của PostgreSQL hỏi qua socket, mà lúc khởi tạo thì máy chủ tạm cũng trả lời ở đó, nên `up.sh` có thể chạy `migrate` đúng lúc nó đang tắt. Nay hỏi qua TCP, ở cả lab lẫn kiểu một máy.

**26/12/2026, Claude:** xong. ddevtk đã in lại phiếu và huỷ phiếu cũ; `backup kit check` đạt lúc 23:18 (16:18:30Z) trên bản cài hằng ngày, gồm cả mục 6.
