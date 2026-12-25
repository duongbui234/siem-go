# 30: Khoá của bản cài

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform/secretbox, recovery, siemctl, ops
**Thiết kế:** mục 3.7 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/30-aead.md`, `crypto/cipher`, AES-GCM và dữ liệu đi kèm, vì sao nonce không được lặp

**What to build:** Bí mật của kênh gửi nằm trong PostgreSQL ở dạng đã mã hoá bằng một khoá chỉ có trên máy. Chép bí mật đó sang kênh khác, hay đổi đích của kênh, thì không mở được nữa.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race ./internal/platform/secretbox`

- [ ] Mã hoá gắn với mã kênh và đích; sửa một byte hay đổi đích thì từ chối
- [ ] `setup.sh` sinh `install.key_file`, 0600; bản cài cũ được thêm khoá khi lên bản mới, không đè khoá đang có
- [ ] Khoá có trên phiếu khôi phục; `kit check` đòi nó
- [ ] T-47 vào mô hình đe doạ
- [ ] **Cần ddevtk:** in lại phiếu khôi phục, vì phiếu hiện tại chưa có mục này

## Comments
