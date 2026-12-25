# 33: Cảnh báo của luật cũng đi ra ngoài

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** detect, notify
**Thiết kế:** mục 3.7 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/33-giao-dich-chung.md`, ghi hai việc trong một giao dịch, vì sao không gửi thẳng từ chỗ tạo cảnh báo

**What to build:** Luật kêu thì có tin: tên luật, mức, ai, bao nhiêu sự kiện, lúc nào. Mỗi kênh chọn mức thấp nhất nó nhận.

**Blocked by:** 31 (Lá thư đầu tiên)

**Kiểm nhanh:** gõ sai mật khẩu SSH năm lần trên lab, một thư

- [x] `TestOutbox_SameTxAsAlert_INV05`: có cảnh báo thì có tin, không có cảnh báo thì không có tin
- [x] Tính lại cùng cửa sổ không sinh tin thứ hai
- [x] `min_severity` theo từng kênh; Telegram để mức cao (mặc định của Telegram đặt ở ticket 32)
- [x] Tin không chứa dòng log (G2-8)

## Comments

**26/12/2026, Claude:** mã xong. Bài đi hết đường (`TestE2E_BruteForce_F07`) thấy đúng một tin trong hộp thư chờ sau một đợt dò mật khẩu. Còn "kiểm nhanh" bằng một thư thật, chờ cùng ticket 31.
