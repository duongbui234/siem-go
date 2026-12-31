# 50: Bản cài thử và trang việc cần làm

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** siemctl, web
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/50-hai-ban-cai.md`, tách hai bản cài bằng thư mục, cổng và tên dự án

**What to build:** `install --demo` dựng một bản riêng có `loggen` gửi vào; trang việc cần làm nhắc sao lưu ngoài máy, nguồn đầu tiên, danh sách xấu, luật chưa bật.

**Blocked by:** 48

**Kiểm nhanh:** `siemctl install --demo` cạnh bản thật: hai web, hai dữ liệu

- [x] Không đường nào nạp dữ liệu mẫu vào bản thật
- [x] Chưa khai nơi chép sao lưu thì sức khoẻ báo vàng, không tắt được

## Comments

**30/12/2026.** `siemctl install -demo`, trang `/todo`, `GET /v1/todo` và lời nhắc sao lưu trên `/health`, theo LLD 13 mục 3.10 (mục đó đã sửa cho khớp mã).

"Không đường nào" nghĩa là: không lệnh nào của `siemctl` đưa `loggen` hay token của nó vào bản thật (bốn đường có test `TestInstall_DemoNeverOnReal_T88`). Người cầm token của một nguồn vẫn tự gửi được log giả vào đúng nguồn đó, như mọi nguồn.

Đã thử trên Docker thật: một bản thử (thư mục tạm, dự án riêng, cổng lệch 100) cài hết các bước, `loggen` gửi vào, `/v1/todo`, `/todo` và `/health` trả đúng; `install` không `-demo` trên thư mục đó bị từ chối và không đổi tệp nào. Máy còn dưới 20 GiB trống nên bước kiểm máy của bộ cài từ chối thật; lần chạy đó gọi cùng bộ cài với phép đo đĩa giả.

Giới hạn, chưa làm:

- Chưa `upgrade` thật một bản thử (mới thử bằng Docker giả). `upgrade` giữ image `loggen` cũ.
- Bản thử không có unit systemd: không tự sao lưu theo lịch.
- Chưa dựng bản thử cạnh một bản thật do `siemctl install` dựng; bản thật trên máy này là bản cài bằng script.
- Câu trên trang việc cần làm trỏ tới `deploy/single/storage.sh`, script của repo (TD-107).

**31/12/2026.** ADR-0066 được chấp nhận, ghép vào `main`. Điều kiện "chưa thêm luật nào từ kho" của thiết kế nay đã làm (kho có từ ticket 45), chung khoá `idle-rules` với "còn luật chưa sinh cảnh báo"; không còn chỗ khác thiết kế.
