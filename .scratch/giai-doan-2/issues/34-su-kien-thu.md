# 34: Sự kiện thử mỗi 10 giây

**Status:** done
**Loại:** feat
**Khu vực:** monitor, siemctl
**Thiết kế:** mục 3.3 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/34-ngan-sach-loi.md`, cửa sổ trượt bằng thùng 5 phút, tốc độ tiêu ngân sách lỗi

**What to build:** siem-go tự gửi một dòng log qua cửa thật rồi đi tìm nó trong kho. Nhận log hỏng hay tìm thấy trễ thì thành sự cố trong khoảng một phút, còn một lần hỏng lẻ thì không.

**Blocked by:** 28 (Máy tắt không phải là sự cố)

**Kiểm nhanh:** dừng Kafka của lab, có sự cố trong hai phút

- [x] `TestBurnRate_OneMinuteOutage`: sáu lần hỏng liền thì mở, một lần lẻ thì không; dưới 30 mẫu thì không tính
- [x] `siemctl smoke setup` tạo nguồn dành riêng `smoke` và token của nó
- [x] Khởi động lại không mất lịch sử; giữ 28 ngày
- [x] Số NFR-03 và NFR-19 thật, ghi rõ không gồm lúc máy tắt

## Comments

**26/12/2026, Claude:** xong. Kafka treo thì `ingest-failing` mở sau 77 giây.

- Bản cài một máy tự bật sự kiện thử ở lần lên bản kế tiếp, vì nó đã có nguồn. Từ lúc đó kho và bản lưu có thêm 8.640 dòng mỗi ngày.
- Hai con số của NFR-03 và NFR-19 bắt đầu đo từ lần lên bản đó; đủ 28 ngày mới là con số của cả cửa sổ.
