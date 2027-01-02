# 01: LLD 15 và phép thử của đợt 1

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** ingest, api, app, platform, ops
**Thiết kế:** mục 3C.1–3C.3, 6, 8 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md), [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md)
**Bài học:** không

**What to build:** LLD cho đợt 1: lab nhiều bản, hai HAProxy, hai địa chỉ ảo, địa chỉ người gửi, số bản đang sống, hạn mức, cách tắt. Chạy các phép thử còn thiếu trước khi chốt chỗ phụ thuộc vào chúng.

**Blocked by:** không

**Kiểm nhanh:** `make check` xanh; LLD đủ mười câu đầu của tiêu chí

- [ ] Phép thử 5 (mục 8): 13 tiến trình từ image hiện có, 1.000 EPS trong 30 phút, ghi RAM của từng loại. Quá 17 GB thì hạ như kế hoạch đã ghi
- [ ] Nhánh chưa thử của ADR-0068: cắt riêng Kafka của `ingest` thật đang giữ địa chỉ UDP, ghi bao lâu thì địa chỉ chuyển đi và mất bao nhiêu gói
- [ ] Byte mỗi giây cao nhất của từng nguồn trên bản cài hằng ngày, chỉ đọc, không ghi tên nguồn vào repo. Nguồn nào quá 1 MB/giây thì báo ddevtk trước ticket 15
- [ ] LLD chốt khoá của `siem.instances` khi một tiến trình chạy `-target=all`, và role nào được ghi bảng đó
- [ ] LLD chốt đường đi của sự cố "chạm hạn mức": `ingest` không biết PostgreSQL (F-20), nên số đếm phải qua gói `app` như số gói UDP hôm nay
- [ ] LLD chốt tên cột của hạn mức và của công tắc tắt đóng êm theo nguồn (G3C-10), cùng trường REST tương ứng. Chỉ thêm, không đổi trường đang có
- [ ] DDL đã chạy trên PostgreSQL của lab; cấu hình HAProxy qua `haproxy -c`; cấu hình keepalived đã chạy thật
- [ ] LLD ghi mọi chỗ khác kế hoạch kèm cái mất. Chỗ nào yếu hơn điều đã chốt thì hỏi ddevtk riêng chỗ đó
