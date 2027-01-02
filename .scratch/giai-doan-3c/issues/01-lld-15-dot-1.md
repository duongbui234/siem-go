# 01: LLD 15 và phép thử của đợt 1

**Status:** done
**Loại:** docs
**Khu vực:** ingest, api, app, platform, ops
**Thiết kế:** mục 3C.1–3C.3, 6, 8 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md), [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md)
**Bài học:** không

**What to build:** LLD cho đợt 1: lab nhiều bản, hai HAProxy, hai địa chỉ ảo, địa chỉ người gửi, số bản đang sống, hạn mức, cách tắt. Chạy các phép thử còn thiếu trước khi chốt chỗ phụ thuộc vào chúng.

**Blocked by:** không

**Kiểm nhanh:** `make check` xanh; LLD đủ mười câu đầu của tiêu chí

- [x] Phép thử 5 (mục 8): 13 tiến trình từ image hiện có, 1.000 EPS trong 30 phút, ghi RAM của từng loại. Quá 17 GB thì hạ như kế hoạch đã ghi
- [x] Nhánh chưa thử của ADR-0068: cắt riêng Kafka của `ingest` thật đang giữ địa chỉ UDP, ghi bao lâu thì địa chỉ chuyển đi và mất bao nhiêu gói
- [x] Byte mỗi giây cao nhất của từng nguồn trên bản cài hằng ngày, chỉ đọc, không ghi tên nguồn vào repo. Nguồn nào quá 1 MB/giây thì báo ddevtk trước ticket 15. **Mới đo được 1 giờ 50 phút, tổng mọi nguồn 280 byte/giây**; phần 30 ngày theo nguồn đọc ở ticket 15
- [x] LLD chốt khoá của `siem.instances` khi một tiến trình chạy `-target=all`, và role nào được ghi bảng đó
- [x] LLD chốt đường đi của sự cố "chạm hạn mức": `ingest` không biết PostgreSQL (F-20), nên số đếm phải qua gói `app` như số gói UDP hôm nay
- [x] LLD chốt tên cột của hạn mức và của công tắc tắt đóng êm theo nguồn (G3C-10), cùng trường REST tương ứng. Chỉ thêm, không đổi trường đang có
- [x] DDL đã chạy trên PostgreSQL của lab; cấu hình HAProxy qua `haproxy -c`; cấu hình keepalived đã chạy thật
- [x] LLD ghi mọi chỗ khác kế hoạch kèm cái mất. Chỗ nào yếu hơn điều đã chốt thì hỏi ddevtk riêng chỗ đó

## Comments

02/01/2027: LLD tách ba tệp: [15](../../../docs/thiet-ke/15-nhieu-ban-va-can-bang-tai.md) (lab, HAProxy, keepalived), [15b](../../../docs/thiet-ke/15b-nhip-song-va-han-muc.md) (số bản sống, hạn mức, trần byte), [15c](../../../docs/thiet-ke/15c-dia-chi-nguoi-gui-va-cach-tat.md) (địa chỉ người gửi, cách tắt). Số đo ở [báo cáo 02/01/2027](../../../docs/nghien-cuu/2027-01-02-do-lab-nhieu-ban.md). 13 tiến trình và ba kho tốn cao nhất 4,0 GiB, không phải hạ gì.

Một chỗ chờ ddevtk, chỉ chạm ticket 09: có tách UDP ra một thùng hạn mức riêng không (LLD 15b mục 12, điểm 1).
