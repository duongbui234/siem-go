# 56: Parser IIS, PostgreSQL, MySQL

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** content
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.7; mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/56-nhieu-dong-mot-su-kien.md`, định dạng nhiều dòng và giới hạn đã chốt

**What to build:** Ba parser.

**Blocked by:** 39

**Kiểm nhanh:** `siemctl parser list` in ba dòng "6/6 cổng"

- [x] Sáu cổng cho ba parser (`iis`, `postgresql`, `mysql`, thêm `postgresql-json`; `TestContentParsers_F21`)
- [x] Chỗ định dạng viết nhiều dòng được nói rõ là chỉ đọc dòng đầu (đầu mỗi tệp parser; IIS một yêu cầu một dòng)

## Comments

**30/12/2026.** Xong **MySQL** (đủ sáu cổng, mẫu viết theo tài liệu, chưa thử với MySQL thật). **IIS và PostgreSQL chưa làm:** cần dạng giờ mới và `append` của ADR-0064, đang Đề xuất. Ticket còn mở.

- Bộ đọc `syslog` từng đoán dòng MySQL trần (mở đầu bằng giờ ISO) là rsyslog rồi báo hỏng. Nay dòng không có `<PRI>` mà header không đọc được thì coi là không có header (LLD 11 mục 3.3).
- Tên đăng nhập lấy tham lam, khác bảng ở LLD 14: xem lý do ở mục 3.7.
- Slow query log không đọc (LLD 14 mục 12).

**31/12/2026.** Xong **IIS** và **PostgreSQL** (`postgresql`, `postgresql-json`), sau ADR-0064. Cổng kiểm đã chạy bằng `siemctl parser test`: 6/6 cho cả ba. **Chưa chạy** `siemctl parser list` trên bản cài. Mẫu IIS viết theo tài liệu công khai của Microsoft, chưa thử với IIS thật; mẫu PostgreSQL lấy từ 18.7 thật chạy trong container riêng (TD-126).

Cần ddevtk xem (LLD 14 mục 3.7):

- **T-94, mới:** người chưa đăng nhập chèn được dòng giả vào log `stderr` của PostgreSQL khi `log_line_prefix` có `%u` hay `%d`. Parser chặn được giả đăng nhập được, không chặn được đăng nhập hỏng có giờ giả. Nhận rủi ro còn lại, hay muốn cách khác.
- Khác bản thiết kế: `ket-noi` đòi header syslog (cổng 3 đòi `dst_endpoint`); đăng nhập được với tên có dấu cách là "chưa có lớp".
- Kho Sigma không có nguồn logsource riêng cho IIS hay PostgreSQL; luật `webserver` đã nhận IIS qua lớp 4002, nên `internal/sigma/logsources.yaml` không đổi.
