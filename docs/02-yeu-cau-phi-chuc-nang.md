# 02. Yêu cầu phi chức năng mini-siem

**Trạng thái:** Bản 1.0, Chấp nhận (ddevtk, 12/12/2026). Đây là **nguồn sự thật duy nhất** cho NFR (D2 ở [plan.md mục 3](plan.md#3-tài-liệu-bắt-buộc)). HLD, LLD, kế hoạch triển khai và test chỉ trích mã NFR-xx, không chép con số. Muốn đổi một con số thì sửa ở đây, ghi dòng Thay đổi, và nêu lý do (thường là một số đo).

**Thay đổi 12/12/2026:** bản đầu. Nhận NFR-01..18 từ [HLD](03-kien-truc-backend.md) mục 2, giữ nguyên mã và con số; thêm điều kiện đo, phase có bằng chứng đầu tiên và giả định quy mô. Sửa theo: HLD mục 2 chỉ còn trỏ về đây; tong-quan mục 2 trỏ về đây; 07 việc 0.2 sửa "NFR-01..13" thành "NFR-01..18". Ticket: `.scratch/phase-0/issues/02-prd-va-nfr.md`.

## 1. Giả định quy mô

Các con số dưới đây là **giả định**, chưa phải số đo của khách thật (ĐH#7, grill Phase 0 vòng 1 Q3). Chúng sẽ được ước lại sau đo tải ở Phase 2 (việc 2.9). Khi giả định đổi, mọi NFR phụ thuộc phải được xem lại trong cùng commit.

| Đại lượng | Giả định | Dùng cho |
|---|---|---|
| Tải bền vững của một cụm chuẩn | 50.000 EPS | NFR-01, ước lượng dung lượng (HLD mục 13.2) |
| Kích thước trung bình một log | 600 byte, tức khoảng 30 MB/s và 2,6 TB/ngày dữ liệu gốc | NFR-01, kích thước Kafka và ClickHouse |
| Số tenant mỗi cụm chuẩn | 200, tải trung bình 250 EPS mỗi tenant | NFR-06, NFR-08, số partition |
| Thời gian lưu của gói mặc định | tra cứu được 12 tháng | NFR-15 |

**Cụm chuẩn** là cấu hình ở HLD mục 13.1: Ingest Gateway 3 bản; Normalizer, Event Sink và Detection Matcher mỗi loại 3 bản; Kafka 3 broker ở ba miền lỗi; ClickHouse 2 shard × 2 replica với Keeper 3 node; PostgreSQL một primary và một standby đồng bộ. Cấu hình phần cứng của từng node chốt sau đo tải Phase 2 (việc mở 2).

**Dữ liệu chuẩn** (cho NFR-06) là 30 ngày dữ liệu `loggen` của tenant được đo, ở tải trung bình 250 EPS, tức khoảng 650 triệu sự kiện, trộn đủ các nguồn của `loggen` (07 việc 4.10).

## 2. Bảng NFR

Cột "Bằng chứng từ" là phase đầu tiên có số đo, theo [07-ke-hoach-trien-khai.md](07-ke-hoach-trien-khai.md). Ở GA, mọi dòng phải có bằng chứng đo ([plan.md mục 4](plan.md#4-kế-hoạch-phase), Phase 8).

| Mã | Chỉ tiêu | Mức | Điều kiện đo | Đo bằng | Bằng chứng từ |
|---|---|---|---|---|---|
| NFR-01 | Thông lượng bền vững | 50.000 EPS trong 30 phút | Cụm chuẩn, log trung bình 600 byte, trộn nguồn theo `loggen` | `loggen` và Prometheus (F-06) | Phase 2, việc 2.9 |
| NFR-02 | Độ trễ nhận | p99 < 1 s từ lúc nhận tới khi Kafka xác nhận | Trong lúc đo NFR-01 | histogram `siem_ingest_ack_seconds` (F-06) | Phase 2, việc 2.9 |
| NFR-03 | Độ trễ tới khi tra cứu được | p95 ≤ 15 s, p99 ≤ 60 s từ `received_at` tới khi có trong `events` | Trong lúc đo NFR-01 | probe tổng hợp (HLD mục 14) | Phase 2 |
| NFR-04 | Độ trễ phát hiện | luật tức thời p95 ≤ 30 s; luật theo lịch p95 ≤ 2 phút, từ `received_at` tới cảnh báo | Trong lúc đo NFR-01, bộ luật mặc định đang bật | probe tổng hợp | Phase 5 |
| NFR-05 | Không mất sau Ack | 0 bản ghi mất khi mất 1 node bất kỳ loại nào | Kênh có Ack (RELP, HTTP); cụm chuẩn. Bản một máy không được cam kết (ADR-0004) | đối soát đếm theo tenant và giờ (F-04), diễn tập mất node | Phase 1 (F-04), Phase 7 (diễn tập) |
| NFR-06 | Tra cứu | truy vấn 24 giờ một tenant p95 < 3 s | Dữ liệu chuẩn (mục 1), bộ truy vấn mẫu | bộ truy vấn mẫu | Phase 4, việc 4.10 |
| NFR-07 | Sẵn sàng nhận log | 99,9% theo tháng | Cụm chuẩn; chu kỳ probe chốt ở Phase 7 | probe tổng hợp | Phase 7 (beta) |
| NFR-08 | Tenant ồn ào | một tenant gửi gấp 5 lần hạn mức làm thông lượng tenant khác giảm < 5% | `globex` gấp 5 hạn mức, đo `acme` | bài test noisy neighbour | Phase 2, việc 2.5 |
| NFR-09 | Cách ly tenant | 0 ca đọc chéo tenant thành công | Bộ test cách ly ở kho và API | F-03 | Phase 3 (kho), Phase 4 (API) |
| NFR-10 | Kho điều khiển | RPO ≤ 5 phút, RTO ≤ 1 giờ cho PostgreSQL | Mất primary, khôi phục từ sao lưu | diễn tập khôi phục | Phase 7, việc 7.3 |
| NFR-11 | Kho sự kiện | mất 1 replica ClickHouse không mất dữ liệu, không dừng tra cứu | Đang chịu tải NFR-01 | diễn tập | Phase 7, việc 7.2 |
| NFR-12 | Kiểm toán | 100% lần đăng nhập, đổi quyền, đổi luật, tra cứu, xuất dữ liệu có dòng kiểm toán | Mọi API đổi trạng thái và tra cứu | test tích hợp | Phase 4 |
| NFR-13 | Chất lượng phát hiện | recall 100% trên kịch bản hồi quy; báo sai không tăng so với bản trước | Bộ hồi quy `loggen` | F-07 | Phase 1 (một luật), Phase 5 (đầy đủ) |
| NFR-14 | Cập nhật nội dung | gói nội dung đã kiểm chữ ký được áp dụng ở mọi Normalizer và Detection trong ≤ 5 phút; gói hỏng không làm dừng xử lý | Kích hoạt gói khi đang có tải | test tích hợp, metric `siem_content_active_version` | Phase 3, việc 3.12 |
| NFR-15 | Lưu trữ theo pháp lý | sự kiện của gói mặc định tra cứu được ≥ 12 tháng; Parquet đọc được ≥ 24 tháng (CMP-02) | Gói mặc định | diễn tập khôi phục | Phase 7 |
| NFR-16 | Cài tại chỗ | từ gói phát hành tới khi nhận log đầu tiên ≤ 30 phút | Bản tại chỗ một tenant, máy đạt cấu hình tối thiểu (việc mở 3) | diễn tập cài đặt | Phase 7 |
| NFR-17 | Cô lập lỗi luật | một luật lỗi hoặc chậm không làm tăng độ trễ ghi kho (NFR-03) của bất kỳ tenant nào | Tiêm một luật hỏng khi đang có tải | test tiêm luật hỏng (06-6, ADR-0006) | Phase 5 |
| NFR-18 | Hiệu lực thu hồi | thu hồi chứng chỉ hoặc token nguồn có hiệu lực trên mọi gateway: p99 ≤ 5 s khi mọi gateway khoẻ, luôn ≤ 60 s; API chỉ báo `effective` khi có bằng chứng (06-4 mục 5.5) | Nhiều gateway, có một gateway treo | histogram `siem_registry_revoke_effective_seconds`, test gateway treo | Phase 2 |

Giới hạn công bố (những gì mini-siem **không** cam kết, ví dụ syslog không có Ack ứng dụng, bản một máy không có NFR-05) nằm ở [HLD mục 2](03-kien-truc-backend.md#2-mục-tiêu-và-giới-hạn).

## 3. Quy tắc dùng

- Test hay fitness check bảo vệ một NFR ghi mã NFR trong tên hoặc comment (`CLAUDE.md`).
- Tiêu chí thoát phase chỉ trích mã NFR, không chép con số.
- Số đo được ghi vào `docs/do-tai/phase-N.md` và trỏ ngược về mã NFR.
- Một NFR không đạt ở cuối phase cần nó thì thành mục nợ TD-xx có hạn trả ([plan.md mục 4](plan.md#4-kế-hoạch-phase)).

## 4. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | Ước lại giả định quy mô (mục 1) từ số đo Phase 2 và từ đơn vị vận hành thật đầu tiên | Cuối Phase 2 |
| 2 | Chốt cấu hình phần cứng từng node của cụm chuẩn | Cuối Phase 2 |
| 3 | Chốt "máy đạt cấu hình tối thiểu" cho NFR-16 | Phase 7 |
| 4 | tong-quan mục 2 từng đề xuất đỉnh 100.000 EPS trong 10 phút; chưa thành NFR. Quyết có thêm NFR về đỉnh tải hay không | Cuối Phase 2 |
| 5 | Định nghĩa "báo sai" cho NFR-13 bằng con số (hiện chỉ là "không tăng so với bản trước") | Phase 5 |
