# 06-N. <Tên phần>: <các container>

<!--
Khuôn LLD (quy-trinh-ky-thuat.md mục 2). Chép tệp này thành docs/06-thiet-ke-chi-tiet/06-N-ten.md,
commit LLD riêng trước commit mã đầu tiên của phần đó (CLAUDE.md). Xoá các comment hướng dẫn khi viết xong.
-->

**HLD cha:** [03 mục …](../03-kien-truc-backend.md)

**Trạng thái:** Bản nháp. <!-- Ba giá trị: Bản nháp; Đã duyệt (người duyệt, ngày); Thay thế bởi (tài liệu mới). -->

**Thay đổi dd/mm/yyyy:** bản đầu. <!-- Mỗi lần sửa thêm một dòng ở trên dòng cũ, ghi "Sửa theo:" nếu kéo theo tài liệu khác. -->

## Tiêu chí đủ thiết kế

Tích từng ô khi tài liệu đã trả lời câu đó, kèm mục trả lời. Chưa đủ 11 ô thì chưa viết mã ([quy-trinh-ky-thuat.md mục 2.5](../quy-trinh-ky-thuat.md#25-tiêu-chí-đủ-thiết-kế)).

- [ ] 1. Vấn đề, mục tiêu, **không phải mục tiêu**; NFR-xx nào bị ảnh hưởng và đo bằng gì (mục 1)
- [ ] 2. Ít nhất hai phương án đã cân nhắc, kèm lý do loại (mục 1 hoặc RFC)
- [ ] 3. Hợp đồng có bản nháp chạy được lint: `.proto` qua `buf lint`, OpenAPI qua linter, DDL chạy được trên ClickHouse và PostgreSQL thật (mục 4)
- [ ] 4. Trình tự có nhánh lỗi; với mỗi phụ thuộc (Kafka, ClickHouse, PostgreSQL, Registry, Content Service): khi nó chết hoặc chậm thì thành phần làm gì (mục 2, 5)
- [ ] 5. Tenant lấy từ đâu ở từng bước và bị kiểm ở đâu; người dùng chỉ có quyền một vài tenant thấy gì; T-xx mới cho mọi biên tin cậy bị chạm, đã thêm vào [D5](../05-mo-hinh-de-doa.md) (mục 2, 4)
- [ ] 6. Rollout và rollback: cờ bật tắt, migration expand/contract, phiên bản lệch nhau giữa các target (mục 7)
- [ ] 7. Quan sát: SLI, metric, log (không chứa nội dung log của tenant ở INFO), cảnh báo nào kèm runbook nào (mục 6)
- [ ] 8. Kế hoạch test theo kích cỡ, ca hỏng nào được test (mục 8)
- [ ] 9. Dung lượng: ước lượng tài nguyên ở mức NFR (50k EPS), cái gì cạn trước (mục 7)
- [ ] 10. Câu hỏi còn mở không chặn mã; câu nào chặn thì đã có spike tối đa 2 ngày (mục 9)
- [ ] 11. Người duyệt thiết kế đã ký; người duyệt vận hành khác tác giả đã ký mục 7

## 1. Mục tiêu và ranh giới

<!-- Làm gì, không làm gì; NFR-xx liên quan; phương án đã loại và vì sao. -->

## 2. Trình tự

<!-- Sơ đồ Mermaid và bảng bước; mỗi bước trong sơ đồ có một dòng trong bảng và ngược lại. Ghi tenant lấy từ đâu ở từng bước. -->

## 3. Module Go

<!-- Gói, interface chính, gói nào được import gói nào (depguard). -->

## 4. Dữ liệu

<!-- DDL, protobuf, cấu hình; đã chạy thử trên bản thật. Thay đổi chạm hợp đồng cần RFC và ADR trước. -->

## 5. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| | | |

## 6. Vận hành

<!-- Metric, cảnh báo, runbook. -->

## 7. Sẵn sàng vận hành

Người duyệt mục này khác tác giả ([quy-trinh-ky-thuat.md mục 2.4](../quy-trinh-ky-thuat.md#24-sẵn-sàng-vận-hành)).

| Câu hỏi | Trả lời |
|---|---|
| Bật, tắt, rollback thế nào? Rollback có mất dữ liệu không? | |
| Metric nào báo phải rollback? Ngưỡng bao nhiêu? | |
| SLI và SLO bị ảnh hưởng? | |
| Khi Kafka, ClickHouse, PostgreSQL, Registry, Content Service chết hoặc chậm thì thành phần làm gì? | |
| Tài nguyên nào cạn trước ở 50k EPS? | |
| Bản N và N−1 chạy cùng lúc trong lúc nâng cấp thì sao? | |
| Ai bị cảnh báo, runbook nào? | |

## 8. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| | <!-- Đo được; không có chữ "nhanh", "ổn định" không kèm số. --> |

## 9. Việc còn mở

<!-- Đánh số cố định; lựa chọn phụ thuộc quyết định còn mở ghi (tạm) kèm mã ĐH#n hoặc VM-n. -->
