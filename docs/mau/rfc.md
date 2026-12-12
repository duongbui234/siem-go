# RFC-NNNN. <Tên đề xuất>

<!--
Khuôn RFC (quy-trinh-ky-thuat.md mục 2.2). Cần RFC khi thay đổi chạm hợp đồng: API, lược đồ sự kiện OCSF,
topic Kafka, envelope nhận log, định dạng gói nội dung, hợp đồng ext_edr. Chép thành docs/rfc/NNNN-ten.md
và thêm một dòng vào chỉ mục docs/rfc/README.md. Xoá các comment hướng dẫn khi viết xong.
-->

- **Trạng thái:** draft <!-- draft → review → final_comment → accepted; hoặc rejected, withdrawn, superseded. -->
- **Tác giả:**
- **Người duyệt:** ddevtk
- **Chạm:** <!-- tài liệu và hợp đồng bị đổi, ví dụ 06-1 mục 4. -->

**Thay đổi dd/mm/yyyy:** bản đầu.

## Tiêu chí đủ thiết kế

Tích từng ô khi RFC đã trả lời câu đó. Chưa đủ 11 ô thì chưa vào `final_comment` ([quy-trinh-ky-thuat.md mục 2.5](../quy-trinh-ky-thuat.md#25-tiêu-chí-đủ-thiết-kế)).

- [ ] 1. Vấn đề, mục tiêu, **không phải mục tiêu**; NFR-xx nào bị ảnh hưởng và đo bằng gì
- [ ] 2. Ít nhất hai phương án đã cân nhắc, kèm lý do loại
- [ ] 3. Hợp đồng có bản nháp chạy được lint: `.proto` qua `buf lint`, OpenAPI qua linter, DDL chạy được trên ClickHouse và PostgreSQL thật
- [ ] 4. Trình tự có nhánh lỗi; với mỗi phụ thuộc (Kafka, ClickHouse, PostgreSQL, Registry, Content Service): khi nó chết hoặc chậm thì thành phần làm gì
- [ ] 5. Tenant lấy từ đâu ở từng bước và bị kiểm ở đâu; người dùng chỉ có quyền một vài tenant thấy gì; T-xx mới cho mọi biên tin cậy bị chạm, đã thêm vào [D5](../05-mo-hinh-de-doa.md)
- [ ] 6. Rollout và rollback: cờ bật tắt, migration expand/contract, phiên bản lệch nhau giữa các target
- [ ] 7. Quan sát: SLI, metric, log (không chứa nội dung log của tenant ở INFO), cảnh báo nào kèm runbook nào
- [ ] 8. Kế hoạch test theo kích cỡ, ca hỏng nào được test
- [ ] 9. Dung lượng: ước lượng tài nguyên ở mức NFR (50k EPS), cái gì cạn trước
- [ ] 10. Câu hỏi còn mở không chặn mã; câu nào chặn thì đã có spike tối đa 2 ngày
- [ ] 11. Người duyệt thiết kế đã ký; người duyệt vận hành khác tác giả đã ký mục Sẵn sàng vận hành

## Tóm tắt

<!-- Một đoạn; người đọc dừng ở đây vẫn biết đề xuất là gì. -->

## Bối cảnh

<!-- Vấn đề, số đo hiện tại, NFR-xx bị ảnh hưởng. -->

## Mục tiêu và không phải mục tiêu

## Đề xuất

<!-- Sơ đồ, trình tự có nhánh lỗi. -->

## Hợp đồng

<!-- Bản nháp .proto, OpenAPI, DDL đã qua lint và chạy được. -->

## Phương án đã cân nhắc

<!-- Ít nhất hai, kèm lý do loại. -->

## Đa tenant và bảo mật

<!-- Tenant lấy từ đâu, kiểm ở đâu; T-xx mới. -->

## Sẵn sàng vận hành

<!-- Bảng câu hỏi ở quy-trinh-ky-thuat.md mục 2.4; người duyệt mục này khác tác giả. -->

## Kế hoạch test

## Rollout và rollback

<!-- Cờ, migration expand/contract, lệch phiên bản. -->

## Câu hỏi còn mở

<!-- Câu nào chặn mã thì có spike ≤ 2 ngày. -->
