# 19: Hai `matcher`, hai `normalizer`, hai `event-sink`: chết hay dừng hình đều không mất, không trùng

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** match, normalize, sink, kafkax, e2e
**Thiết kế:** mục 3C.4 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0022](../../../docs/adr/0022-luat-tuc-thoi-doc-kafka.md); INV-02, INV-05
**Bài học:** `docs/bai-hoc/giai-doan-3c/19-nhom-doc-doi-nguoi.md`, nhóm đọc Kafka chia lại phần việc; rời nhóm êm khác bị loại thế nào

**What to build:** Chạy hai bản thật của từng target đọc Kafka và chứng minh ba ca: chết, dừng hình, kho chết. Phần lớn mã đã có; ticket này tìm chỗ sai khi có bản thứ hai chạy cạnh.

**Blocked by:** 16

**Kiểm nhanh:** dừng hình một `matcher` 60 giây: số cảnh báo như khi chạy một bản

- [ ] `TestMatcher_FrozenThenRejoins_INV05`
- [ ] `TestSink_ClickHouseDownTwoInstances`: ClickHouse bị cắt 2 phút, nhóm đọc không chia lại lần nào, chạy tiếp thì đủ dòng
- [ ] Giết một trong hai `normalizer` giữa lô: kho đủ dòng, không trùng
- [ ] Tắt êm một bản: phần việc sang bản kia ngay, không chờ 45 giây. Chỉ đúng khi không đặt khoá `instance`; đo cả hai cách và ghi vào tài liệu vận hành
- [ ] Tài liệu vận hành nói trần tín hiệu 2.000 là của mỗi `matcher` (TD-87 giữ như vậy)
