# ADR-0022. Luật tức thời là một target riêng đọc `events.norm` bằng nhóm riêng

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0021; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0015

## Bối cảnh và vấn đề

Luật tức thời khớp từng sự kiện một và cần ra cảnh báo trong vài giây: một địa chỉ IP nằm trong danh sách xấu, một tiến trình lạ. ADR-0015 đặt nó trong cửa nhận vì khi đó không có Kafka để đọc. Giờ Kafka ở lại (ADR-0021), và đặt bộ khớp trong cửa nhận có ba điểm yếu: luật nặng ăn CPU của việc nhận log; kết quả khớp nằm trong bộ nhớ nên mất khi tiến trình chết; muốn tách tải thì phải tách cả hai.

## Yếu tố quyết định

- INV-02: cảnh báo chỉ sinh từ sự kiện đã bền.
- T-16, NFR-17: luật hỏng không chặn việc nhận log, ghi kho hay luật khác.
- Chết một bản thì bản khác làm tiếp, không sót, không trùng cảnh báo.
- INV-08: cùng một điều kiện phải cho cùng kết quả ở luật tức thời, luật theo lịch và ô tìm kiếm.

## Phương án đã cân nhắc

1. Target `matcher` đọc `events.norm` bằng nhóm tiêu thụ riêng.
2. Khớp trong cửa nhận (ADR-0015).
3. Materialized view của ClickHouse.
4. Bộ xử lý luồng riêng (Flink).

## Quyết định

Chọn **target `matcher`**, ít nhất hai bản.

**Vòng xử lý của một lô:**

```text
1. Đọc 500 bản ghi từ events.norm, partition 3                → sự kiện đã bền từ trước (INV-02)
2. Lọc bằng hàm lọc của gói query, luật đã biên dịch sẵn      → sự kiện thứ 41 khớp luật "ip-xau"
3. Ghi cảnh báo vào topic alert, khoá = băm(luật, event_id)   → chờ Kafka xác nhận
4. Commit offset của lô                                       → chết trước bước này thì bản khác đọc lại lô,
                                                                ghi lại đúng khoá cũ, jobs gộp làm một
```

- **Không ghi thẳng PostgreSQL.** `matcher` ghi vào topic `alert`; `jobs` đọc topic đó rồi upsert vào PostgreSQL. PostgreSQL chết 40 giây lúc chuyển máy thì luật tức thời vẫn chạy, cảnh báo chỉ tới trễ.
- **Tập luật** đến từ bản chụp có phiên bản (cùng cơ chế với ADR-0023), đổi nguyên tập ở ranh giới lô. Tập mới hỏng thì giữ tập cũ và báo động. Cảnh báo ghi lại phiên bản luật đã khớp.
- **Cách ly từng luật:** `recover` riêng; đo CPU cộng dồn; quá hạn mức thì luật bị ngắt, có dòng trong bảng sức khoẻ luật và có cảnh báo vận hành. Luật bị ngắt là một điểm mù, nên không được im lặng. Biểu thức chính quy là RE2 của Go, không nổ thời gian.
- **Chỉ luật không nhớ trạng thái.** Ngưỡng và chuỗi chạy theo lịch trên kho (ADR-0027). Khi cần ngưỡng ở mức vài giây, thêm một topic chia lại theo thực thể, chỉ chứa sự kiện đã khớp điều kiện đầu; việc đó cần ADR riêng.
- **Luật mới trên dữ liệu cũ:** chạy cùng luật qua kho như một luật theo lịch, không tua offset của nhóm đang chạy.

### Hệ quả

- Tốt: luật nặng chỉ làm chậm phát hiện, không làm chậm nhận hay ghi.
- Tốt: thêm bản là thêm sức, tới 12 bản (số partition).
- Tốt: `matcher` chết thì phần của nó trễ khoảng 45 giây (thời gian Kafka nhận ra thành viên chết), không sót.
- Xấu: toàn bộ `events.norm` được đọc và giải mã thêm một lần.
- Xấu: cảnh báo đi thêm một chặng Kafka; vẫn trong vài giây.
- Xấu: một lô lớn khớp nhiều (luật viết quá rộng) làm đầy topic `alert`. Mỗi luật có trần số cảnh báo mỗi phút; chạm trần thì ghi "bị cắt" lên chính cảnh báo tổng, không bỏ im lặng.

### Xác nhận

- `_INV02`: bản ghi chưa có trong `events.norm` thì không có cảnh báo nào.
- `_T16`: một luật panic, một luật quá hạn mức; luật khác vẫn khớp, thông lượng `event-sink` không đổi.
- `_INV05`: giết `matcher` giữa bước 3 và 4; đúng một cảnh báo.
- `_INV08`: cùng bộ sự kiện, cùng điều kiện, `matcher` và kho cho cùng tập khớp.
- `depguard`: `internal/match` không import `internal/ingest`, `internal/storage`.

## Ưu nhược của từng phương án

### Target riêng đọc Kafka

- Ưu: cách ly, nhân bản và đọc lại đều có sẵn từ Kafka.
- Nhược: thêm một nhóm đọc.

### Khớp trong cửa nhận

- Ưu: nhanh nhất, không đọc lại.
- Nhược: ba điểm yếu nêu ở phần bối cảnh.

### Materialized view

- Ưu: không viết bộ khớp.
- Nhược: view lỗi làm hỏng câu INSERT; đổi luật là đổi lược đồ kho.

### Flink

- Ưu: mạnh cho tương quan có trạng thái.
- Nhược: thêm một nền JVM phải vận hành; quá nặng cho luật một sự kiện.
