# ADR-0015. Luật tức thời khớp trên đường nhận, phát kết quả sau khi sự kiện đã bền

- **Trạng thái:** Bị thay bởi ADR-0022 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0006

## Bối cảnh và vấn đề

ADR-0006 chọn bộ khớp viết bằng Go đọc Kafka, chạy bên cạnh đường ghi kho. Kafka không còn (ADR-0013), nên bộ khớp mất chỗ đọc. Phần còn đúng của ADR-0006: luật tức thời viết bằng Go, không nằm trong ClickHouse, và luật hỏng không được chặn việc ghi.

Luật tức thời làm ở bước 4. ADR này chốt vị trí của nó sớm, vì vị trí đó ảnh hưởng tới hình dạng của cửa nhận.

## Yếu tố quyết định

- INV-02: cảnh báo chỉ sinh từ sự kiện đã bền.
- T-16, NFR-17: luật hỏng hoặc chậm không chặn việc nhận log và không chặn luật khác.
- Không thêm một hàng đợi bền thứ hai.

## Phương án đã cân nhắc

1. Khớp trong bộ nhớ trên đường nhận, giữ kết quả lại, phát khi lô đã bền.
2. Bộ khớp đọc lại sự kiện từ kho hoặc WAL sau khi ghi.
3. Materialized view của ClickHouse.

## Quyết định

Chọn **khớp trên đường nhận, phát sau khi bền**:

1. Sau khi chuẩn hoá, sự kiện đi qua bộ luật đã biên dịch. Bộ lọc dùng đúng hàm lọc của gói `query` (INV-08).
2. Kết quả khớp đi kèm lô. Lô ghi hỏng thì kết quả bị bỏ cùng lô.
3. Lô bền rồi thì kết quả vào một vòng đệm có trần, bộ lập lịch lấy ra và ghi PostgreSQL.
4. Vòng đệm tràn, luật bị ngắt, hoặc tiến trình chết trước khi ghi PostgreSQL thì để lại **khoảng hở**. Bộ lập lịch chạy lại luật đó trên kho cho khoảng hở.
5. Mỗi luật có `recover` và hạn mức riêng. Luật panic thì bị ngắt, các luật khác chạy tiếp.

Ở lát cắt đầu chỉ có luật theo lịch (ADR-0018). Cửa nhận chưa có móc nào cho luật tức thời; thêm ở bước 4.

### Hệ quả

- Tốt: không đọc lại dữ liệu vừa ghi, độ trễ thấp.
- Tốt: khoảng hở dùng chung cơ chế với luật theo lịch.
- Xấu: luật tốn CPU trên đường nhận, nên phải đo và có hạn mức.

### Xác nhận

- Test `_INV02`: kho lỗi thì không có tín hiệu nào.
- Test `_T16`: một luật panic, một luật vượt hạn mức; log vẫn được nhận, luật khác vẫn khớp.
- Cả hai test viết ở bước 4.

## Ưu nhược của từng phương án

### Khớp trên đường nhận

- Ưu: nhanh nhất; không cần hàng đợi mới.
- Nhược: chia CPU với việc nhận.

### Đọc lại sau khi ghi

- Ưu: tách hẳn khỏi đường nhận.
- Nhược: cần con trỏ đọc bền và đọc mỗi sự kiện hai lần.

### Materialized view

- Ưu: không viết bộ khớp.
- Nhược: một view lỗi làm hỏng cả câu INSERT, đúng thứ ADR-0006 đã tránh; học SQL thay vì Go.
