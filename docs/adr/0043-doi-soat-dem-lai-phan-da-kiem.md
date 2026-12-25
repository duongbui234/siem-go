# ADR-0043. Mỗi lượt đối soát đếm lại cả phần đã kiểm, tới 6 ngày gần nhất

- **Trạng thái:** Đề xuất
- **Ngày:** 25/12/2026
- **Người quyết định:** ddevtk (chốt hướng ở G2-3; chưa duyệt văn bản này, nhất là trần 6 ngày)
- **Thay thế:** không. Bổ sung ADR-0024 (mục Đối soát) và ADR-0026 (tên tệp Parquet)

## Bối cảnh và vấn đề

ADR-0024 chỉ kiểm phần mới, từ `verified_to` tới offset đã chốt. Khối đã kiểm rồi mới mất thì không ai biết: một lệnh xoá nhầm, vài khối hỏng trên đĩa, hay một lỗi của kho lúc gộp khối. Kafka vẫn còn dữ liệu để bù mà không ai đi bù.

Lý do ngại đếm lại là giá. [Số đo ngày 25/12/2026](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#2-đếm-offset) cho thấy giá thấp: 259 triệu offset, tức 72 giờ ở 1.000 EPS, đếm chính xác bằng `groupBitmap` trong khoảng 5 giây và 45 MB.

## Yếu tố quyết định

- INV-12: đã chốt offset thì phải có trong kho; thiếu thì phát hiện được và bù được.
- Càng ít trường hợp riêng càng ít chỗ sai: bộ đối soát sai thì tệ hơn không có.
- Kho được xoá dòng hết hạn; đó không phải là mất.

## Phương án đã cân nhắc

1. Mỗi lượt đếm lại mọi thứ Kafka còn giữ, tới 6 ngày gần nhất.
2. Mỗi lượt đếm lại 1 giờ gần nhất, cộng một lát quay vòng của 72 giờ trước.
3. Chỉ phần mới, như ADR-0024.

## Quyết định

Chọn **phương án 1**.

```text
partition 3, lượt 10:15
offset đầu Kafka còn giữ                      → 14.100.000
offset của thời điểm 6 ngày trước             → 9.800.000
đếm từ số lớn hơn trong hai số đó             → [14.100.000, 18.450.000) = 4.350.000
kho có, đếm bằng groupBitmap(offset)          → 4.349.900 → thiếu 100, đi tìm và bù
```

- **Vì sao có trần 6 ngày.** Từ ADR-0042, bản cài ít tải có thể giữ log trong Kafka hàng tuần, lâu hơn hạn giữ ngắn nhất của kho (7 ngày). Không có trần thì đối soát thấy dòng đã hết hạn là "thiếu", đọc bù, rồi kho lại xoá, mãi mãi.
- Phần chưa kiểm lần nào thì luôn được kiểm, kể cả cũ hơn 6 ngày.
- Lúc đọc bù, bản ghi đã quá `expires_at` không được ghi lại; nó là "thiếu có lý do", như bản ghi nằm trong topic lỗi.
- Chỉ lọc theo `offset`, không lọc theo giờ, nên không có phép đếm "rẻ mà không chắc" nào.
- Trần 300 triệu offset mỗi lượt. Vượt thì kiểm phần mới nhất trước, phần còn lại quay vòng, và có số đo cho biết một vòng mất bao lâu.
- `verified_to` vẫn còn: nó nói phần nào được phép xuất ra bản lưu.

Hai điều nhỏ đi kèm:

- **Một bản sao thì bù ngay.** ADR-0024 chờ 10 phút để ClickHouse tự chép giữa hai bản sao. Có một bản thì không có gì để chờ.
- **Hạn chót đọc bù** là lúc Kafka xoá bản ghi, không phải 72 giờ cố định.
- **Tên tệp Parquet** có thêm 8 ký tự đầu của mã topic: `events/dt=2026-12-23/p=3/0b9d6c1e-18380000-18450000.parquet`. Tạo lại topic trong ngày thì offset đếm lại từ 0, và thiếu phần này là hai tệp trùng tên.

### Hệ quả

- Tốt: mất ở đâu trong 6 ngày gần nhất, mà Kafka còn giữ, thì lượt kế là biết, tức khoảng 5 phút.
- Tốt: một câu đếm thay cho hai kiểu đếm và một lịch quay vòng.
- Xấu: khoảng 5 giây của 8 luồng mỗi 5 phút ở 1.000 EPS. Bản cài 10 EPS thì không đáng kể.
- Xấu: mất ở chỗ Kafka đã xoá thì đối soát không thấy. Phần đó chỉ còn trong bản lưu.
- Xấu: số đo lấy từ bảng 9 cột. Phải đo lại trên `siem.events` thật trước khi viết LLD.

### Xác nhận

- `TestReconcile_DropPart_INV12` (F-13): xoá tay một khối trước và sau `verified_to`; cả hai được bù ở lượt kế.
- `TestReconcile_ExpiredIsNotMissing`: lớp thời hạn 7 ngày, Kafka còn giữ 20 ngày; không lượt nào đọc bù dòng đã hết hạn.
- `TestReconcile_BlindCounter`: phép đếm giả luôn trả "đủ" thì bộ test phải đỏ.

## Ưu nhược của từng phương án

### Một giờ gần nhất cộng lát quay vòng

- Ưu: đọc ít hơn.
- Nhược: khối cũ hơn 1 giờ mất thì tới một ngày sau mới biết; thêm một lịch phải nhớ và phải thử.

### Chỉ phần mới

- Ưu: rẻ nhất.
- Nhược: mất sau khi kiểm thì không bao giờ biết.

## Thông tin thêm

Kế hoạch ở [khối 2.1](../ke-hoach/giai-doan-2.md#21-đối-soát-offset-và-đọc-bù).
