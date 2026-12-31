# ADR-0062. Dò lùi: chạy lại luật tức thời trên 30 ngày khi danh sách xấu có mục mới

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032 mục "Dò lùi", ADR-0054, ADR-0056

## Bối cảnh và vấn đề

ADR-0032 chốt: địa chỉ mới thêm vào danh sách thì `jobs` tìm nó trong 30 ngày đã qua, ở làn nền; trúng thì ra cảnh báo ghi rõ "phát hiện muộn". [Kế hoạch 3B](../ke-hoach/giai-doan-3b.md) mục 3B.6 chốt thêm: so hai bản của danh sách, mỗi thực thể một cảnh báo với tối đa 100 sự kiện và tổng số, không thời gian nguội, chạy lại ra đúng khoá cũ.

Còn phải chốt: tìm **theo cái gì** (theo luật hay theo khoá), cảnh báo muộn phân biệt và gộp thế nào với cảnh báo thường, và bản cũ của danh sách giữ tới bao giờ.

## Yếu tố quyết định

- INV-05: giết giữa chừng rồi chạy lại không sinh cảnh báo thứ hai.
- Ngoại lệ, mức nghiêm trọng, chế độ của luật phải được tôn trọng như khi luật chạy thường.
- Cảnh báo thường vừa ra không nuốt mất cảnh báo muộn, và ngược lại.
- Luật theo lịch không trễ quá 60 giây vì dò lùi.

## Phương án đã cân nhắc

1. Theo **luật**: với mỗi luật tức thời đang tra bảng đó, tìm sự kiện khớp ở bản mới mà không khớp ở bản đã dò.
2. Theo **khoá**: tìm khoá mới ở mọi cột địa chỉ, không qua luật.
3. Đưa lại 30 ngày sự kiện qua `matcher`.

## Quyết định

Đề xuất **phương án 1**, chỉ cho các bảng do danh sách tải ghép thành (`siem.feed_tables`, hôm nay `ip_xau`).

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| PostgreSQL | Cột `siem.alerts.run_kind` (`live`, `backmatch`; mặc định `live`); bảng `siem.retro_state`; `siem.lookup_load_feed` và câu dọn bản cũ giữ thêm bản mà `retro_state` đang trỏ |
| REST, webhook | Cảnh báo thêm `run_kind` |
| Khoá cảnh báo | Công thức không đổi: `NewAlertID(bản cài, luật, thực thể, đầu cửa sổ)`, với đầu cửa sổ là lúc **bản danh sách được tạo** |
| Gộp cảnh báo | Cảnh báo `backmatch` không nhập vào cảnh báo nào, và không cảnh báo nào nhập vào nó; thời gian nguội 0 |
| Tín hiệu | Cùng `InstantSignalID` như khi luật chạy thường, nên một sự kiện chỉ có một tín hiệu cho một luật |
| Sổ tín hiệu | Giữ 32 ngày thay vì 8 |

Giá trị viết thường (`backmatch`) cho đồng bộ với các cột liệt kê khác; kế hoạch viết hoa.

### Hệ quả

- Tốt: không có đường phát hiện thứ hai; luật tắt thì không dò, ngoại lệ vẫn chặn, luật chế độ `record` chỉ ghi tín hiệu.
- Tốt: luật kiểu "không nằm trong danh sách" tự nhiên không ra gì.
- **Cái mất:** chỉ dò cho danh sách tải. Mục mới trong bảng người dùng tự tải lên không được tìm ngược.
- **Cái mất:** luật viết hay bật **sau** khi một bản đã dò xong không được chạy trên quá khứ cho các mục cũ.
- **Cái mất:** mỗi luật mỗi ngày tối đa một triệu sự kiện khớp và 2.000 cảnh báo; quá thì ghi lỗ hổng, không dò tiếp phần đó.
- **Cái mất:** sổ tín hiệu lớn hơn tới bốn lần.

### Xác nhận

`TestRetro_ThreeDaysAgo`, `TestRetro_Once_INV05`, `TestRetro_Lane`, `TestRetro_NotMergedWithLive`, `TestLookup_KeepsRetroVersions`.

## Ưu nhược của từng phương án

### Theo luật

- Ưu: một nguồn sự thật cho "cái gì đáng báo".
- Nhược: không có luật nào tra bảng thì không tìm gì.

### Theo khoá

- Ưu: tìm cả khi không có luật.
- Nhược: phải đặt ra mức nghiêm trọng, thực thể, ngoại lệ cho một thứ không phải luật.

### Đưa lại qua `matcher`

- Ưu: dùng đúng đường chạy thường.
- Nhược: Kafka không giữ 30 ngày.
