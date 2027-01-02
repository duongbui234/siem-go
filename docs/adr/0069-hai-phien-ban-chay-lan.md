# ADR-0069. Hai phiên bản liền nhau chạy lẫn và lùi được; câu "nâng cấp không mất log" chờ tới khi có lệnh cài nhiều bản

- **Trạng thái:** Chấp nhận (ddevtk, 02/01/2027)
- **Ngày:** 02/01/2027
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung [ADR-0030](0030-ba-mien-loi-hai-kieu-cai.md), bảng "Được phép nói gì"

## Bối cảnh và vấn đề

Khi nâng cấp từng tiến trình, bản cũ và bản mới chạy cạnh nhau: cùng lược đồ PostgreSQL và ClickHouse, cùng bản ghi trong Kafka. Nâng xong mà hỏng thì phải lùi được. NFR-26 hứa điều đó cho một phiên bản, nhưng chưa nói khi nào được xoá cột cũ.

Hôm nay `TestMigrations_UpOnlyAdds` cấm xoá mãi mãi. An toàn, nhưng cột và bảng bỏ không sẽ chất đống tới 2.0.

Cũng cần chốt lúc nào được nói câu **"Nâng cấp phần ứng dụng khi đang chạy, không mất log."** Giai đoạn 3C thử được nó trong lab. Nhưng kiểu một máy vẫn ngừng vài giây mỗi lần nâng cấp, còn lệnh cài nhiều bản tới khối 5.2 mới có. Nói ở README ngay sau 3C là hứa một điều không ai cài được.

## Yếu tố quyết định

- NFR-26: nâng và lùi một phiên bản khi đang chạy, 0 yêu cầu lỗi, 0 mất.
- Mỗi câu quảng bá phải trỏ được tới một thứ người dùng làm được và một biên bản đo (ADR-0030).
- Một người bảo trì: số cặp phiên bản phải thử càng ít càng tốt.

## Phương án đã cân nhắc

1. Hứa hai phiên bản liền nhau.
2. Hứa mọi phiên bản cùng số đầu.
3. Không hứa: nâng cấp thì dừng hết.

## Quyết định

Chọn **phương án 1**.

### Luật tương thích

"Phiên bản" là một bản phát hành có tag `vX.Y.0`. Phiên bản M và M+1 chạy lẫn được, và từ M+1 lùi về M được mà không lùi lược đồ.

| Thứ | M được làm gì | M+1 |
|---|---|---|
| Bảng PostgreSQL, ClickHouse | Thêm bảng, thêm cột có mặc định; thôi dùng cái cũ | Xoá, đổi tên cái M đã thôi dùng |
| Bản ghi trong Kafka | **Đọc** được trường mới | Mới bắt đầu **ghi** trường đó |
| Tệp bản chụp trên đĩa | Thêm trường; gặp số phiên bản lạ thì bỏ tệp, đọc lại từ PostgreSQL | Như M |
| REST `/v1` | Thêm trường | Không bao giờ xoá trong `/v1` |
| Khoá cấu hình | Thêm khoá có mặc định | Xoá khoá M đã báo "sắp bỏ" |

- Migration có câu xoá phải ghi **phiên bản nào đã thôi dùng** thứ bị xoá; thiếu thì test đỏ.
- Chương trình gặp lược đồ mới hơn mình thì vẫn chạy; gặp lược đồ cũ hơn mức nó cần thì không khởi động và nói phải chạy `siemctl migrate up`.

### Chặn nhảy cóc

`siemctl upgrade` từ chối khi bản mới hơn bản đang chạy quá một bậc, trước khi đụng tới thứ gì, và nói phải qua bản nào.

Bậc là một **số nguyên nằm trong mã**, tăng một ở mỗi phiên bản; không suy từ tên tag. Lý do: bản cài thật chạy `v0.1.0-289-g33238fe`, một bản dựng giữa hai tag, và `v0.2.0` chưa có tag. So tên tag thì bản đó bị coi là nhảy cóc khi lên `v0.3.0`. Bản chưa mang số này được lên thẳng bậc đầu tiên: tới lúc đó migration vẫn chỉ thêm.

### Bài thử trong CI

F-17 dựng bản cũ từ tag, áp lược đồ mới, thay từng tiến trình rồi lùi lại khi đang có tải. Bản gọn chạy ở mỗi lần push có đổi mã; bản đủ tải chạy trước khi gắn tag. Chập chờn quá hai lần một tuần thì bản gọn chuyển sang chạy đêm.

Bản cũ của lần đầu là `v0.3.0-rc.1`, gắn khi xong khối 3C.4. Hậu tố `-rc.N` chỉ để làm mốc thử, không phải bản phát hành.

### Được phép nói gì

Thêm vào bảng của ADR-0030:

| Sau | Câu được dùng |
|---|---|
| 3C | Không thêm câu nào ở README. Trong tài liệu kỹ thuật được nói: "đã thử trong lab nhiều bản, ngày D, bản C" |
| 5.2, khi có lệnh cài nhiều bản và bài thử chạy lại trên bản cài bằng lệnh đó | "Nâng cấp phần ứng dụng khi đang chạy, không mất log gửi qua HTTP, ở bản cài chạy nhiều bản." |

Hai điều kiện nằm ngay trong câu. Syslog không có trả lời "đã nhận", nên không được hứa như vậy; số đo của nó thì công bố.

### Hệ quả

- Tốt: xoá được cột cũ sau đúng một phiên bản.
- Tốt: CI chỉ thử một cặp.
- **Xấu: lâu không nâng cấp thì phải đi từng bước**: từ `v0.3` lên `v0.6` là ba lần.
- **Xấu: chỉ lùi được một bước.** Lùi xa hơn là khôi phục từ bản sao lưu.
- Xấu: thêm trường vào bản ghi Kafka phải đợi một phiên bản mới được ghi.
- Xấu: kết quả của 3C chưa thành câu quảng bá nào cho tới 5.2.
- Xấu: hai bản trong bài thử đầu tiên khác nhau ít. Bước nhảy lớn đầu tiên là `v0.3.0` lên `v0.4.0`.

### Xác nhận

- `drill-rolling` (F-17, NFR-26): 0 yêu cầu lỗi, không tính gửi lại; đối soát đủ; cảnh báo trùng 0.
- `TestRolling_CatchesBreakingMigration_F17`: một migration cố ý xoá cột bản cũ còn dùng thì `drill-rolling` **phải đỏ**.
- `TestMigrations_UpOnlyAdds`: thêm ca xoá có ghi phiên bản đã thôi dùng, và ca `NOT NULL` không mặc định.
- `TestUpgrade_RefusesSkippingVersion`: nhảy hai bậc bị từ chối trước khi có gì đổi; bản chưa mang số được lên bậc đầu.
- `TestSnapshot_FutureFileIgnored`, `TestNormalizer_FutureRecordAccepted`.

## Ưu nhược của từng phương án

### Hai phiên bản liền nhau

- Ưu: dọn được nợ lược đồ; ma trận thử nhỏ nhất mà vẫn nâng cấp không dừng.
- Nhược: người lâu không nâng cấp phải đi từng bước.

### Mọi phiên bản cùng số đầu

- Ưu: nhảy thẳng tới bản mới nhất.
- Nhược: không xoá được gì tới 2.0; số cặp phải thử tăng theo mỗi bản.

### Không hứa

- Ưu: không phải giữ luật nào.
- Nhược: trái NFR-26; mỗi lần nâng cấp là một lần ngừng nhận.

## Thông tin thêm

Chốt ở câu G3C-2, 4, 11 và 12 của [kế hoạch 3C](../ke-hoach/giai-doan-3c.md#9-câu-cần-chốt-khi-grill). Cách làm của bài thử ở khối 3C.5.
