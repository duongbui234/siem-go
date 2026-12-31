# ADR-0061. "Lần đầu thấy": bảng `siem.first_seen`, lệnh `lookup first_seen_*`, cột băm tệp

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0034 mục "Lần đầu thấy"

## Bối cảnh và vấn đề

ADR-0034 đã chốt: tên miền, IP đích, băm tệp, cặp (người dùng, IP) có lần đầu và lần cuối xuất hiện; dùng bằng `lookup`; chưa đủ 14 ngày lịch sử thì "chưa biết"; chỉ cho luật theo lịch và tìm kiếm. [Kế hoạch 3B](../ke-hoach/giai-doan-3b.md) mục 3B.6 và câu G3B-8 chốt bảng ClickHouse tự gộp do `jobs` gom mỗi phút.

Còn bốn điều mà hợp đồng phải trả lời trước khi viết mã:

- Bảng này không có bản như bảng tra thường và có tới hàng trăm triệu khoá, nên không nạp được vào dictionary. Lệnh `lookup` nó trả những cột nào, và tính theo mốc giờ nào để luật tính lại cửa sổ cũ ra cùng kết quả (INV-08)?
- Nó gom từ **mọi** nguồn. Người chỉ được xem vài nguồn hỏi nó thì biết được điều gì về nguồn khác?
- Băm tệp hôm nay không có cột lẫn trường tìm.
- Bảng phải có trần (INV-10).

## Yếu tố quyết định

- INV-08: hai lần chạy một luật trên cùng cửa sổ cho cùng kết quả.
- Kẻ tấn công không tự khai được "đã thấy từ năm ngoái" bằng giờ trong log.
- Thiếu dữ kiện thì không kêu, không được thành "mới".
- Không thêm việc vào đường ghi của `event-sink`.

## Phương án đã cân nhắc

Luật đọc "lần đầu thấy" thế nào:

1. `lookup first_seen_<loại> <trường> as <tên>` cho hai cột `known` và `age`, tính theo giờ nhận của **chính sự kiện** đang xét.
2. Cột `first_seen`, `last_seen` là mốc giờ.
3. Nạp bảng thành dictionary như bảng tra thường.
4. Một lệnh truy vấn mới.

Người bị giới hạn nguồn: (a) không được dùng; (b) khoá thêm `source_id`, gộp theo nguồn được xem; (c) ai cũng được, chấp nhận lộ "đã từng thấy".

## Quyết định

Đề xuất **phương án 1** và **(a)**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| ClickHouse | Bảng `siem.first_seen` (`ReplicatedAggregatingMergeTree`, khoá `(kind, key)`, chia theo năm của `last_seen`, TTL bỏ cả phần khi cũ hơn năm trước); cột `events.file_sha256` |
| Quyền ClickHouse | `siem_lookup_writer` thêm `SELECT`, `INSERT` trên `first_seen` và `SELECT` **đúng tám cột** của `events`; `siem_search` thêm `SELECT` trên `first_seen` |
| PostgreSQL | Bảng `siem.seen_state` (mốc gom và mốc gom bù) |
| Sự kiện chuẩn hoá | `file.hashes[]` (OCSF, `algorithm_id` 3 là SHA-256); `Columns.file_sha256 = 13` trong protobuf |
| Ngôn ngữ truy vấn | Bốn tên bảng `first_seen_domain`, `first_seen_dst_ip`, `first_seen_file_hash`, `first_seen_user_ip` (dạng riêng `lookup first_seen_user_ip user.name, src_endpoint.ip as fs`); cột `known` (`yes`/`no`) và `age` (giây); trường `file.hashes.sha256`. Tiền tố `first_seen_` không đặt được cho bảng của người dùng |
| Tệp luật | Luật theo lịch nhận `lookup first_seen_*` và `where` đứng trước `stats`. Luật tức thời không nhận |
| Tệp trang | Ô `seen: {kind, var}` thay cho `query`, chỉ ở trang có biến `required` (hồ sơ) |

Nghĩa của hai cột, với `R` là giờ nhận của sự kiện đang xét:

- `known = yes` khi loại đó có lịch sử từ trước `R − 14 ngày` và `R` không rơi vào quãng bảng đầy; ngược lại `no`.
- `age = R − min(lần đầu thấy, R)`, chỉ có khi `known = yes`. Khoá chưa có dòng nào cho `age = 0`.
- Sự kiện không có khoá (trường trống) thì cả hai cột trống.
- `last_seen` không bao giờ là cột của lệnh: nó đổi theo lúc chạy.

Câu đọc `first_seen_*` đòi người chạy được xem **mọi** nguồn.

### Hệ quả

- Tốt: một luật viết được "tên miền chưa ai hỏi quá một ngày" bằng `fs.age < 86400`; trễ của việc gom chỉ làm `age` nhỏ đi, không sinh ra "mới" từ khoá cũ đã gom.
- Tốt: đường ghi không đổi.
- **Cái mất:** người bị giới hạn nguồn không dùng được bốn bảng này trong tìm kiếm, ô dashboard và hồ sơ.
- **Cái mất:** khoá không xuất hiện từ trước đầu năm ngoái bị quên, nên lại là "mới" (tuỳ lúc, sau 12 tới 24 tháng). Mốc "lần đầu" của khoá thấy liên tục chỉ còn đúng trong khoảng một tới hai năm.
- **Cái mất:** lịch sử của băm tệp bắt đầu từ ngày có cột; không gom bù.
- **Cái mất:** `not fs.age < 86400` đúng cả khi "chưa biết" (phép phủ định sẵn có của ngôn ngữ). Tài liệu và luật đi kèm viết điều kiện khẳng định.
- **Cái mất:** mẫu của luật ([ADR-0060](0060-mau-cua-luat-tra-bang.md)) không chứng được ngưỡng `age`: bộ chạy mẫu coi khoá có giá trị là đã biết, tuổi 0, và `test_tables` không khai được các bảng này.

### Xác nhận

`TestFirstSeen_Unknown14d`, `TestFirstSeen_Recompute_INV08`, `TestSeenLookup_NeedsAllSources`, `TestRule_RealtimeRejectsSeen`. [Phép thử 8](../nghien-cuu/2026-12-30-thi-nghiem-8-gom-lan-dau-thay.md): gom ba phút sự kiện ở 3.000 EPS trên 100 triệu khoá mất dưới 2 giây.

## Ưu nhược của từng phương án

### `known` và `age` theo giờ nhận của sự kiện

- Ưu: tính lại được; không cần phép tính giờ trong ngôn ngữ truy vấn; "chưa biết" là một giá trị nhìn thấy được.
- Nhược: hai tên cột phải học.

### Mốc giờ thô

- Ưu: người viết tự quyết ngưỡng.
- Nhược: ngôn ngữ luật cấm `now()` và chưa có phép trừ giờ; `last_seen` làm luật tính lại ra khác.

### Dictionary

- Ưu: cùng đường với bảng tra thường.
- Nhược: 100 triệu khoá nằm trong RAM, nạp lại mỗi phút. Không khả thi trên một máy.

### Lệnh mới

- Ưu: cú pháp gọn hơn.
- Nhược: thêm một lệnh cho việc `lookup` đã làm được; trái ADR-0034.

### Khoá thêm `source_id` (b)

- Ưu: người bị giới hạn nguồn vẫn dùng được.
- Nhược: số khoá nhân theo số nguồn; "lịch sử từ lúc nào" phải tính theo từng tập nguồn; đổi lược đồ đã chốt ở kế hoạch.

### Ai cũng được xem (c)

- Ưu: đơn giản nhất.
- Nhược: lộ rằng một tên miền hay địa chỉ đã xuất hiện ở nguồn người đó không được xem (T-89).
