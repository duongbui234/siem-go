# ADR-0037. Mọi kiểu cài dùng `ReplicatedMergeTree` có fsync; bản một máy chạy Keeper bên trong ClickHouse

- **Trạng thái:** Đề xuất. ddevtk đã đồng ý ở vòng 2 của lần grill giai đoạn 0 (câu G0-11, 23/12/2026); chờ đọc lại bản viết này
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0025, 0030

## Bối cảnh và vấn đề

ADR-0025 chọn `ReplicatedMergeTree` cho kiểu ba máy. ADR-0030 cho kiểu một máy chạy một ClickHouse và hứa "chịu được mất điện", nhưng không nói dùng engine nào.

ClickHouse mặc định báo ghi xong khi dữ liệu còn trong bộ nhớ của hệ điều hành. `event-sink` nghe "xong" thì commit offset. Mất điện đúng lúc đó thì dòng mất mà offset đã qua, nên không ai đọc lại Kafka để bù.

Cắt điện giả, đo ngày 23/12/2026 ([số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#4-mất-điện)):

| Cấu hình | Khối đã báo ghi xong mà mất | Bảng không nạp lại được |
|---|---|---|
| `MergeTree`, mặc định | Phần lớn hoặc toàn bộ | Có |
| `ReplicatedMergeTree`, mặc định | Phần lớn hoặc toàn bộ | Có |
| Cả hai engine, có fsync | 0 sau 16 lần cắt | Không |

Với `ReplicatedMergeTree` không fsync còn một bẫy: Keeper vẫn nhớ token của khối đã mất, nên gửi lại cùng token thì ClickHouse báo thành công mà dữ liệu vẫn thiếu.

## Yếu tố quyết định

- Kiểu một máy phải chịu được mất điện, vì ADR-0030 đã hứa.
- INV-11: gửi lại một khối không làm sai phép đếm.
- Phần khó nhất của kho (token, khối bị bỏ, bảng chỉ đọc) nên được thử từ sớm, không đợi giai đoạn 4.

## Phương án đã cân nhắc

1. `ReplicatedMergeTree` ở mọi kiểu cài, có fsync; kiểu một máy có một bản sao và Keeper nhúng.
2. `MergeTree` ở kiểu một máy, `ReplicatedMergeTree` ở kiểu ba máy, cả hai có fsync.
3. Không fsync, để đối soát (2.1) phát hiện và bù.

## Quyết định

Chọn **phương án 1**.

| | `single`, `lab` hằng ngày | `cluster` |
|---|---|---|
| Engine | `ReplicatedMergeTree`, một bản sao | `ReplicatedMergeTree`, hai bản sao |
| Keeper | Một, chạy bên trong tiến trình ClickHouse, cùng ổ đĩa | Ba, chạy riêng (ADR-0025) |
| `fsync_after_insert`, `fsync_part_directory` | 1 | 1 |

- Một câu tạo bảng cho mọi kiểu cài. Hai cấu hình fsync nằm trong câu đó, ở mọi bảng của siem-go trong ClickHouse.
- `event-sink` đọc cấu hình bảng lúc khởi động. Thiếu fsync thì từ chối chạy, giống cách kiểm topic (F-14).
- Kiểu `cluster` cũng bật fsync từ đầu, vì hai máy có thể mất điện cùng lúc. 4.2 đo cái giá ở 3.000 EPS; muốn tắt thì cần ADR mới.

### Khi Keeper nhúng mất dữ liệu

Đã thử ngày 23/12/2026, hai lần ([số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#7-keeper-nhúng-mất-dữ-liệu)):

1. Bảng thành chỉ đọc. Tìm kiếm vẫn chạy, ghi thì lỗi 242. `event-sink` giữ offset, Kafka đệm.
2. Người vận hành chạy `SYSTEM RESTORE REPLICA` trên từng bảng. Bảng ghi lại được, không mất dòng nào.
3. Token cũ đã quên. Khối nào gửi lại sau đó thành dòng trùng; đếm theo `event_id` vẫn đúng (INV-11).

Việc này là một runbook, viết ở 0.1, không tự động: bảng chỉ đọc cũng có thể do Keeper đang khởi động chậm, và lúc đó thì chỉ cần chờ.

### Hệ quả

- Tốt: kiểu một máy chịu được mất điện mà không phải chờ đối soát.
- Tốt: một câu tạo bảng, một cách khử trùng, một bộ ca thử.
- Xấu: mỗi INSERT chậm thêm khoảng 30 ms. siem-go ghi nhiều nhất khoảng 6 INSERT mỗi giây.
- Xấu: kiểu một máy có thêm một thứ có thể hỏng, và khi hỏng thì cần người gỡ.
- Xấu: fsync không cứu được ổ đĩa báo "đã ghi" khi chưa ghi.

### Xác nhận

- Test: mọi bảng của siem-go trong ClickHouse có hai cấu hình fsync bằng 1; bảng thiếu thì `event-sink` thoát với lỗi nêu tên bảng.
- Test: xoá dữ liệu Keeper, chạy runbook; `event-sink` ghi tiếp, số `event_id` khác nhau bằng số đã gửi (`_INV11`).
- `TestPowerCut_SingleNode_INV01` ở 2.10, cắt nguồn máy ảo.
- **Chưa thử:** cắt điện sau khi mảnh cũ đã bị dọn. ClickHouse không fsync mảnh vừa gộp, và dọn mảnh cũ sau khoảng 8 phút. Phải thử khi viết LLD; nếu mất thì bật thêm fsync cho lúc gộp.

## Ưu nhược của từng phương án

### Một engine, có fsync

- Ưu: thêm bản sao sau này là thêm máy, không đổi bảng.
- Nhược: thêm Keeper ở nơi chỉ có một máy.

### Hai engine, có fsync

- Ưu: kiểu một máy đơn giản nhất, không có chế độ chỉ đọc do Keeper.
- Nhược: hai câu tạo bảng, hai cơ chế khử trùng, gấp đôi ca thử. Lỗi riêng của engine nhân bản tới giai đoạn 4 mới lộ.

### Không fsync, dựa vào đối soát

- Ưu: ghi nhanh nhất.
- Nhược: mất điện là chắc chắn có lỗ, chờ đối soát lấp. Có lúc bảng không nạp lại được và phải có người gỡ.
