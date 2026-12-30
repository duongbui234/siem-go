# ADR-0067. Bảng trường đã thấy giữ cả kênh Windows, và `GET /v1/coverage` trả thêm kênh

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung [ADR-0059](0059-truong-da-thay-cho-trang-do-phu.md)

## Bối cảnh và vấn đề

ADR-0059 ghi `siem.field_seen (source_id, parser, class_uid, field, last_seen)`. Một máy Windows gửi mọi kênh qua một nguồn và một parser, phần lớn ở lớp 0, và kênh nào cũng có `unmapped.EventID`, `unmapped.Channel`. Gom như vậy thì luật đòi kênh PowerShell được coi là "có dữ liệu" khi máy chỉ gửi Sysmon. Đó đúng là ca [TD-110](../no-ky-thuat.md) cần thấy: 133 luật đã dịch thuộc những kênh mà collector đi kèm không thu.

## Phương án đã cân nhắc

1. Thêm cột `channel`: giá trị của `unmapped.Channel`, và nhóm theo cả cột đó.
2. Giữ đúng lược đồ của ADR-0059, chấp nhận tô thừa với luật Windows.
3. Ghi `unmapped.Channel=<giá trị>` như một tên trường. Không dùng được: vẫn không biết trường nào đi cùng kênh nào.

## Quyết định

Đề xuất **phương án 1**. Mã của ticket 46 đang làm đúng như vậy.

| Hợp đồng | Đổi so với ADR-0059 (chỉ thêm) |
|---|---|
| PostgreSQL | Cột `channel text NOT NULL DEFAULT ''` (tối đa 160 ký tự), nằm trong khoá chính. Rỗng với sự kiện không có `unmapped.Channel`. Tối đa 64 kênh cho một (nguồn, parser, lớp), giữ kênh nhiều sự kiện nhất |
| REST | `GET /v1/coverage` trả thêm `rules` (số luật đang chạy), `channels[{name, rules, last_seen}]`, `unknown_techniques`, và `techniques[].rule_ids` chỉ cho người có `rules.read` |

`channels[].name` lấy từ **luật**, không từ log: trang chỉ trả lời "kênh mà luật đang chạy nêu đã thấy chưa, lần cuối lúc nào", trong phạm vi nguồn của người xem. Giá trị lấy từ log chỉ dùng để so, không hiện ra.

### Hệ quả

- Tốt: kênh chưa thu thì luật của nó hiện "có luật, không có dữ liệu", và trang nói tên kênh còn thiếu.
- Xấu: một giá trị lấy từ nội dung log (tên kênh) được lưu trong PostgreSQL, ngoài những tên khoá mà ADR-0059 đã chấp nhận.
- Xấu: ai gửi được log thì đặt được tên kênh rác, chiếm chỗ trong trần 200.000 dòng (T-86). Trần 64 kênh một nhóm chặn một nguồn tự làm đầy bảng.
- Xấu: số dòng của bảng tăng theo số kênh.

**Nếu không chấp nhận:** bỏ cột và phần "Kênh Windows" của trang; luật Windows hiện "có phủ" hễ máy gửi bất cứ kênh nào có cùng tên trường.

### Xác nhận

`TestEvents_FieldsSeen`, `TestCompute`, `TestCompute_Channels`, `TestCoverage_SilentSource`, `TestFieldSeen_Caps_T86`, `TestCoverage_REST`.
