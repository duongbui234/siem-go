# ADR-0053. Hợp đồng mới của luật tức thời

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0022 và ADR-0034

## Bối cảnh và vấn đề

Ticket 25 tới 28 thêm `matcher` theo ADR-0022. Kế hoạch 3B đã tả luật tức thời và bản tin `rule_health`, nhưng chưa ADR nào ghi hình của chúng. Mã đã ghép vào `main` trước ADR này; ADR ghi lại để duyệt hoặc sửa trước bản phát hành đầu tiên mang chúng.

## Yếu tố quyết định

- Người đang gọi API và tệp luật đang có vẫn chạy.
- `jobs` nhận lại cùng một bản tin thì không đổi gì (INV-05).
- Một phần bị bỏ phải đếm được (INV-10).

## Phương án đã cân nhắc

1. Một topic `alert` mang hai loại bản tin, phân biệt bằng header `kind`; chỉ thêm trường và cột.
2. Sức khoẻ luật đi một topic riêng.
3. `matcher` ghi sức khoẻ luật thẳng vào PostgreSQL.

## Quyết định

Chọn **phương án 1**.

| Hợp đồng | Thay đổi |
|---|---|
| Tệp luật | `kind: realtime`; vắng là `scheduled` như trước |
| API luật | trường `realtime`, chỉ có mặt khi là `true` |
| Topic `alert` | `kind` = `signal` (message `Signal`, khoá `signal_id`) hoặc `rule_health` (message `RuleHealth`, khoá là mã luật; trạng thái `disabled`, `resumed`, `truncated`, `lost`) |
| PostgreSQL | `rules.realtime`, `rule_gaps.dropped`, chỉ thêm |

- **Cái mất:** `rule_gaps.dropped` chưa ra API và web, nên số đã bỏ chỉ xem được trong database. Bản siem-go cũ không đọc được tệp luật `kind: realtime`.
- ADR này **không** đổi chỗ ADR-0022 nói phải ghi "bị cắt" lên cảnh báo. Mã hiện mới ghi vào khoảng hở và sự cố, ghi nợ ở TD-91 ([sổ nợ](../no-ky-thuat.md)).

## Ưu nhược của từng phương án

### Một topic, hai loại

- Ưu: một nhóm đọc, một thứ tự: bản tin sức khoẻ đến sau đúng những tín hiệu trước nó.
- Nhược: người đọc topic phải xem header trước khi giải.

### Topic riêng cho sức khoẻ

- Ưu: mỗi topic một loại.
- Nhược: thêm topic, thêm nhóm đọc, thêm cảnh báo trễ cho nó, cho vài bản tin mỗi phút.

### Ghi thẳng PostgreSQL

- Ưu: bớt một chặng.
- Nhược: trái ADR-0022; `matcher` phải có quyền ghi, và PostgreSQL chậm làm chậm khớp.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 3.2 tới 3.9.
