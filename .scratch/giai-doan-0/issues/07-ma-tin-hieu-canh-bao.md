# 07: Mã tín hiệu, mã cảnh báo, token khối ghi

**Status:** done
**Loại:** feat
**Khu vực:** ids
**Thiết kế:** mục 3.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/07-kieu-rieng.md`, Kiểu riêng, slice dùng chung bộ nhớ

**What to build:** Tên đăng nhập chứa ký tự bất kỳ vẫn ra được khoá cảnh báo. Đảo thứ tự hai trường thực thể thì khoá không đổi. Truyền nhầm loại mã thì không biên dịch được.

**Blocked by:** 06

**Kiểm nhanh:** `go test -race ./internal/ids/...`

- [x] `TestIDs_Golden_INV11_T27` thêm mọi hàng còn lại của bảng giá trị mẫu, gồm token khối ghi
- [x] `TestEntityOrder_SameKey_INV05`; slice của người gọi không bị đổi thứ tự
- [x] Mã sự kiện, tín hiệu, cảnh báo là ba kiểu khác nhau

## Comments

Làm ngày 24/12/2026.

- `InstantSignalID`, `ScheduledSignalID`, `NewAlertID`, `BlockToken` và kiểu `AlertID`, `EntityField` ở `internal/ids/ids.go`. Đủ 12 giá trị mẫu của kế hoạch khớp.
- Hai trường thực thể trùng tên thì xếp tiếp theo giá trị. Kế hoạch chỉ nói "xếp theo Name"; phần thêm này không đổi giá trị mẫu nào.
- Thử truyền `EventID` vào chỗ cần `SignalID`: không biên dịch được.
- Chưa có người gọi: ticket 13 dùng mã cảnh báo, ticket 18 dùng token.
