# 07: Mã tín hiệu, mã cảnh báo, token khối ghi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ids
**Thiết kế:** mục 3.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/07-kieu-rieng.md`, Kiểu riêng, slice dùng chung bộ nhớ

**What to build:** Tên đăng nhập chứa ký tự bất kỳ vẫn ra được khoá cảnh báo. Đảo thứ tự hai trường thực thể thì khoá không đổi. Truyền nhầm loại mã thì không biên dịch được.

**Blocked by:** 06

**Kiểm nhanh:** `go test -race ./internal/ids/...`

- [ ] `TestIDs_Golden_INV11_T27` thêm mọi hàng còn lại của bảng giá trị mẫu, gồm token khối ghi
- [ ] `TestEntityOrder_SameKey_INV05`; slice của người gọi không bị đổi thứ tự
- [ ] Mã sự kiện, tín hiệu, cảnh báo là ba kiểu khác nhau

## Comments
