# 19: `siemctl query`

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** siemctl
**Thiết kế:** mục 3.3 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/19-cli-va-thoat-ky-tu.md`, gói `flag`, mã thoát, `unicode.IsPrint`

**What to build:** Gõ `siemctl query -from -15m '<câu>'` ra bảng ngăn bằng tab, đọc bằng tài khoản chỉ đọc. Nội dung log không điều khiển được terminal.

**Blocked by:** 18

**Kiểm nhanh:** `go test -race -tags integration -run Query ./internal/siemctl/...`

- [ ] `-from`, `-to`: RFC 3339 và tương đối; tối đa 100 dòng; đường tính và cờ ra stderr
- [ ] Thoát 1 khi kho lỗi (không in bảng), 2 khi câu sai, có dấu `^` dưới chỗ sai
- [ ] `TestSiemctlQuery_ControlChars_T42`: ESC, CR, U+009B, byte hỏng đều được thoát
- [ ] `TestQuery_StoreDown_Nano12_INV06`: kho chết, kể cả giữa lúc đọc, ra lỗi chứ không ra bảng rỗng
- [ ] README nói cách hỏi kho, chỉ điều đã thử

## Comments
