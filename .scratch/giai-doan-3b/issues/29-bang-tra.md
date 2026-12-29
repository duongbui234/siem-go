# 29: Bảng tra có phiên bản và lệnh `siemctl lookup`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** lookup, siemctl, storage
**Thiết kế:** mục 3B.5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/29-cay-tien-to.md`, cây tiền tố trên `[][2]uint32`

**What to build:** Bảng `lookups`, `lookup_versions`; khoá chính xác hoặc dải CIDR, chuẩn hoá lúc nạp; ba bảng trống có sẵn; bản chụp tới `matcher`, `jobs`, `api`.

**Blocked by:** 25

**Kiểm nhanh:** `siemctl lookup` nạp một tệp 10 dòng, `list` in bản số 1

- [ ] Một bản là một dòng `bytea`, không sửa; hai dòng cùng khoá là lỗi
- [ ] Trần một triệu dòng, 64 MB, 20 cột, 50 bảng (INV-10)
- [ ] Khoá IP khớp dải hẹp nhất, có IPv6 và dải lồng nhau
- [ ] Người thêm, sửa bảng có dòng kiểm toán (T-13)
