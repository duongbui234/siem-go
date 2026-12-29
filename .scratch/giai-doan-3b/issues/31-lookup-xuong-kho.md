# 31: `lookup` chạy trong ClickHouse và khớp đúng như bằng Go

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** storage, lookup
**Thiết kế:** mục 3B.5; G3B-7; INV-08 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/31-phat-hanh-mot-ban.md`, thứ tự phát hành một bản để ba nơi không lệch

**What to build:** Mỗi bản của mỗi bảng là một dictionary; thứ tự phát hành năm bước; giữ bản cũ ít nhất một giờ.

**Blocked by:** 30

**Kiểm nhanh:** đổi bảng khi một câu dài đang chạy: câu đó không hỏng

- [ ] `TestLookup_ThreePlaces_INV08`: `matcher`, Go và ClickHouse ra một tập
- [ ] `TestLookup_OneMillion` (ca nano 13): câu SQL dưới 8 KiB
- [ ] `TestLookup_SwapDuringQuery`
- [ ] ClickHouse chết lúc phát hành: bản mới không lên `ready`, bản cũ dùng tiếp
