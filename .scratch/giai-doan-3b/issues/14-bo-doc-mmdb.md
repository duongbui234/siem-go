# 14: Tự đọc tệp MMDB

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** enrich
**Thiết kế:** mục 3B.3 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/14-cay-nhi-phan-tren-byte.md`, cây nhị phân trên `[]byte`, `encoding/binary`, `netip.Addr`

**What to build:** `internal/enrich/mmdb` đọc bản 24, 28, 32 bit theo đặc tả, có trần độ sâu; tệp đọc cả vào RAM.

**Blocked by:** 01

**Kiểm nhanh:** `go test ./internal/enrich/mmdb/`

- [ ] `TestMMDB_Known`: 30 địa chỉ, so với kết quả ghi sẵn
- [ ] `FuzzMMDB_T09`: tệp bất kỳ không panic, không lặp vô hạn
- [ ] Con trỏ lồng nhau dừng ở trần
- [ ] Tệp thử trong repo có giấy phép được phép chép
