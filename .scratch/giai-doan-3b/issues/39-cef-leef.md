# 39: Bộ đọc `kv`, `cef`, `leef`, `csv`, `json`; parser CEF và LEEF

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.1, 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/39-nam-bo-doc.md`, năm bộ đọc byte của người lạ và cách fuzz chúng

**What to build:** Năm bộ đọc còn lại của tập thao tác, nối tối đa ba; parser CEF, LEEF ra lớp 4001.

**Blocked by:** 38

**Kiểm nhanh:** `loggen` gửi tường lửa CEF: tìm được theo `dst_endpoint.port`

- [ ] Fuzz cho từng bộ đọc
- [ ] Sáu cổng cho hai parser
- [ ] Trần của từng bộ đọc có test ở biên
- [ ] (từ ticket 10) `split_array`: mỗi sự kiện con có `event_id` theo ADR-0036 mục 1 (`ids.SplitEventID`); quá 1.000 phần tử thì cả dòng là Base Event
- [ ] (từ ticket 10) `TestDecl_DottedKeyConflict` (ca nano 3)
