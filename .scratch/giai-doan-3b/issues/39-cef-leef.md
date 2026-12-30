# 39: Bộ đọc `kv`, `cef`, `leef`, `csv`, `json`; parser CEF và LEEF

**Status:** done
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.1, 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/39-nam-bo-doc.md`, năm bộ đọc byte của người lạ và cách fuzz chúng

**What to build:** Năm bộ đọc còn lại của tập thao tác, nối tối đa ba; parser CEF, LEEF ra lớp 4001.

**Blocked by:** 38

**Kiểm nhanh:** `loggen` gửi tường lửa CEF: tìm được theo `dst_endpoint.port`

- [x] Fuzz cho từng bộ đọc
- [x] Sáu cổng cho hai parser
- [x] Trần của từng bộ đọc có test ở biên
- [x] (từ ticket 10) `split_array`: mỗi sự kiện con có `event_id` theo ADR-0036 mục 1 (`ids.SplitEventID`); quá 1.000 phần tử thì cả dòng là Base Event
- [x] (từ ticket 10) `TestDecl_DottedKeyConflict` (ca nano 3)

## Comments

30/12/2026 (Claude). Xong: năm bộ đọc, nối tối đa ba, `split_array`, `when` danh sách, các dạng giờ, `keeps`, parser `cef` và `leef` (LLD 13 mục 3.1, ADR-0057).

Đã thử: test đơn vị với `-race`; fuzz mỗi bộ đọc 20 giây; sáu cổng 6/6 cho `cef`, `leef`; dòng CEF của `loggen` (RFC 5424, RFC 3164, không header) ra 4001 có `dst_endpoint.port`; `TestService_SplitArray_ResumeNoLoss` trên lab (chết giữa hai khúc, không mất sự kiện).

Chưa thử, và giới hạn:

- "Kiểm nhanh" mới thử tới parser. Chưa gửi qua bản cài đang chạy rồi tìm theo `dst_endpoint.port`.
- Chưa thiết bị CEF hay LEEF thật nào gửi vào; mẫu tự viết theo tài liệu định dạng.
- CEF, LEEF ra 4001 chỉ khi có `dst`; LLD cũ ghi "`src` hay `dst`". OCSF đòi `dst_endpoint` cho 4001 và cổng 3 (ADR-0032) kiểm, nên LLD đã sửa theo. **Chờ ddevtk xem.**
- `rt`, `devTime` viết theo dạng ngoài danh sách thì dòng thành Base Event `syntax`.
- Một phần con của dòng tách bị `drop` hay `sample` thì số dòng bị bỏ của nguồn không đếm; chỉ dòng bị bỏ hết mới đếm.
- `kv`, `cef`, `leef`: thiết bị không thoát giá trị do người ngoài đặt thì giá trị tiêm đứng trước trường thật sẽ thắng (ghi ở T-80).
