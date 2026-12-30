# 10: Che mật khẩu trước khi vào kho; bỏ, che, tách, lấy mẫu

**Status:** done
**Loại:** feat
**Khu vực:** normalize, web
**Thiết kế:** mục 3B.1; T-39, ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/10-che-truoc-khi-doc.md`, vì sao che trên dòng thô, trước parser

**What to build:** Che bí mật theo mẫu chạy trước parser; `drop`, `mask`, `split_array`, `sample` trong YAML. Đếm dòng bị bỏ và lấy mẫu theo nguồn, hiện ở trang nguồn.

**Blocked by:** 08

**Kiểm nhanh:** gửi `password=abc123`: không tìm thấy `abc123` ở đâu trong kho

- [x] `TestMask_AllSurfaces_T39`: không còn ở `raw_data`, `ocsf_json`, `unmapped`, `events.norm`
- [x] `sample` chọn theo `event_id`: đọc lại Kafka giữ đúng những dòng cũ
- [x] `split_array`: mỗi sự kiện con có `event_id` theo ADR-0036 mục 1; quá 1.000 phần tử thì cả dòng là Base Event
- [x] `TestDecl_DottedKeyConflict` (ca nano 3) và `TestDecl_NaiveTime` (ca nano 23)
- [x] Tắt được theo nguồn; trang nguồn ghi "che theo mẫu, không phải che hết"

## Comments

30/12/2026 (Claude). **Phần đầu xong: che bí mật** (LLD 11 mục 3.6). Còn lại: `drop`, `mask`, `split_array`, `sample` và số đếm theo nguồn.

- `TestMask_AllSurfaces_T39` kiểm sự kiện `events.norm` (raw_data, ocsf_json, unmapped_json, cột); kho ghi đúng những byte đó.
- "Kiểm nhanh" bằng cách gửi log thật vào bản cài chưa chạy (ddevtk thử sau).
- `ingest.raw`, `ingest.raw.dlq` giữ dòng gốc; sự kiện đã vào kho không được che lại.

30/12/2026 (Claude). **Xong `drop` và `sample`** (LLD 11 mục 3.7), số dòng theo nguồn ở trang nguồn và `GET /v1/sources`. Còn `mask` và `split_array`. `split_array` cần bộ đọc `json`, nên làm cùng bộ đọc đó.

30/12/2026 (Claude). **Xong `mask`** (LLD 11 mục 3.8). `split_array` và `TestDecl_DottedKeyConflict` chuyển sang ticket 39, vì cần bộ đọc `json` mà đợt A không parser nào dùng. `TestDecl_NaiveTime`: giờ theo múi của nguồn đã có từ trước; báo động lệch từ 30 phút chuyển sang ticket 36 cùng các việc canh theo nguồn. Ticket này giữ mở tới khi hai việc đó xong.

30/12/2026 (Claude). Báo động lệch giờ (nửa sau của `TestDecl_NaiveTime`) **xong ở ticket 36**. Còn `split_array` và `TestDecl_DottedKeyConflict` ở ticket 39.

30/12/2026 (Claude). `split_array` và `TestDecl_DottedKeyConflict` **xong ở ticket 39**. Việc canh giờ lệch đã xong ở ticket 36; giờ không ghi múi lấy theo múi của nguồn được thử lại cho các dạng giờ mới ở `TestDecl_TimeForms`. "Kiểm nhanh" của ticket này (gửi log thật vào bản cài) vẫn chưa chạy.
