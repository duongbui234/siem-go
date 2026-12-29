# 10: Che mật khẩu trước khi vào kho; bỏ, che, tách, lấy mẫu

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, web
**Thiết kế:** mục 3B.1; T-39, ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/10-che-truoc-khi-doc.md`, vì sao che trên dòng thô, trước parser

**What to build:** Che bí mật theo mẫu chạy trước parser; `drop`, `mask`, `split_array`, `sample` trong YAML. Đếm dòng bị bỏ và lấy mẫu theo nguồn, hiện ở trang nguồn.

**Blocked by:** 08

**Kiểm nhanh:** gửi `password=abc123`: không tìm thấy `abc123` ở đâu trong kho

- [ ] `TestMask_AllSurfaces_T39`: không còn ở `raw_data`, `ocsf_json`, `unmapped`, `events.norm`
- [ ] `sample` chọn theo `event_id`: đọc lại Kafka giữ đúng những dòng cũ
- [ ] `split_array`: mỗi sự kiện con có `event_id` theo ADR-0036 mục 1; quá 1.000 phần tử thì cả dòng là Base Event
- [ ] `TestDecl_DottedKeyConflict` (ca nano 3) và `TestDecl_NaiveTime` (ca nano 23)
- [ ] Tắt được theo nguồn; trang nguồn ghi "che theo mẫu, không phải che hết"
