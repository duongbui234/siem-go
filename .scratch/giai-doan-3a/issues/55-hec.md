# 55: Nhận từ mọi thứ nói tiếng Splunk HEC

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, normalize, source
**Thiết kế:** mục 3A.7 (HEC) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 1; ca nano số 4. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.9
**Bài học:** `docs/bai-hoc/giai-doan-3a/55-json-noi-nhau.md`, `json.Decoder` đọc nhiều đối tượng nối nhau; thêm trường vào protobuf mà không phá bản cũ

**What to build:** Công cụ nào gửi được cho Splunk thì gửi được cho siem-go: đổi địa chỉ và token là xong.

**Blocked by:** 54 (nhận gzip)

**Kiểm nhanh:** `curl https://…:8444/services/collector/event -H 'Authorization: Splunk <token>' -d '{"event":"…"}'`

- [ ] `TestHEC_200OnlyAfterDurable_INV01`: giết broker giữa lô, đếm đủ mọi dòng đã nhận 200
- [ ] `TestHEC_OursIs503_Nano4`: Kafka nghẽn, chưa có bản chụp, bản chụp cũ; luôn 503 kèm `Retry-After`, không 500, 401 hay 403
- [ ] `TestHEC_HostDoesNotChooseSource_INV03_T01`: `host`, `index`, `sourcetype` chỉ vào `unmapped["envelope.…"]`
- [ ] `TestHEC_MissingEventKept_INV04`: đối tượng thiếu `event` được giữ, gắn `parse_error`; không trả 400 cho cả lô
- [ ] Đúng bảng mã trả lời của kế hoạch, cho cả bảy đường; hỏi `/ack` là 400 mã 14
- [ ] `time` của HEC chỉ dùng khi parser không tìm ra giờ trong log
- [ ] `FuzzHEC`; `buf breaking` xanh; bản `normalizer` cũ đọc được bản ghi mới
