# 09: Nhận cả lô là một mảng JSON

**Status:** done
**Loại:** feat
**Khu vực:** ingest
**Thiết kế:** mục 3.8 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/09-json-decoder.md`, `json.Decoder` đọc từng phần, `json.RawMessage` giữ nguyên byte, fuzz

**What to build:** Vector và Fluent Bit với cấu hình JSON mặc định gửi được ngay: mỗi phần tử của mảng là một log.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/...`

- [x] `TestIngest_JSONArray_INV01`: 500 phần tử ra 500 sự kiện; mảng đứt, hoặc có chữ sau `]`, thì 400 và không dòng nào vào Kafka
- [x] `FuzzSplitArray`: mỗi phần tử giữ nguyên từng byte
- [x] Trên 10.000 phần tử thì 413; lồng quá sâu thì 400, không panic
- [x] `application/json` mà không mở đầu bằng `[` thì đi đường tách dòng
- [x] Thêm đường đọc này vào `mo-hinh-de-doa.md`

## Comments

Xong ngày 24/12/2026. Fuzz `FuzzSplitArray` 45 giây, 748.000 lượt, không ra gì. Đã gửi một mảng hai phần tử dạng Vector vào bản cài tạm: hai sự kiện, `raw_data` nguyên byte, `parse_error = syntax` cho tới ticket 12.
