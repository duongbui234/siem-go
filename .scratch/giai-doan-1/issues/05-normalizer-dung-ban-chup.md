# 05: `normalizer` tra nguồn trong bản chụp; nguồn lạ thành Base Event

**Status:** done
**Loại:** feat
**Khu vực:** normalize, app
**Thiết kế:** mục 3.4, 3.5 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/05-interface-o-phia-nguoi-dung.md`, Interface nhỏ khai ở phía dùng, `app` nối hai bên, chặn có hạn bằng `context`

**What to build:** Thêm nguồn bằng `siemctl` là `normalizer` đang chạy dùng được ngay. Nguồn chưa thấy thì chờ bản chụp mới, không vào topic lỗi.

**Blocked by:** 01, 04

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/app/... ./internal/e2e/...`

- [x] `TestNormalize_WaitsForFirstSnapshot_INV04`: chưa có bản chụp thì không đọc bản ghi nào
- [x] `TestNormalize_NewSourceWaitsForSnapshot`
- [x] `TestNormalize_UnknownSource_INV04`: PostgreSQL chết thì chỉ chờ một lần mỗi phút cho mỗi nguồn, rồi thành Base Event `unknown_source`, còn đủ dòng gốc
- [x] Xoá `normalize/catalog` và khoá `normalizer.registry_file`
- [x] `/readyz` có phần `snapshot`; log nói rõ thiếu gì; `state_dir` thiếu thì mã thoát 2
- [x] PostgreSQL chết lúc khởi động không làm tiến trình thoát
- [x] Luật `depguard`: `normalize` không import `pgx`, `source`, `snapshot`

## Comments

Xong ngày 24/12/2026. Phần chờ nguồn lạ nằm ở `normalize.NewSources` trên interface `normalize.Table`; `app` chỉ đổi kiểu (LLD 03 mục 3.5 sửa cùng commit). Luật `depguard` đã có từ ticket 04, thử lại bằng tệp thử. Tiến trình chạy `ingest` chưa dựng bản chụp: ticket 06 thêm, cùng lúc bỏ bộ đọc YAML của cửa syslog.
