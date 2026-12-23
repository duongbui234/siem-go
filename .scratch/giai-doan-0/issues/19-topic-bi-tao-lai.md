# 19: Topic bị tạo lại thì tiến trình thoát, không đứng im

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, app, ingest, normalize, sink
**Thiết kế:** mục 3.5, 3.6 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/19-loi-canh-gac.md`, `errors.Is`, goroutine canh và cách nó dừng cả tiến trình

**What to build:** Topic đang dùng bị thay bằng topic khác cùng tên thì mọi tiến trình đọc hay ghi nó thoát, lỗi nêu tên topic. Khởi động lại thì đọc đủ topic mới.

**Blocked by:** 18

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/... ./internal/sink/... ./internal/ingest/... ./internal/normalize/...`

- [ ] `TestGuard_RecreatedAfterSilence`: xoá, chờ 25 giây, tạo lại, tiến trình vẫn thoát
- [ ] `TestIngest_TopicRecreated` và `TestNormalizer_OutputTopicRecreated`
- [ ] `TestSink_TopicRecreatedWhileStopped_INV11`: đủ mọi dòng của topic mới
- [ ] Topic chỉ bị xoá thì `ingest` chờ, không bỏ bản ghi nào

## Comments
