# 19: Topic bị tạo lại thì tiến trình thoát, không đứng im

**Status:** done
**Loại:** feat
**Khu vực:** platform, app, ingest, normalize, sink
**Thiết kế:** mục 3.5, 3.6 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/19-loi-canh-gac.md`, `errors.Is`, goroutine canh và cách nó dừng cả tiến trình

**What to build:** Topic đang dùng bị thay bằng topic khác cùng tên thì mọi tiến trình đọc hay ghi nó thoát, lỗi nêu tên topic. Khởi động lại thì đọc đủ topic mới.

**Blocked by:** 18

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/... ./internal/sink/... ./internal/ingest/... ./internal/normalize/...`

- [x] `TestGuard_RecreatedAfterSilence`: xoá, chờ 25 giây, tạo lại, tiến trình vẫn thoát
- [x] `TestIngest_TopicRecreated` và `TestNormalizer_OutputTopicRecreated`
- [x] `TestSink_TopicRecreatedWhileStopped_INV11`: đủ mọi dòng của topic mới
- [x] Topic chỉ bị xoá thì `ingest` chờ, không bỏ bản ghi nào

## Comments

Làm ngày 24/12/2026.

- Hai lớp: `kafkax` đổi `UNKNOWN_TOPIC_ID` thành `ErrTopicRecreated` (đọc, ghi, commit), và `Guard` hỏi mã mỗi 10 giây, hạn 5 giây. `app` chạy một `Guard` cho hợp các topic của những target đang chạy.
- Gỡ thử từng lớp thì test tương ứng đỏ: bỏ `recreated`, bỏ `fail` trong `onPublished`, bỏ `Guard`.
- Đo thêm: topic chỉ bị xoá thì consumer trần im 30 giây, còn `normalizer` báo `UNKNOWN_TOPIC_ID` sau khoảng 4 giây (mỗi ca 3 lần). LLD 3.6 đã ghi.
- `Guard` ở đây nhận tên topic. `TopicSpec` và `Ready` thuộc ticket 20, 21.
