# 21: Kiểm topic trước khi đọc và ghi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, app
**Thiết kế:** mục 3.5 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/21-dong-kenh-la-phat-tin.md`, `close(chan)` báo cho mọi goroutine cùng lúc

**What to build:** Topic thiếu bản sao, sai số partition hay giữ quá ngắn thì tiến trình thoát và nói giá trị đang có cùng giá trị cần. Chưa kiểm xong thì chưa bản ghi nào được đọc hay ghi.

**Blocked by:** 19, 20

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/... ./internal/app/... ./internal/e2e/...`

- [ ] `TestTopicCheck_RejectsWeakTopic_F14`: mỗi hàng nêu tên topic, giá trị đang có, giá trị cần
- [ ] `TestApp_KafkaDownAtStart_F14`: Kafka chết thì chờ; sống lại với topic một bản sao thì thoát, không bản ghi nào được ghi
- [ ] Cửa nhận mở kết nối nhưng chưa đọc log trước khi kiểm xong
- [ ] Kiểu một máy: log khởi động có câu "không chịu được mất máy"
- [ ] Bài thoát số 6 chạy tay đúng lệnh trong kế hoạch, kết quả ghi vào Comments

## Comments
