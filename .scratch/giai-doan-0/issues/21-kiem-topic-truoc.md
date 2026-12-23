# 21: Kiểm topic trước khi đọc và ghi

**Status:** done
**Loại:** feat
**Khu vực:** platform, app
**Thiết kế:** mục 3.5 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/21-dong-kenh-la-phat-tin.md`, `close(chan)` báo cho mọi goroutine cùng lúc

**What to build:** Topic thiếu bản sao, sai số partition hay giữ quá ngắn thì tiến trình thoát và nói giá trị đang có cùng giá trị cần. Chưa kiểm xong thì chưa bản ghi nào được đọc hay ghi.

**Blocked by:** 19, 20

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/... ./internal/app/... ./internal/e2e/...`

- [x] `TestTopicCheck_RejectsWeakTopic_F14`: mỗi hàng nêu tên topic, giá trị đang có, giá trị cần
- [x] `TestApp_KafkaDownAtStart_F14`: Kafka chết thì chờ; sống lại với topic một bản sao thì thoát, không bản ghi nào được ghi
- [x] Cửa nhận mở kết nối nhưng chưa đọc log trước khi kiểm xong
- [x] Kiểu một máy: log khởi động có câu "không chịu được mất máy"
- [x] Bài thoát số 6 chạy tay đúng lệnh trong kế hoạch, kết quả ghi vào Comments

## Comments

Làm ngày 24/12/2026.

- Bài thoát số 6, chạy tay. Khác lệnh trong kế hoạch một chỗ: mọi topic mang tiền tố `t21-`, vì lệnh nguyên văn xoá `events.norm` đang có dữ liệu của lab. Các bước: `siemctl migrate up` với tiền tố; `kafka-topics.sh --delete --topic t21-events.norm` rồi `--create --partitions 12 --replication-factor 1`; `SIEM_INSTALL_PROFILE=cluster go run ./cmd/siem-go -config deploy/lab/siem.yaml -target=event-sink`. Kết quả:

  ```text
  siem-go: topic guard: topic t21-events.norm: replication factor is 1, need at least 3 (install.profile=cluster)
  mã thoát 1
  ```

- Câu "không chịu được mất máy" vào log bằng tiếng Anh, như mọi câu khác của chương trình: `"note":"this install cannot survive the loss of a machine"`, mức WARN. Test: `TestRun_InstallationLine`.
- Thêm so với thiết kế cũ, đã ghi vào LLD 02 mục 3.5: `Producer.Produce` gọi trước khi kiểm xong thì từ chối ngay chứ không chờ. Bản chờ làm tiến trình không tắt được khi cổng không bao giờ mở (thử ra lúc phá `ingest`).
- `/readyz` có `"kafka":"down"` và câu về một máy trong `/readyz` thuộc ticket 23.
