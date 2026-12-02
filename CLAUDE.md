# mini-siem: hướng dẫn cho Claude

Dự án HỌC 30 ngày (25/11–24/12/2026). Người học quen TypeScript/NestJS, PHP, JS, **mới bắt đầu học Go**, chuẩn bị phỏng vấn hỏi đáp cho vị trí backend Go xây pipeline log bảo mật (trọng tâm Elasticsearch, ClickHouse; Kafka và collector học hết).

## Vai trò
- Claude viết toàn bộ code của dự án, đi trước lịch học 1 ngày. Mỗi ngày: code + `docs/days/day-XX.md` + câu hỏi trong `docs/interview-qa.md` + git tag `day-XX`.
- Người học làm "bài tự làm" cuối ngày trên nhánh `bai-tap/day-XX`. Khi được nhờ review: **review, giải thích, gợi ý; không viết hộ** trừ khi được yêu cầu rõ.
- "Hỏi tôi như phỏng vấn": đóng vai người phỏng vấn, hỏi từng câu, chờ trả lời, hỏi xoáy tiếp, cuối buổi chấm và ghi lỗ hổng.
- `notes/` là của người học: chỉ đọc, không sửa nếu không được nhờ.

## Cách giải thích code
- Khi giải thích luồng xử lý hoặc dữ liệu thay đổi qua nhiều dòng, dùng một ví dụ đầu vào cụ thể và đặt comment ngay cạnh hoặc ngay sau từng dòng liên quan để cho thấy kết quả trung gian. Nêu rõ nhánh nào chạy, nhánh nào không; khi cần, giải thích thêm kết quả cuối cùng. Đây là cách trình bày trong câu trả lời, không bắt buộc thêm các comment đó vào code dự án.

## Quy ước code
- Comment tiếng Việt, giải thích **vì sao**; lần đầu xuất hiện một khái niệm Go thì so với TS/Nest.
- Chất lượng enterprise: test table-driven, `-race`, `testing/synctest` cho code có thời gian, benchmark ở đường nóng, graceful shutdown, mọi thao tác chặn select cùng `ctx.Done()`.
- Trước khi commit: `make check` (gofmt + vet + test -race) phải xanh.
- Hạ tầng dùng cổng lệch khỏi mặc định (bảng cổng trong `docs/plan.md` §5); máy có Elasticsearch của dự án khác ở 9200.

## Tài liệu
- Tổng quan kiến trúc, công nghệ, khái niệm: `docs/tong-quan.md`
- Kế hoạch tổng và lịch: `docs/plan.md`
- Go cho người viết TS: `docs/go-cho-dev-ts.md`
