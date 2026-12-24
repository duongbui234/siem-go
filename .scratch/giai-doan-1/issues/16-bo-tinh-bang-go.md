# 16: Bộ tính bằng Go: lọc, `stats`, `where`, trần

**Status:** done
**Loại:** feature
**Khu vực:** query
**Thiết kế:** mục 3.1, 5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/16-iter-seq2-va-bo-tinh.md`, `iter.Seq2`, interface nhỏ ở phía dùng, đếm khác nhau bằng map

**What to build:** `query.Run` chạy một câu trên một `Scanner` trong bộ nhớ và trả bảng kèm bằng chứng từng nhóm. Đây là định nghĩa ngữ nghĩa mà đường ClickHouse phải khớp.

**Blocked by:** 15

**Kiểm nhanh:** `go test -race ./internal/query/... && go test -run '^$' -bench Match ./internal/query`

- [x] Mọi dòng đúng/sai của bảng ngữ nghĩa là một ca trong `TestSemantics_INV08`
- [x] Đếm `event_id` khác nhau; dòng trùng không làm số tăng; bằng chứng: số, tập nguồn, giờ đầu, giờ cuối
- [x] Xếp theo số đếm rồi theo cột `by`; không `by` thì một dòng cả khi rỗng
- [x] Danh sách mới nhất trước, mỗi `event_id` một dòng
- [x] Quá 1.000.000 dòng: `stats` trả `*LimitError`, danh sách trả cờ; quá 100.000 nhóm giữ nhóm lớn nhất kèm cờ
- [x] Lỗi giữa lúc đọc thì trả lỗi, không trả bảng dở
- [x] `BenchmarkMatch`; ghi con số vào Comments

## Comments

`BenchmarkMatch` (i7-12700H, câu có 6 phép so, NOT và OR): 187 đến 201 ns một dòng, 0 cấp phát. Một triệu dòng tốn khoảng 0,2 giây CPU cho phần lọc lại.

`Run` làm tròn khoảng thời gian lên mili giây: kho nhận tham số `DateTime64(3)` bằng cách cắt cụt, và cắt cụt mốc `To` là trả thiếu (INV-08). LLD 04 đã ghi.
