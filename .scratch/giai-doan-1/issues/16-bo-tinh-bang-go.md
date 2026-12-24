# 16: Bộ tính bằng Go: lọc, `stats`, `where`, trần

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** query
**Thiết kế:** mục 3.1, 5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/16-iter-seq2-va-bo-tinh.md`, `iter.Seq2`, interface nhỏ ở phía dùng, đếm khác nhau bằng map

**What to build:** `query.Run` chạy một câu trên một `Scanner` trong bộ nhớ và trả bảng kèm bằng chứng từng nhóm. Đây là định nghĩa ngữ nghĩa mà đường ClickHouse phải khớp.

**Blocked by:** 15

**Kiểm nhanh:** `go test -race ./internal/query/... && go test -run '^$' -bench Match ./internal/query`

- [ ] Mọi dòng đúng/sai của bảng ngữ nghĩa là một ca trong `TestSemantics_INV08`
- [ ] Đếm `event_id` khác nhau; dòng trùng không làm số tăng; bằng chứng: số, tập nguồn, giờ đầu, giờ cuối
- [ ] Xếp theo số đếm rồi theo cột `by`; không `by` thì một dòng cả khi rỗng
- [ ] Danh sách mới nhất trước, mỗi `event_id` một dòng
- [ ] Quá 1.000.000 dòng: `stats` trả `*LimitError`, danh sách trả cờ; quá 100.000 nhóm giữ nhóm lớn nhất kèm cờ
- [ ] Lỗi giữa lúc đọc thì trả lỗi, không trả bảng dở
- [ ] `BenchmarkMatch`; ghi con số vào Comments

## Comments
