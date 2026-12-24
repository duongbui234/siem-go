# 18: Gom `stats` trong ClickHouse và bài so hai đường

**Status:** done
**Loại:** feature
**Khu vực:** storage, query
**Thiết kế:** mục 3.2, 9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/18-test-so-sanh-hai-duong.md`, test so sánh hai cài đặt, `math/rand/v2` có hạt giống

**What to build:** `storage` cài `query.Aggregator`: lọc dịch đúng hẳn thì ClickHouse gom hai tầng. Một bài sinh câu và dữ liệu ngẫu nhiên chứng minh đường ClickHouse và đường Go ra cùng kết quả. Đây là bài thoát số 5.

**Blocked by:** 17

**Kiểm nhanh:** `go test -race -tags integration -run TwoPaths ./internal/storage/...`

- [x] Gom hai tầng như câu ở mục 3.2; lọc gần đúng thì `ok = false`
- [x] Quá 100.000 nhóm: nhóm lớn nhất, số đúng, cờ "chưa đủ"
- [x] `TestTwoPaths_INV08`: 10.000 câu, dữ liệu có trường thiếu, chữ hoa, `007`, Unicode, `'`, `\`, tab, dòng trùng; in hạt giống khi hỏng
- [x] Đo thời gian trong CI; quá 5 phút thì mỗi push 1.000 câu, đủ 10.000 ở lượt đêm, và ghi vào Comments
- [x] Phá đường dịch (bỏ thoát chuỗi) để chắc bài đỏ

## Comments

**25/12/2026.** Máy lab: 10.000 câu trong 13 tới 16 giây. Trong CI, cả gói `internal/storage` (gồm bài so 10.000 câu) chạy 113 giây, dưới ngưỡng 5 phút, nên mỗi push chạy đủ 10.000.

Bài so bắt được một lệch ngay khi viết: bản trùng có thể mang giờ khác nhau (dòng không có giờ lấy giờ nhận), ClickHouse lấy min, max trên mọi bản còn đường Go chỉ thấy một bản. Đã sửa ở cả `query` và câu quét. Cùng gốc đó, câu danh sách với bộ lọc gần đúng từng có thể trả thiếu khi hai bản được phân tích khác nhau: nay chỉ bỏ trùng trong kho khi lọc đúng hẳn. Thêm một chỗ: `type_uid >` và `>=` chặn số quá 15 chữ số.
