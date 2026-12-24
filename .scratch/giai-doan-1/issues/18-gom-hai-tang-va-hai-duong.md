# 18: Gom `stats` trong ClickHouse và bài so hai đường

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** storage, query
**Thiết kế:** mục 3.2, 9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/18-test-so-sanh-hai-duong.md`, test so sánh hai cài đặt, `math/rand/v2` có hạt giống

**What to build:** `storage` cài `query.Aggregator`: lọc dịch đúng hẳn thì ClickHouse gom hai tầng. Một bài sinh câu và dữ liệu ngẫu nhiên chứng minh đường ClickHouse và đường Go ra cùng kết quả. Đây là bài thoát số 5.

**Blocked by:** 17

**Kiểm nhanh:** `go test -race -tags integration -run TwoPaths ./internal/storage/...`

- [ ] Gom hai tầng như câu ở mục 3.2; lọc gần đúng thì `ok = false`
- [ ] Quá 100.000 nhóm: nhóm lớn nhất, số đúng, cờ "chưa đủ"
- [ ] `TestTwoPaths_INV08`: 10.000 câu, dữ liệu có trường thiếu, chữ hoa, `007`, Unicode, `'`, `\`, tab, dòng trùng; in hạt giống khi hỏng
- [ ] Đo thời gian trong CI; quá 5 phút thì mỗi push 1.000 câu, đủ 10.000 ở lượt đêm, và ghi vào Comments
- [ ] Phá đường dịch (bỏ thoát chuỗi) để chắc bài đỏ

## Comments
