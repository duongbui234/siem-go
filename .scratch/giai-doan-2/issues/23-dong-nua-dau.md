# 23: Đóng nửa đầu

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** ops
**Thiết kế:** mục 9 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Biết nửa đầu đạt tới đâu: kết quả từng bài thoát nằm trong spec, kể cả lần hỏng, và tài liệu nói đúng điều đã thử.

**Blocked by:** 10 (Ngừng nhận khi hàng đợi gần đầy); 13 (Cắt điện); 22 (Bật tất cả trên bản cài hằng ngày)

**Kiểm nhanh:** `make check && make e2e && make recovery-test && make powercut ROUNDS=20`

- [ ] Bài thoát 1 và 2 chạy trên bản cài hằng ngày hay lab, ghi rõ là đâu
- [ ] Bài thoát 6 chạy lại 20 vòng trên mã cuối; có đối soát rồi thì thêm: sau khi bật lại không lượt nào phải đọc bù
- [ ] Bài thoát 9 hẹn ngày với ddevtk; bài 3 ghi lượt đầu
- [ ] README chỉ thêm điều đã thử; chưa dùng câu "khôi phục được" ở mục 10 của kế hoạch trước khi đủ bốn lượt
- [ ] Kế hoạch, sổ nợ, sơ đồ khớp mã; bắt đầu LLD 06

## Comments
