# 23: Đóng nửa đầu

**Status:** ready-for-human
**Loại:** test
**Khu vực:** ops
**Thiết kế:** mục 9 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Biết nửa đầu đạt tới đâu: kết quả từng bài thoát nằm trong spec, kể cả lần hỏng, và tài liệu nói đúng điều đã thử.

**Blocked by:** 10 (Ngừng nhận khi hàng đợi gần đầy); 13 (Cắt điện); 22 (Bật tất cả trên bản cài hằng ngày)

**Kiểm nhanh:** `make check && make e2e && make recovery-test && make powercut ROUNDS=20`

- [x] Bài thoát 1 và 2 chạy trên bản cài hằng ngày hay lab, ghi rõ là đâu
- [x] Bài thoát 6 chạy lại 20 vòng trên mã cuối; có đối soát rồi thì thêm: sau khi bật lại không lượt nào phải đọc bù
- [ ] Bài thoát 9 hẹn ngày với ddevtk; bài 3 ghi lượt đầu
- [x] README chỉ thêm điều đã thử; chưa dùng câu "khôi phục được" ở mục 10 của kế hoạch trước khi đủ bốn lượt
- [x] Kế hoạch, sổ nợ, sơ đồ khớp mã; bắt đầu LLD 06

## Comments

**25/12/2026, Claude:** phần không cần ddevtk đã xong; ô còn lại chờ ticket 15 và 22.

- Bài thoát 1 và 2 chạy trên lab, không trên bản cài hằng ngày: bài 1 xoá dữ liệu thật. Kết quả ở [spec](../spec.md#kết-quả-thoát).
- Bài thoát 6 trên mã cuối `8039d27`, hạt giống 11: 20/20 vòng, 109.264 dòng đã nhận 200, mất 0, trùng 40, đọc bù 0, đúng một cảnh báo mỗi vòng; lên lại sau 21 tới 24 giây. Phép đối chứng mất 370 trên 3.371 dòng.
- `make check`, `make test-integration`, `make e2e`, `make recovery-test`, `make single-check` đều xanh; CI xanh.
- Lượt soát mã cả nửa đầu tìm ra bảy chỗ sai về hành vi, đã sửa ở `8039d27`. Nặng nhất: bản lưu đứng mãi trước một dải mà cả kho lẫn Kafka không còn, và không báo gì.
- LLD 06 là bản nháp, chờ ddevtk đọc mục 12 của nó.

**27/12/2026, Claude:** bài 3 đã ghi lượt đầu vào spec (đạt, do timer chạy). Ô còn chờ ddevtk hẹn ngày cho bài thoát 9.

**27/12/2026, ddevtk:** một lượt khôi phục thử đạt là đủ cho bài thoát 3, không chờ bốn tuần liền. Cái mất: lúc gắn tag chưa biết khôi phục có còn đạt theo thời gian. Timer Chủ nhật vẫn chạy.
