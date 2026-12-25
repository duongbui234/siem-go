# ADR-0044. Bản lưu được mã hoá trước khi rời máy; chống xoá bằng phiên bản và khoá governance, không bằng việc cấm lệnh xoá

- **Trạng thái:** Đề xuất
- **Ngày:** 25/12/2026
- **Người quyết định:** ddevtk (chốt hướng ở G2-12, G2-17, G2-19; chưa duyệt văn bản này)
- **Thay thế:** không. Bổ sung ADR-0026; đổi bước 2 của mục "Xuất Parquet", cách tìm trong tầng "Lưu", và câu "`jobs` chỉ có quyền thêm". Phần còn lại giữ nguyên

## Bối cảnh và vấn đề

ADR-0026 viết khi chưa biết kho đối tượng nằm ở đâu. Nay nó là kho thuê, dự kiến Backblaze B2, nên ba chỗ không còn đúng:

1. **ClickHouse ghi thẳng Parquet ra S3.** Như vậy nhà cung cấp giữ khoá và đọc được mọi dòng log: tên người dùng, IP, đôi khi cả mật khẩu gõ nhầm.
2. **"`jobs` chỉ có quyền thêm."** Theo [tài liệu của Backblaze](https://www.backblaze.com/docs/cloud-storage-s3-compatible-app-keys), xoá theo tên chỉ cần quyền ghi, và lệnh đó [chèn một dấu xoá](https://www.backblaze.com/apidocs/s3-delete-object), không xoá bản cũ. Quyền ghi của S3 cũng cho ghi đè. Vậy không thể hứa rằng lệnh xoá bị từ chối.
3. **Khoá đọc nằm ở đâu.** Mã hoá mà khoá chỉ nằm trên máy thì mất máy là mất luôn bản lưu, đúng lúc cần nó nhất.

## Yếu tố quyết định

- T-34: kẻ vào được máy không xoá hay sửa được bản lưu mà không ai biết.
- NFR-23: dựng lại được khi mất cả địa điểm.
- Bản lưu đọc được mà không cần siem-go (ADR-0026).
- Phần che bí mật trong log (T-39) tới giai đoạn 3B mới có, nên còn phải gỡ được một tệp lỡ chứa mật khẩu.

## Phương án đã cân nhắc

Mã hoá:

1. `jobs` mã hoá bằng `age`, rồi gửi.
2. ClickHouse ghi thẳng, dựa vào mã hoá của nhà cung cấp.

Khoá chống xoá:

1. Governance, 12 tháng.
2. Compliance, 12 tháng.

## Quyết định

Chọn **phương án 1** ở cả hai.

### Mã hoá

```text
ClickHouse trả Parquet → băm → mã hoá bằng age → băm → tệp tạm → S3 → tải về, băm lại → bản kê
```

- `jobs` chỉ có **khoá công khai**. Khoá đọc nằm ở hai chỗ: phiếu khôi phục, và tài khoản chạy `siemctl restore verify` trên máy.
- PostgreSQL do pgBackRest mã hoá bằng khoá của chính nó, vào bucket riêng với khoá truy cập riêng.
- Đọc bản lưu không cần siem-go: tải về, `age -d`, rồi mở bằng `clickhouse local` hay DuckDB.
- **Tìm trong log đã rời kho** không còn dùng thẳng `s3()`. Một lệnh tải về, giải mã, nạp vào bảng tạm rồi hỏi bằng ngôn ngữ truy vấn thường. Làm ở khối 4.5, dùng lại phần nạp của bài khôi phục hằng tuần.

### Phiếu khôi phục phải được chứng minh

Bài khôi phục hằng tuần dùng khoá nằm trên máy, nên nó xanh cả khi phiếu chép sai hay chưa từng được cất. Vì vậy:

- `siemctl backup kit check` đòi gõ khoá từ phiếu, rồi giải mã thật tệp mới nhất.
- Chưa kiểm lần nào thì có một sự cố mở mãi. 90 ngày sau lần kiểm cuối thì mở lại.
- Trong lúc đó vẫn xuất và sao lưu: ngừng lại thì chỉ mất thêm dữ liệu.

### Chống xoá

- Bucket của bản lưu bật khoá chống xoá ngay lúc tạo, kiểu governance, hạn mặc định 12 tháng.
- Khoá truy cập của `jobs` có ghi, đọc, liệt kê; không có quyền xoá phiên bản, không có quyền gỡ governance.
- **Lời hứa của T-34:** với khoá của `jobs`, xoá hay ghi đè xong thì bản gốc vẫn tải về được và băm vẫn khớp; xoá đúng phiên bản thì bị từ chối.
- `siemctl archive verify` đọc theo phiên bản đã ghi trong PostgreSQL, và thấy tệp bị ẩn hay bị đè thì mở sự cố.
- Hết 12 tháng thì quy tắc của bucket xoá. siem-go không xoá gì ở đó.

### Hệ quả

- Tốt: nhà cho thuê không đọc được log.
- Tốt: ai chiếm được `jobs` cũng không đọc được log cũ, và không xoá được bản lưu.
- **Xấu: mất khoá đọc là mất sạch bản lưu.** Không có đường nào khác.
- **Xấu: ai có quyền root trên máy thì đọc được mọi bản lưu,** vì bài khôi phục tự động và pgBackRest cần khoá nằm trên máy.
- **Xấu: ai chiếm được tài khoản của nhà cung cấp thì xoá được hết,** vì governance gỡ được. Tài khoản đó phải bật xác thực hai bước.
- Xấu: tìm trong log quá hạn chậm hơn ADR-0026 đã hứa.
- Xấu: đi lại hai lần cho mỗi tệp, một lần gửi và một lần tải về để băm lại.

### Xác nhận

- `TestArchive_CiphertextOnly_T34`: tệp trên kho đối tượng không chứa chuỗi nào của log gốc.
- `TestArchive_OriginalSurvives_T34`, chạy trên chỗ lưu thật: ghi, ghi đè, xoá không nêu phiên bản, xoá đúng phiên bản, đều bằng khoá của `jobs`; bản gốc tải về vẫn khớp băm.
- `TestArchive_HiddenFileOpensIssue_T34`.
- `TestBackup_KitIsEnough`: dựng lại trên máy trống chỉ với phiếu; ngày thoát giai đoạn 2 thì ddevtk làm tay một lần.

## Ưu nhược của từng phương án

### ClickHouse ghi thẳng

- Ưu: ít mã; hỏi thẳng được bằng `s3()`.
- Nhược: nhà cung cấp đọc được mọi dòng log.

### Compliance

- Ưu: không ai xoá được trong hạn, kể cả kẻ chiếm được tài khoản.
- Nhược: lỡ có bí mật trong log thì nó nằm đó đủ 12 tháng, không ai gỡ được.

## Thông tin thêm

- [Số đo và tài liệu đã đọc](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#3-chỗ-lưu-ngoài-backblaze-b2). Tài liệu của Backblaze tự mâu thuẫn về quyền của lệnh xoá, nên phải thử trên bucket thật trước khi viết LLD; bản gốc không tải lại được sau bất kỳ lệnh nào thì chọn nhà khác.
- **Xét lại khi:** T-39 đã có và chạy ổn (cân nhắc compliance); hoặc bài khôi phục hằng tuần chuyển sang máy khác (khoá đọc rời khỏi máy này được).
