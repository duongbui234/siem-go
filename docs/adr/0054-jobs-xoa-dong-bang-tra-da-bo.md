# ADR-0054. `jobs` được xoá dòng của bản bảng tra đã bỏ trong ClickHouse

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0052

## Bối cảnh và vấn đề

Mỗi bản của mỗi bảng tra ghi toàn bộ dòng của nó vào `siem.lookup_rows`, và dictionary của bản đó đọc từ đấy (ticket 31). Một giờ sau khi bị thay, dictionary được xoá, còn dòng thì ở lại: ADR-0052 chỉ cấp cho `siem_lookup_writer` `SELECT, INSERT` trên bảng này (TD-97).

Với bảng nạp tay thì bảng lớn lên rất chậm. Với danh sách tải (ticket 32) thì không: một danh sách một triệu dòng tải lại mỗi ngày thêm khoảng 365 triệu dòng một năm, và không dòng nào trong số đã bỏ còn được đọc.

## Yếu tố quyết định

- Đĩa của kiểu một máy là của sự kiện, không nên đầy vì dòng không ai đọc.
- Quyền thêm cho `jobs` phải nhỏ nhất: chỉ bảng này.
- Xoá nhầm dòng của bản đang chạy là mất danh sách một cách im lặng sau lần ClickHouse khởi động lại, nên phải có phép thử.

## Phương án đã cân nhắc

1. Cấp `ALTER DELETE ON siem.lookup_rows` cho `siem_lookup_writer`; lượt `lookup-publish` xoá dòng của những bản nó không còn giữ.
2. Chia phần bảng theo tên dictionary rồi `DROP PARTITION`.
3. TTL theo thời gian trên `lookup_rows`.
4. Giữ như hiện nay, người vận hành dọn bằng tài khoản quản trị.

## Quyết định

Đề xuất **phương án 1**. `jobs` chỉ xoá dòng có tên dictionary **không** thuộc tập bản cần giữ (cùng tập mà nó dùng để xoá dictionary), và chỉ khi đã đọc được tập đó trọn vẹn từ PostgreSQL.

- **Cái mất:** `jobs` bị chiếm xoá được cả dòng của bản đang chạy. Nó vốn đã xoá và tạo lại được dictionary (ADR-0052), nên không thêm khả năng nào đáng kể, nhưng một **lỗi** trong phép dọn giờ xoá được dữ liệu mà trước đây không xoá được.

### Xác nhận

`TestLookup_PublishReconciles` thêm hai phép kiểm: dòng của bản đã bỏ biến mất, dòng của bản đang chạy còn đủ. Test quyền của `chmigrate` kiểm `siem_lookup_writer` không xoá được bảng nào khác.

## Ưu nhược của từng phương án

### `ALTER DELETE` trên một bảng

- Ưu: đơn giản, chạy lại được, quyền hẹp.
- Nhược: thêm một quyền xoá cho tiến trình đang chạy.

### Chia phần theo dictionary

- Ưu: xoá một bản là bỏ cả phần, rẻ.
- Nhược: vẫn cần đúng quyền đó; mỗi bản một phần thì sau vài tháng có hàng trăm phần, đúng kiểu ClickHouse khuyên tránh.

### TTL theo thời gian

- Ưu: không cấp quyền nào.
- Nhược: bảng nạp tay sống nhiều tháng; dòng của bản **đang chạy** bị xoá theo giờ, rồi dictionary nạp lại ra rỗng mà không ai biết. Loại.

### Dọn tay

- Ưu: không đổi gì.
- Nhược: cần người nhớ; với danh sách tải thì chắc chắn bị quên.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 3.10.3. Cần chốt trước ticket 32. Chưa thử `DELETE FROM` và `ALTER TABLE ... DELETE` trên ClickHouse 26.8; chọn câu nào là việc lúc viết mã, sau khi đo.
