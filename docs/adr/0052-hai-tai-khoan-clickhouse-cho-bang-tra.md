# ADR-0052. Hai tài khoản ClickHouse riêng cho bảng tra

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0046

## Bối cảnh và vấn đề

Lúc grill giai đoạn 3B (G3B-7) đã chốt: mỗi bản của mỗi bảng tra là một dictionary trong ClickHouse. Phép thử 3 ngày 30/12/2026 trên ClickHouse 26.8 cho thấy:

- Câu `CREATE DICTIONARY` phải ghi mật khẩu của tài khoản đọc bảng nguồn. Mật khẩu hiện `[HIDDEN]` khi hỏi lại và không vào log, nhưng **nằm rõ trong tệp metadata** trên đĩa.
- Đổi mật khẩu đó thì dictionary đã nạp vẫn trả lời, nhưng sau khi khởi động lại thì lỗi. Đổi mật khẩu phải tạo lại mọi dictionary.
- Người tạo dictionary cần `CREATE DICTIONARY`, `DROP DICTIONARY`, `dictGet`; người hỏi chỉ cần `dictGet`.

## Yếu tố quyết định

- Mật khẩu nằm rõ trên đĩa phải là mật khẩu làm được ít việc nhất.
- Không tài khoản đang có nào nên được thêm quyền tạo, xoá đối tượng ngoài việc của nó (T-05, ADR-0046).

## Phương án đã cân nhắc

1. Hai tài khoản mới: `siem_lookup_source` để dictionary đọc bảng nguồn, `siem_lookup_writer` để `jobs` phát hành bản mới.
2. Dùng tài khoản ghi đang có (`siem_writer`) cho cả hai việc.
3. Đặt mật khẩu nguồn trong cấu hình máy chủ ClickHouse (named collection) thay vì trong câu tạo dictionary. Chưa thử ở phép thử 3.

## Quyết định

Chọn **phương án 1**.

| Tài khoản | Quyền | Ai cầm mật khẩu |
|---|---|---|
| `siem_lookup_source` | chỉ `SELECT ON siem.lookup_rows`, chỉ từ chính máy đó (`HOST LOCAL`) | ClickHouse (trong metadata của dictionary) |
| `siem_lookup_writer` | `SELECT, INSERT ON siem.lookup_rows`; `CREATE`, `DROP DICTIONARY`, `dictGet ON siem.*`; `SELECT ON system.dictionaries` | `jobs` |

`siem_reader` và `siem_search` thêm `dictGet ON siem.*`. `siemctl migrate up` đổi mật khẩu nguồn thì tạo lại dictionary của mọi bản đang dùng.

- **Cái mất:** thêm hai bí mật để sinh, cất trong phiếu khôi phục và đặt lại. Ai đọc được đĩa của ClickHouse thì đọc được mật khẩu nguồn; người đó vốn đã đọc được mọi bảng.

## Ưu nhược của từng phương án

### Hai tài khoản mới

- Ưu: mật khẩu nằm trên đĩa chỉ đọc được bảng tra, chỉ từ máy đó.
- Nhược: hai bí mật nữa.

### Dùng `siem_writer`

- Ưu: không thêm bí mật.
- Nhược: mật khẩu của tài khoản ghi sự kiện nằm rõ trên đĩa, và tài khoản ghi được thêm quyền tạo, xoá dictionary.

### Named collection

- Ưu: mật khẩu không nằm trong metadata của từng dictionary; đổi mật khẩu có thể không phải tạo lại.
- Nhược: thêm tệp cấu hình máy chủ mà bộ cài phải quản; chưa thử.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 2 và 3.10. Ticket 29 tới 31 chờ ADR này.
