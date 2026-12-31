# ADR-0066. Đường REST `GET /v1/todo` cho trang việc cần làm

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

## Bối cảnh và vấn đề

[Kế hoạch 3B](../ke-hoach/giai-doan-3b.md) mục 3B.10 có trang "việc cần làm": sau khi cài còn thiếu gì (chép sao lưu ra ngoài máy, nguồn log đầu tiên, danh sách xấu, luật chưa bật). [LLD 13](../thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.10 thêm cả đường REST cho cùng danh sách. Trang web không phải hợp đồng; đường REST thì có, nên cần một quyết định.

## Phương án đã cân nhắc

1. Trang web `/todo` và đường `GET /v1/todo`.
2. Chỉ trang web `/todo`.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| REST | `GET /v1/todo`, quyền `health.read`, không tham số, trả `{"items":[{key,title,detail,page?,warning?}]}` |

`key` là tên ổn định của một việc (`offsite-backup`, `first-source`, `blocklist`, `idle-rules`); `title` và `detail` là câu cho người đọc, được đổi bất kỳ lúc nào. Việc đã xong thì không còn trong danh sách.

**Cái mất:** thêm một đường phải giữ tương thích: đổi hay bỏ một `key` về sau là phá vỡ kịch bản đang đọc nó.

### Xác nhận

`TestRoutes_EveryRouteDenied` có đường này; bài của `internal/api/todo_test.go`.
