# 07: Thiếu có lý do, và mất hẳn

**Status:** done
**Loại:** feat
**Khu vực:** reconcile, platform, siemctl
**Thiết kế:** mục 3.4 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/07-loi-mang-du-lieu.md`, kiểu lỗi mang dữ liệu (`*Trimmed`) và `errors.As`

**What to build:** Dòng bị kho từ chối hay đã quá hạn giữ không bị báo thiếu ở mọi lượt nữa. Phần Kafka không còn giữ thì được nói thẳng là mất hẳn, ở dải nào, tới khi người quản trị gõ `reconcile ack`.

**Blocked by:** 06 (Đọc bù)

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|ReadRange' ./internal/...`

- [x] `TestReconcile_DLQIsReason`: lượt sau không hỏi lại Kafka về dòng đó; hơn 100.000 thư thì đọc tiếp ở lượt kế
- [x] `TestReconcile_ExpiredIsNotMissing`, `TestReconcile_LateNormalizedAlreadyExpired`
- [x] `TestReconcile_KafkaAlreadyDeleted_INV06`: thành `lost`, ERROR; `ack` đóng; `siem_app` không tự đóng được
- [x] `TestReadRange_TrimmedHead`; offset nhảy qua là `no_record`
- [x] `reconcile status` in số có lý do theo loại; `siem_reconcile_excused_total`

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD: chưa đọc hết topic lỗi thì chưa đọc bù và chưa gọi gì là `lost`; phần của dải nhờ kiểm mà Kafka không còn giữ là "không kiểm được", không phải mất hẳn; câu ghi lý do trừ phần đã có bằng `int8multirange`, vì chèn trùng đầu dải thì mất phần đuôi. Client của `ReadRange` thôi tự nhảy qua phần đã xoá.

Lúc soát lại, thêm hai điều. `*Trimmed` mang cả chỗ đã đọc tới (`From`): chỉ có offset đầu còn giữ thì một offset vốn không có bản ghi cũng bị gọi là mất hẳn. Và một lượt chỉ nhận 10.000 dải hết hạn mỗi partition rồi chạy tiếp ngay: dòng hết hạn nằm xen kẽ có thể ra hàng triệu dải, mà ClickHouse từ chối câu đếm có 2,5 triệu dải, nên lượt nào cũng sẽ hỏng ở cùng một chỗ.

Thử thật trên một bản cài riêng trong lab: gửi 1.794 dòng, thêm 3 bản ghi hỏng, xoá trắng kho, xoá partition 11 của `events.norm` tới 217. Một lượt 0,8 giây: bù 1.577, `kho từ chối` 3, `mất hẳn` 60 ở `[157, 217)`. `siem_app` tự đóng thì bị từ chối quyền; sau `reconcile ack`, lượt kế hết sự cố. 157 dòng đầu của partition đó, đã kiểm từ trước, cũng mất ở cả hai nơi mà không được nói ra: giới hạn đã biết của ADR-0043.

Tìm ra trên đường: ở chế độ `exec` của pgx, `lease` gửi báo cáo của việc nền như `bytea` nên PostgreSQL từ chối, và việc nào cũng trông như sập giữa chừng. Đã sửa, có `TestRunner_ExecMode`. ClickHouse không bỏ dòng hết hạn ngay lúc ghi mà xoá lúc gộp khối; bài thử giờ giục kho gộp rồi mới đếm.
