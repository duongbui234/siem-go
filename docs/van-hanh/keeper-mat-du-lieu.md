# Runbook: ClickHouse mất dữ liệu Keeper

Dùng khi Keeper của ClickHouse mất dữ liệu (xoá nhầm thư mục `coordination`, ổ hỏng phần đó, Keeper khởi tạo lại) nhưng **dữ liệu bảng trên đĩa vẫn còn**. Các bước dưới đây do `TestSink_KeeperLostThenRestored_INV11` chạy nguyên văn từ tệp này.

Ví dụ lệnh dùng database `siem`. Database khác thì thay tên. Các câu SQL chạy bằng tài khoản quản trị của ClickHouse; trên lab, mở client bằng:

```bash
docker compose -p siem-go-lab -f deploy/lab/compose.yaml exec clickhouse clickhouse-client -u siem_lab --password lab-only-clickhouse
```

## Dấu hiệu

- `event-sink` log `dependency unavailable, retrying` với lỗi `TABLE_IS_READ_ONLY (242)`, và `/readyz` không sẵn sàng. Trong lúc chạy bước dựng lại, lỗi có thể là `UNKNOWN_TABLE (60)`, `NOT_INITIALIZED (667)` hay `TABLE_IS_BEING_RESTARTED (733)`; sink chờ rồi ghi tiếp, không cần tắt nó.
- Tìm kiếm vẫn chạy; chỉ ghi dừng.
- Log mới vẫn vào Kafka, `event-sink` chỉ đứng lại. **`events.norm` giữ 72 giờ ở đúng tải thiết kế** (trần theo dung lượng, nên tải cao hơn thì ngắn lại): sự kiện nằm chờ quá mức đó thì bị Kafka xoá và không tới ClickHouse. Sửa càng sớm càng tốt.

Không cần dừng siem-go: `event-sink` giữ khối đang dở và thử lại với đúng token của nó.

## Bước 1: Keeper đã sống lại chưa

```bash
clickhouse-client -q "SELECT name FROM system.zookeeper WHERE path = '/'"
```

Mong đợi: danh sách có `keeper`. Lỗi kết nối Keeper thì sửa cấu hình hay dịch vụ Keeper trước, rồi mới làm tiếp.

## Bước 2: Bảng nào đang chỉ đọc

```sql
SELECT table, is_readonly, zookeeper_exception FROM system.replicas WHERE database = 'siem' ORDER BY table
```

Mong đợi khi có sự cố này: `events`, `first_seen`, `install`, `lookup_rows`, `schema_migrations` đều `is_readonly = 1`, và `zookeeper_exception` nói `No node`. Thấy bảng chỉ đọc nào không có trong bước 3 thì thêm hai câu cùng dạng cho nó.

## Bước 3: Dựng lại mục của từng bảng trong Keeper

Chạy bằng tài khoản quản trị, từng câu một:

```sql
SYSTEM RESTART REPLICA siem.events;
SYSTEM RESTORE REPLICA siem.events;
SYSTEM RESTART REPLICA siem.first_seen;
SYSTEM RESTORE REPLICA siem.first_seen;
SYSTEM RESTART REPLICA siem.install;
SYSTEM RESTORE REPLICA siem.install;
SYSTEM RESTART REPLICA siem.lookup_rows;
SYSTEM RESTORE REPLICA siem.lookup_rows;
SYSTEM RESTART REPLICA siem.schema_migrations;
SYSTEM RESTORE REPLICA siem.schema_migrations;
```

Mỗi câu không in gì khi thành công. `RESTORE` dựng lại mục của bảng từ các mảnh dữ liệu trên đĩa. Câu `RESTORE` nào báo `Replica must be readonly` thì bảng đó không hỏng; bỏ qua.

## Bước 4: Kiểm

```sql
SELECT countIf(is_readonly) FROM system.replicas WHERE database = 'siem'
```

Mong đợi: `0`. Trong vòng 30 giây `event-sink` tự ghi tiếp, log `dependency recovered`. Lag của nhóm `event-sink` giảm dần về 0.

```sql
SELECT count() AS dong, uniqExact(event_id) AS su_kien FROM siem.events
```

`su_kien` là số sự kiện thật. `dong` lớn hơn `su_kien` là có dòng trùng, xem dưới.

## Điều mất

Trí nhớ token khối ghi nằm trong Keeper nên mất cùng nó. Một khối đã ghi xong nhưng chưa kịp commit offset đúng lúc Keeper mất sẽ được ghi lại lần nữa thành **dòng trùng**, cùng `event_id`. Không có dòng nào mất.
