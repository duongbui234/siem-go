# Bảng tra đi kèm

Mỗi tệp `<tên>.yaml` khai một bảng có sẵn: `name`, `author`, `license`, `description`, `kind` (`ip`, `domain`, `hash`, `text`), `key` (tên cột khoá) và `columns` (cột giá trị gợi ý). Tệp không chứa dữ liệu: bảng trống cho tới khi người vận hành nạp bằng `siemctl lookup load <tên> <tệp.csv>`.

Tệp CSV nạp vào: dòng đầu là tên cột, cột đầu là khoá (bảng đi kèm buộc đúng tên ở `key`), dòng bắt đầu bằng `#` là ghi chú.

```text
dia_chi,ghi_chu
10.0.9.0/24,dải máy quét
192.0.2.7,máy giám sát
```
