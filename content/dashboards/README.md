# Trang dashboard đi kèm

Mỗi trang một tệp `<id>.yaml` trong thư mục này, nhúng vào binary (ADR-0032). Định dạng và trần ở [LLD 11b mục 2](../../docs/thiet-ke/11b-mmdb-va-dashboard.md). Tệp sai thì `api` không khởi động; `TestLoad_Builtin` bắt trong CI.

```yaml
id: dang-nhap                      # trùng tên tệp
name: Đăng nhập
refresh: 60s                       # tuỳ chọn, tối thiểu 60s
vars:
  - {name: may, label: máy, field: device.hostname}
panels:
  - title: Lần đăng nhập hỏng
    viz: number                    # number | line | bar | table | map
    query: class_uid=3002 status_id=2 device.hostname=$may | stats count()
    size: {w: 3, h: 2}             # lưới 12 cột
```

`$tên` chỉ được đứng một mình ở vế phải của `=`, là một điều kiện AND của bộ lọc. Biến để trống thì điều kiện đó bỏ.
