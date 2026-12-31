# Trang dashboard đi kèm

Mỗi trang một tệp `<id>.yaml` trong thư mục này, nhúng vào binary (ADR-0032). `id` không được bắt đầu bằng `u-` và không được là `new`, `import`: đó là mã của trang người dùng và đường web ([ADR-0063](../../docs/adr/0063-trang-nguoi-dung-tu-tao.md)). Trang người dùng tự tạo dùng cùng định dạng, hẹp hơn: không `viz: attack`, không biến `required`. Trang nào cũng xuất được thành tệp; tệp nhập lại trên web (`/dashboards/import`, thành trang riêng) hay bằng `siemctl content import` (thư mục `dashboards/`, thành trang chia sẻ không chủ). Định dạng và trần ở [LLD 11b mục 2](../../docs/thiet-ke/11b-mmdb-va-dashboard.md). Tệp sai thì `api` không khởi động; `TestLoad_Builtin` bắt trong CI.

```yaml
id: dang-nhap                      # trùng tên tệp
name: Đăng nhập
author: siem-go
license: MIT                       # bắt buộc với trang đi kèm (F-22)
refresh: 60s                       # tuỳ chọn, tối thiểu 60s
vars:
  - {name: may, label: máy, field: device.hostname}
panels:
  - title: Lần đăng nhập hỏng
    viz: number                    # number | line | bar | table | map | attack
    query: class_uid=3002 status_id=2 device.hostname=$may | stats count()
    size: {w: 3, h: 2}             # lưới 12 cột
```

`TestBuiltinDashboards` chạy mọi ô trên dữ liệu `loggen` và đòi ô nào cũng có số, nên thêm trang hay ô mới thì chạy bài đó. Câu gom có nhiều nhóm thì kết thúc bằng `head`, không thì bảng quá 1.000 dòng và ô báo "chưa đủ".

`$tên` chỉ được đứng một mình ở vế phải của `=`, là một điều kiện AND của bộ lọc. Biến để trống thì điều kiện đó bỏ. Biến khai `required: true` (dùng cho [trang hồ sơ](../profiles/README.md)) thì ngược lại: không bao giờ bị bỏ, thiếu nó thì không ô nào chạy, và được đứng cả dưới `OR`.

## Sáu kiểu vẽ

| `viz` | Câu cần trả | Ví dụ |
|---|---|---|
| `number` | đúng một dòng; ô đầu là con số | `... \| stats count()` |
| `number` có `of: <cột>` | một dòng: cột đầu là phần, cột `of` là tổng; hiện phần trăm kèm `phần / tổng` | `... \| stats count(eval(status_id=2)) as hong, count() as tong` với `of: tong` |
| `line` | `timechart`, nhiều nhất 8 đường: có `by` thì thêm `limit=7` | `... \| timechart span=1h count() by device.hostname limit=7` |
| `bar` | cột nhãn rồi cột số, 20 dòng đầu | `... \| stats count() by src_endpoint.ip \| sort -count` |
| `table` | bất kỳ, 50 dòng đầu; cột `percent` của `top`, `rare` không hiện | `... \| top 10 src_endpoint.ip` |
| `map` | mã nước ISO 3166 hai chữ rồi cột số | `... \| stats count() by src_endpoint.location.country` |
| `attack` | **không có** `query` hay `of`; ô là lưới độ phủ ATT&CK của trang `/coverage`, theo quyền người xem. REST trả ô không kèm bảng, máy đọc thì gọi `/v1/coverage` | chưa trang đi kèm nào dùng |

Tỉ lệ nào cũng phải kèm cỡ mẫu: dùng `of`, đừng chia sẵn trong `eval`.

Bấm vào một cột, một nước hay một ô nhóm của bảng mở ô tìm kiếm với đúng câu đã lọc, khi câu gom theo trường (`stats ... by`, `top`, `rare`) và không có lệnh nào đứng trước lệnh gom. Với `bar` và `map`, còn phải gom theo đúng một trường và con số là `count()` thường.

Riêng máy, người, IP (`device.hostname`, `user.name`, `src_endpoint.ip`, `dst_endpoint.ip`): nhãn cột và chữ trong ô bảng mở [hồ sơ](../profiles/README.md) của giá trị đó; ô bảng có thêm liên kết "lọc" cho phép mở ô tìm ở trên.
