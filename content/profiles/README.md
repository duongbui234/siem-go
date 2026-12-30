# Trang hồ sơ đi kèm

Ba trang: `may.yaml` (`device.hostname`), `nguoi.yaml` (`user.name`), `ip.yaml` (`src_endpoint.ip`), mở ở `/profiles/<id>?v=<giá trị>` (LLD 13 [mục 3.7](../../docs/thiet-ke/13-thiet-bi-sigma-nang-cap-doctor.md)). Định dạng là của [trang dashboard](../dashboards/README.md), với hai điều khác:

- đúng một biến, tên `v`, khai `required: true`; địa chỉ trang đưa giá trị vào nó;
- vì biến bắt buộc, `$v` được đứng dưới `OR`: `src_endpoint.ip=$v OR dst_endpoint.ip=$v`.

Phần cảnh báo ở đầu trang không nằm trong tệp: web tự đọc theo trường thực thể của từng loại (`internal/web/profile.go`). Ba tên tệp cũng được mã đó biết, nên không thêm loại hồ sơ bằng cách thêm tệp.

`TestBuiltinDashboards` chạy mọi ô cho vài thực thể lấy từ dữ liệu `loggen` và đòi ô nào cũng có số ở ít nhất một thực thể.
