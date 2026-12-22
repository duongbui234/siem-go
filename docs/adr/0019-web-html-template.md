# ADR-0019. Web bằng html/template và embed, không có bước build JavaScript

- **Trạng thái:** Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk

Lựa chọn này do ddevtk chốt ngày 22/12/2026. Web làm ở bước 6.

## Bối cảnh và vấn đề

siem-go cần màn hình tìm kiếm, cảnh báo, luật và nguồn. nano dùng React. Mục đích ở đây là học Go.

## Yếu tố quyết định

- Công sức nằm ở Go, không ở TypeScript.
- T-04: log chứa mã độc hiển thị trên trình duyệt.
- Một binary, không cần thư mục tĩnh đi kèm.

## Phương án đã cân nhắc

1. `html/template` cộng `embed`, trang do máy chủ dựng, SSE cho phần cập nhật.
2. React gọi REST.
3. Chỉ có API và CLI.

## Quyết định

Chọn **`html/template` cộng `embed`**.

- `html/template` tự thoát ký tự theo ngữ cảnh (HTML, thuộc tính, URL, JS). Cấm ép kiểu `template.HTML`, `template.JS` cho dữ liệu lấy từ log.
- JavaScript chỉ là vài tệp nhỏ viết tay, nhúng trong binary, dưới `Content-Security-Policy` không cho script nội tuyến.
- Web gọi cùng gói Go với REST, không có đường đọc dữ liệu riêng.

### Hệ quả

- Tốt: một `go build` ra đủ sản phẩm.
- Xấu: tương tác phong phú (biểu đồ kéo thả, bảng ảo) khó làm.

### Xác nhận

- Test `_T04`: một sự kiện chứa `<script>` và chuỗi phá thuộc tính, trang trả về không có thẻ chạy được.
- `forbidigo` cấm `template.HTML` ngoài một gói nhỏ có lý do. Cả hai thêm ở bước 6.

## Ưu nhược của từng phương án

### html/template

- Ưu: thư viện chuẩn, tự chống XSS, không có chuỗi build thứ hai.
- Nhược: giao diện đơn giản hơn.

### React

- Ưu: sát nano, giao diện tốt hơn.
- Nhược: phần lớn công sức là TypeScript; thêm npm vào chuỗi cung ứng.

### Chỉ API và CLI

- Ưu: ít việc nhất.
- Nhược: không có chỗ học `html/template`, SSE, phiên đăng nhập.
