# ADR-0011. siem-go là bản dựng lại nano bằng Go để học Go, cho một tổ chức

- **Trạng thái:** Bị thay bởi ADR-0020 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0007, ADR-0009

Hướng đi do ddevtk chốt ngày 22/12/2026. Văn bản này ghi lại hệ quả của nó.

## Bối cảnh và vấn đề

Tới ngày 22/12/2026, repo mô tả một sản phẩm SIEM thương mại: nhiều khách hàng, Kafka, khoảng 15 dịch vụ, cam kết với khách, pháp lý. Mục đích thật là học Go bằng cách dựng một SIEM chạy được. Phần lớn thiết kế cũ phục vụ khách hàng không có thật, và phần dạy Go nhiều nhất (kho dữ liệu, ngôn ngữ truy vấn, bộ lập lịch) lại nằm cuối lộ trình hoặc giao cho phần mềm khác.

nano là một SIEM mã mở có đúng những phần đó. [Báo cáo nghiên cứu](../nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md) mô tả hành vi và bất biến của nano để dựng lại mà không cần đọc mã của nó.

## Yếu tố quyết định

- Mỗi phần phải dạy được một nhóm khái niệm Go.
- Luôn có thứ chạy được từ đầu tới cuối.
- Giấy phép: nano là AGPL-3.0, siem-go là MIT.
- Một người đọc, một người duyệt.

## Phương án đã cân nhắc

1. Dựng lại nano thu gọn, một tổ chức.
2. Tiếp tục sản phẩm đa tenant theo thiết kế cũ.
3. Học bằng các bài rời, không có sản phẩm chung.

## Quyết định

Chọn **dựng lại nano thu gọn cho một tổ chức**.

- **Có:** nhận log qua token, chuẩn hoá về OCSF, kho sự kiện, ngôn ngữ truy vấn, luật theo lịch và tức thời, cảnh báo có trạng thái và kết luận, quyền, web, parser khai báo, gói nội dung, connector, sức khoẻ hệ thống. Thứ tự ở [plan.md](../plan.md).
- **Không có:** nhiều tổ chức trong một bản cài, quản lý vụ việc, AI, điểm rủi ro, SOAR, và các phần trả phí khác của nano. Danh sách đầy đủ ở mục 4.3 của báo cáo.
- **Không chép mã nano.** Người viết thiết kế và mã không mở mã nguồn nano; chỉ dùng báo cáo. Thiếu thông tin thì tự thiết kế rồi ghi lý do.
- **Không agent riêng, không quản lý collector từ xa.** Log vào bằng HTTP, syslog và connector (bước 10).
- Claude viết mã; mỗi ticket có một bài học trong [docs/bai-hoc/](../bai-hoc/README.md).

ADR-0007 (tín hiệu và điểm rủi ro) bị thay vì điểm rủi ro nằm ngoài phạm vi. "Tín hiệu" quay lại ở bước 3 và 4 với nghĩa hẹp: một lần luật khớp được ghi lại mà chưa thành cảnh báo. ADR-0009 (collector OTel quản lý bằng OpAMP) bị thay vì nó phục vụ việc quản lý máy của nhiều khách.

### Hệ quả

- Tốt: bỏ được phần lớn sự phức tạp không dạy Go: cách ly tenant, ba broker, mười schema.
- Tốt: có một hệ thống thật để so hành vi.
- Xấu: khoảng 1.650 dòng Go đã viết và test bị bỏ, khoảng 5.750 dòng phải sửa (báo cáo mục 5).
- Xấu: không còn đường quay lại đa tenant mà không làm lại lược đồ và phân quyền.

### Xác nhận

- `depguard` cấm các thư viện của phần đã bỏ (Kafka, ticket 01 của lát cắt đầu).
- Không có cách kiểm bằng máy việc "không chép mã nano"; giữ bằng quy tắc làm việc trong `CLAUDE.md`.

## Ưu nhược của từng phương án

### Dựng lại nano thu gọn

- Ưu: có đích rõ và danh sách bất biến đã được kiểm nghiệm; phần khó nhất cũng là phần đáng học nhất.
- Nhược: phải giữ kỷ luật giấy phép.

### Sản phẩm đa tenant cũ

- Ưu: dùng lại được mọi thứ đã viết.
- Nhược: công sức dồn vào vận hành phân tán và cam kết với khách không có thật.

### Các bài rời

- Ưu: mỗi bài nhỏ, dễ xong.
- Nhược: không gặp vấn đề ở chỗ nối giữa các phần, là chỗ dạy nhiều nhất về lỗi, tắt êm và độ bền.
