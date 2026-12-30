# ADR-0058. Kho luật Sigma nằm trong binary, và tác giả luật đi theo cảnh báo

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032, ADR-0034

## Bối cảnh và vấn đề

ADR-0032 đưa luật SigmaHQ vào sản phẩm; ADR-0034 cho luật dịch chỉ rời "nháp" khi có mẫu thật khớp. Bản ghim có 3.749 tệp luật; riêng tạo tiến trình Windows dịch được 1.402 ([phép thử 5](../nghien-cuu/2026-12-30-thi-nghiem-5-dich-sigma.md)). Phải chốt: kho ở đâu, "mẫu thật khớp" kiểm thế nào, và ghi công ra sao.

Luật của SigmaHQ theo DRL 1.1: phát lại phải giữ tên tác giả, đường dẫn và giấy phép; **thông báo** sinh từ việc khớp luật cũng phải mang tên tác giả.

## Yếu tố quyết định

- Trần 4.000 luật tức thời kể cả nháp (LLD 12).
- "Không có nút bật tất cả" (ADR-0032).
- DRL 1.1.
- Nâng cấp không được sửa luật của người dùng.

## Phương án đã cân nhắc

1. Kho nằm trong binary; người dùng thêm từng luật vào `siem.rules`.
2. Gieo cả kho vào `siem.rules` ở chế độ nháp.
3. Dịch lúc build ra tệp và commit, nạp như luật đi kèm.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| Tệp luật | Khoá `reference`: URL `https`, tối đa 500 ký tự |
| Luật dịch | Mã `sigma-<uuid của Sigma>`, `author` nguyên văn, `license: DRL-1.1`, `reference` trỏ tệp gốc ở commit đã ghim, `mode: draft`, `kind: realtime`. Tác giả quá 200 ký tự thì không dịch, không cắt |
| Rời nháp | Luật `sigma-…` đổi khỏi `draft` qua web hay REST khi mã có trong `content/sigma/verified.yaml` (đã kêu trên mẫu của SigmaHQ), hoặc tệp luật có mẫu `match` dạng dòng thô chạy đạt. Không đủ: 409 |
| PostgreSQL | `siem.alerts` thêm `rule_author`, `rule_reference`, chép lúc tạo cảnh báo |
| REST | `GET /v1/library`, `GET /v1/library/{id}`, `POST /v1/library/{id}` (thêm một luật, quyền như tạo luật nháp). Cảnh báo thêm `rule_author`, `rule_reference` |
| Tin báo, webhook | Thêm `rule_author`, `rule_reference`; tin chữ thêm dòng "Tác giả luật" |

Không có đường thêm nhiều luật một lần.

### Hệ quả

- Tốt: `siem.rules` chỉ chứa luật có người chọn; nâng cấp đổi kho mà không đụng dữ liệu; ghi công đúng cả khi luật đã bị sửa hay gỡ.
- Xấu: luật trong kho không tự cập nhật ở bản đã thêm; trang luật chỉ báo "bản gốc đã đổi".
- Xấu: cổng rời nháp chứng minh luật khớp **mẫu của SigmaHQ**, không phải log của bạn. Người dùng viết một mẫu giả cũng qua được: cổng chặn nhầm lẫn, không chặn người cố ý.
- Xấu: `siemctl` (`rule sync`, `content import`) không bị cổng chặn, vì người chạy nó sở hữu tệp.

### Xác nhận

`TestSigma_AuthorOnAlert`: cảnh báo, REST, webhook mang tác giả, kể cả sau khi luật gỡ. `TestRuleDesk_SigmaLeavesDraftNeedsSample`. `make sigma-verify` trong CI giữ `verified.yaml` đúng.

## Ưu nhược của từng phương án

### Kho trong binary

- Ưu: không migration cho kho; không chạm trần luật.
- Nhược: `api` phải dịch kho một lần khi có người mở (đo 0,49 giây, khoảng 5 MB).

### Gieo vào bảng

- Ưu: một chỗ duy nhất cho mọi luật.
- Nhược: hơn 2.000 dòng trên trần 4.000, làm người dùng còn ít chỗ; bản chụp của `matcher` phải đọc qua chúng; mỗi lần nâng cấp viết lại hàng nghìn dòng và kiểm toán.

### Tệp sinh ra và commit

- Ưu: xem được diff bản dịch.
- Nhược: hai bản của một kho; hơn 2.000 tệp mang giấy phép khác MIT trong cây mã.
