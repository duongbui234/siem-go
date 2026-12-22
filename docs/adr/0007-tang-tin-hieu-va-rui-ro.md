# ADR-0007. Tầng tín hiệu và điểm rủi ro theo thực thể

- **Trạng thái:** Bị thay bởi ADR-0011 (ddevtk, 22/12/2026). Trước đó: Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** Chấp nhận; thêm phạm vi theo phase. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q10.

## Bối cảnh và vấn đề

Trong HLD 0.1, mỗi lần một luật khớp (sau nén) là một cảnh báo cho analyst. Với khách MSSP, cách này buộc phải chọn giữa bật nhiều luật (ngập cảnh báo) và bật ít luật (bỏ sót các hành vi đơn lẻ ít giá trị nhưng ghép lại là một cuộc tấn công). Bốn hãng SIEM lớn đều có một tầng giữa "luật khớp" và "cảnh báo": Splunk (risk/finding), Elastic (building block, risk score), Google SecOps (composite), Sumo Logic (signal → insight) (NC-1 mục 7, 10.2).

## Yếu tố quyết định

- Giảm số cảnh báo analyst phải xem mà không giảm recall (F-07).
- Không cần học máy ở 1.0.
- Mỗi lớp giảm nhiễu có chủ và có hạn, để allowlist không tích tụ vĩnh viễn.
- Cách ly tenant: điểm rủi ro tính riêng mỗi tenant.

## Phương án đã cân nhắc

1. Tầng tín hiệu cho mọi luật, cảnh báo sinh từ tín hiệu, cộng luật rủi ro theo thực thể trên tín hiệu.
2. Mỗi lần khớp là một cảnh báo (HLD 0.1), chỉ thêm nén.
3. UEBA học máy theo hành vi người dùng.

## Quyết định

Chọn **tầng tín hiệu và điểm rủi ro theo thực thể**, chi tiết ở [06-10](../06-thiet-ke-chi-tiet/06-10-tin-hieu-thuc-the-rui-ro.md):

- Mọi lần khớp sinh tín hiệu (`signals` trên Kafka và ClickHouse), có `risk_score`, MITRE tactic và technique, thực thể.
- Gán luật có chế độ `test`, `signal`, `alert`, `off`. Chỉ `alert` sinh cảnh báo trực tiếp.
- Luật rủi ro (theo lịch, trên `signals`) sinh cảnh báo khi tổng điểm của một thực thể vượt ngưỡng hoặc đủ số tactic khác nhau.
- Ba lớp giảm nhiễu: ngoại lệ (quản trị tenant, không hạn), suppression (analyst, bắt buộc có hạn tối đa 30 ngày), nén (tự động); cộng giới hạn cảnh báo theo (tenant, luật) mỗi giờ.
- `risk_score`, `entities` là trường bắt buộc của mọi luật ngay từ đầu.
- Theo phase: Phase 1 chỉ có `Emitter`, topic `signals` và chế độ `alert` (việc 1.8). Bảng `signals` trong ClickHouse, luật rủi ro, suppression và giới hạn cảnh báo làm ở Phase 5 (việc 5.11).

### Hệ quả

- Tốt: hành vi đơn lẻ ít giá trị vẫn được ghi và góp vào phát hiện; số cảnh báo giảm.
- Tốt: cảnh báo mang danh sách tín hiệu làm bằng chứng; trang thực thể có dòng thời gian.
- Xấu: thêm một topic, một bảng và một kiểu luật; thêm độ trễ cỡ phút cho cảnh báo rủi ro (luật theo lịch).
- Xấu: ngưỡng điểm cần hiệu chỉnh trên dữ liệu thật của tenant beta (06-10 việc mở 4).
- Xấu: thêm trường bắt buộc vào luật và vào `siem.alert.v1.Alert`.

### Xác nhận

- Các ca bắt buộc ở 06-10 mục 12: tín hiệu Chạy thử và bị suppression không góp điểm; tín hiệu cùng thực thể ở hai tenant tính riêng (F-03); chạy lại cửa sổ không đếm trùng.
- Ràng buộc PostgreSQL: suppression không có hạn hoặc quá 30 ngày bị từ chối ở mức cơ sở dữ liệu.
- `siemctl content lint` từ chối luật thiếu `risk_score`, `entities` (06-9 mục 3.3).
- F-07 đo số cảnh báo và recall trước và sau khi bật tầng rủi ro.

## Ưu nhược của từng phương án

### Tầng tín hiệu và rủi ro

- Ưu: cách các hãng lớn đang làm; không cần học máy.
- Nhược: thêm thành phần; cần hiệu chỉnh ngưỡng.

### Mỗi lần khớp là một cảnh báo

- Ưu: đơn giản.
- Nhược: ngập cảnh báo hoặc bỏ sót; không ghép được hành vi đơn lẻ.

### UEBA học máy

- Ưu: phát hiện bất thường không cần luật.
- Nhược: cần dữ liệu huấn luyện theo tenant, khó giải thích, tốn tài nguyên; không hợp 1.0.

## Thông tin thêm

- [NC-1 mục 7.2, 10.2](../nghien-cuu/2026-12-11-kien-truc-siem-hang-dau.md), HLD mục 4, 8.4, 8.5.
