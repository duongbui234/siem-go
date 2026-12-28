# 59: Mẫu cấu hình cho bốn collector, chạy thật

**Status:** done
**Loại:** feat
**Khu vực:** ops, e2e, docs
**Thiết kế:** mục 3A.7 (mẫu cấu hình) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); INV-01, bài thoát 8. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.12
**Bài học:** `docs/bai-hoc/giai-doan-3a/59-e2e-voi-container.md`, dựng container của người khác trong test; đếm mất và trùng theo mã dòng

**What to build:** Chép một tệp vào rsyslog, Vector, Fluent Bit hay OpenTelemetry Collector là gửi được, và Kafka chết 5 phút cũng không mất dòng nào.

**Blocked by:** 55 (HEC); 56 (OTLP); 58 (syslog UDP)

**Kiểm nhanh:** `TestE2E_Collectors` (`make collectors-test`)

- [x] Bốn mẫu ở `deploy/collectors/`; mẫu nào cũng bật đệm đĩa, gửi lại không giới hạn, lô dưới 4 MiB
- [x] `TestE2E_Collectors`: bốn collector thật với đúng tệp mẫu, Kafka dừng 5 phút rồi bật lại, 0 dòng mất, trừ UDP có đếm. Đây là bài thoát 8
      ("Kafka dừng" là cắt đường từ tiến trình siem-go tới broker; không mẫu nào gửi bằng UDP, phần đếm của UDP thử ở ticket 58)
- [x] Token nằm trong tệp riêng 0600, không nằm trong mẫu
- [x] Trang nguồn đưa đúng mẫu theo loại nguồn; phiên bản collector đã thử ghi trong mẫu
      (nguồn không có cột "loại": trang chọn theo token, chứng chỉ, địa chỉ mà nguồn đang dùng)
- [x] Bên nào phép thử 6 cho thấy bỏ lô thì mẫu ghi rõ và nêu cách khác
- [x] Fluent Bit gửi bằng đầu ra `opentelemetry`; một bài dồn 100.000 dòng tồn sẵn không có lô nào bị 413
- [x] Một dòng 5 MB qua OTel không làm mất dòng nào khác
- [x] Tài liệu có thứ tự đổi token, trần thân của proxy và giới hạn của rsyslog (LLD 10 mục 3.12)

## Kết quả (29/12/2026)

`make collectors-test` trên máy này, Kafka bị cắt 5 phút, `-race`: rsyslog 6.500 dòng mất 0 trùng 0; Vector 6.500 mất 0 trùng 120; Fluent Bit 106.500 mất 0 trùng 14.069; OTel Collector 6.500 mất 0 trùng 0. rsyslog bị `kill -9` giữa lúc đọc: 100.500 dòng mất 0 trùng 558.

Chạy collector thật lộ ba chỗ bản thiết kế không thấy, đã sửa ở mẫu (LLD 10 mục 3.12): rsyslog gửi header hỏng khi đọc token bằng `cat`; Fluent Bit mất cả lô vì byte không phải UTF-8; Fluent Bit không đọc lại tệp token. Lô của OTel cũng phải hạ còn 40 bản ghi. rsyslog theo bản nháp chỉ đẩy được vài trăm dòng mỗi giây và vẫn mất khoảng 1.000 dòng khi `kill -9`: mẫu đặt `maxSubmitAtOnce="1"` (mất 0, khoảng 9.000 dòng mỗi giây) và **tắt `fsync`, nên yếu hơn khi máy gửi mất điện**; người duyệt đổi lại được bằng một dòng.

Lượt CI đầu đỏ ba chỗ, đã sửa: image không build được vì `.dockerignore` thiếu `deploy/collectors`; rsyslog `kill -9` mất 3 trên 100.500 dòng, nên con số "mất 0" ở trên chỉ đúng cho máy thử (TD-70, bài giờ đòi không quá 50); `TestUDP_KafkaStuck_CountsDrops_INV10` gửi gói dò một lần rồi bị nhân bỏ, giờ gửi lại tới khi được đếm.

Còn lại: chưa thử proxy, mạng thật, chạy lâu, mất điện, đĩa đệm đầy; cửa OTLP vẫn từ chối cả lô khi một chuỗi không phải UTF-8 (TD-69, T-67).
