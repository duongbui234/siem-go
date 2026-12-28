# 59: Mẫu cấu hình cho bốn collector, chạy thật

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops, e2e, docs
**Thiết kế:** mục 3A.7 (mẫu cấu hình) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); INV-01, bài thoát 8. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.12
**Bài học:** `docs/bai-hoc/giai-doan-3a/59-e2e-voi-container.md`, dựng container của người khác trong test; đếm mất và trùng theo mã dòng

**What to build:** Chép một tệp vào rsyslog, Vector, Fluent Bit hay OpenTelemetry Collector là gửi được, và Kafka chết 5 phút cũng không mất dòng nào.

**Blocked by:** 55 (HEC); 56 (OTLP); 58 (syslog UDP)

**Kiểm nhanh:** `TestE2E_Collectors`

- [ ] Bốn mẫu ở `deploy/collectors/`; mẫu nào cũng bật đệm đĩa, gửi lại không giới hạn, lô dưới 4 MiB
- [ ] `TestE2E_Collectors`: bốn collector thật với đúng tệp mẫu, Kafka dừng 5 phút rồi bật lại, 0 dòng mất, trừ UDP có đếm. Đây là bài thoát 8
- [ ] Token nằm trong tệp riêng 0600, không nằm trong mẫu
- [ ] Trang nguồn đưa đúng mẫu theo loại nguồn; phiên bản collector đã thử ghi trong mẫu
- [ ] Bên nào phép thử 6 cho thấy bỏ lô thì mẫu ghi rõ và nêu cách khác
- [ ] Fluent Bit gửi bằng đầu ra `opentelemetry`; một bài dồn 100.000 dòng tồn sẵn không có lô nào bị 413
- [ ] Một dòng 5 MB qua OTel không làm mất dòng nào khác
- [ ] Tài liệu có thứ tự đổi token, trần thân của proxy và giới hạn của rsyslog (LLD 10 mục 3.12)
