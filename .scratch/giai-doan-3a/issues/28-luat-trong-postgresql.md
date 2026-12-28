# 28: Luật nằm trong PostgreSQL và có phiên bản

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, siemctl, api, alert, app
**Thiết kế:** mục 3A.5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md), [ADR-0046](../../../docs/adr/0046-tai-khoan-rieng-cho-api.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.1, 4, 8
**Bài học:** `docs/bai-hoc/giai-doan-3a/28-hat-giong-va-su-that.md`, tệp là hạt giống, bảng là sự thật; khoá lạc quan bằng số phiên bản; đổi cấu hình đang chạy mà không khởi động lại

**What to build:** Sửa luật qua REST thì lần chạy kế dùng câu mới, và phiên bản cũ còn nguyên. Bản cài đang chạy lên bản này mà luật, mốc, cảnh báo cũ không đổi gì.

**Blocked by:** 27 (LLD 09)

**Kiểm nhanh:** sửa ngưỡng của `do-mat-khau` bằng `PUT /v1/rules/do-mat-khau`, chờ một nhịp, xem cảnh báo mới ghi phiên bản nào

- [ ] `siemctl migrate up` chèn luật trong `jobs.rules_dir` mà bảng chưa có; tệp khác bản đang chạy thì in ra; chạy lần hai không đổi gì
- [ ] Nâng từ bản có luật và cảnh báo cũ: mốc còn nguyên, tính lại cửa sổ cũ ra đúng `alert_id` cũ (INV-05)
- [ ] `TestRuleSave_Rejected_Nano11`: trường lạ, thiếu `every`, thiếu `window`; tất cả 400 kèm dòng sai
- [ ] Nhận `author`, `cooldown`, `technique`, `tests`; mã ATT&CK sai dạng bị từ chối. `dataset` vẫn là "chưa hỗ trợ"
- [ ] Hai người cùng sửa một luật: người sau nhận 409, không đè mất bản của người trước
- [ ] `TestReason_NamesTheRuleVersion`: sửa ngưỡng sau khi có cảnh báo, câu "vì sao" vẫn nói ngưỡng cũ
- [ ] Câu trong bảng không biên dịch được thì riêng luật đó đỏ, luật khác vẫn chạy
- [ ] `siem_app` chỉ đọc bảng luật; mỗi lần sửa một dòng kiểm toán có số phiên bản cũ và mới
- [ ] `rule_state.config_version` mang số bản của bảng, `rule_version` giữ nguyên, để quay lui về bản đọc tệp thì luật vẫn chạy (`TestRules_OldVersionColumnUntouched`)
- [ ] Luật gieo từ tệp có `mode_since` năm 1970, nên nâng cấp không bỏ sót cửa sổ nào
- [ ] `tests` chạy bằng bộ so Go của `query` (xuất thêm hàm so); `kien-truc.md` thêm mũi tên `api` → `detect`
