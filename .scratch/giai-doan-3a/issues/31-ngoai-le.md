# 31: Ngoại lệ chặn cảnh báo, không chặn tín hiệu

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, api, alert
**Thiết kế:** mục 3A.5 (một lần chạy) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md) mục Ngoại lệ. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.5
**Bài học:** `docs/bai-hoc/giai-doan-3a/31-bien-dich-mot-lan.md`, dùng lại bộ biên dịch truy vấn cho một ngữ cảnh khác, với tập trường khác

**What to build:** Máy quét nội bộ thôi làm phiền: tạo một ngoại lệ có điều kiện, lý do và hạn. Tín hiệu vẫn được ghi, mang cờ "bị chặn" và mã ngoại lệ.

**Blocked by:** 30 (bốn chế độ)

**Kiểm nhanh:** `POST /v1/exceptions` cho một IP, làm luật kêu từ IP đó: chỉ có tín hiệu có cờ

- [ ] `TestException_SuppressedSignalVisible`; `TestException_Expires` với đồng hồ giả
- [ ] Điều kiện nhắc cột mà luật không trả ra thì từ chối lúc lưu; ngoại lệ cho mọi luật chỉ nhắc được trường thực thể
- [ ] Hạn bắt buộc, tối đa một năm; lý do bắt buộc; tắt sớm được, không xoá dấu vết
- [ ] Số lần chặn tăng trong cùng giao dịch với mốc; tính lại cùng cửa sổ không đếm thêm
- [ ] `exceptions.write` chỉ có tác dụng khi vai trò xem được mọi nguồn (G3A-5)
- [ ] `siem_app` chỉ sửa được hai cột đếm của ngoại lệ, không tạo và không sửa điều kiện
- [ ] `GET /v1/exceptions` đòi xem mọi nguồn; tối đa 1.000 ngoại lệ đang bật
- [ ] Nhiều ngoại lệ cùng khớp thì lấy cái tạo sớm nhất
