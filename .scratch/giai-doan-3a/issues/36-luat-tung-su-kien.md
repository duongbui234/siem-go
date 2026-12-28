# 36: Luật khớp từng sự kiện, có trần

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, alert, query
**Thiết kế:** [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md) mục Trần; mục 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.3, 3.4
**Bài học:** `docs/bai-hoc/giai-doan-3a/36-cat-ma-khong-che.md`, lấy mẫu có bảo đảm: giữ mới nhất và ít nhất một cho mỗi nhóm

**What to build:** Luật không cần `stats` nữa: "mỗi lần có người thêm vào nhóm sudo" là một tín hiệu cho mỗi lần. Một máy ồn không che được máy im.

**Blocked by:** 32 (thời gian nguội)

**Kiểm nhanh:** viết một luật chỉ có bộ lọc, gửi hai dòng khớp từ hai máy: hai cảnh báo

- [ ] `TestRule_NoisyHostKeepsQuietOne_INV10`: 100.000 lần khớp từ một máy và một lần từ máy khác; máy kia vẫn có tín hiệu
- [ ] Quá 2.000 lần khớp: lần chạy ghi là "một phần"; còn thực thể nào không giữ nổi thì có một báo động vận hành
- [ ] Khai thực thể là `event_id` thì mỗi sự kiện một cảnh báo; trần tin gửi đi của giai đoạn 2 vẫn giữ
- [ ] Luật có `stats` không bị cắt dữ liệu vào
- [ ] Chạy lại cùng cửa sổ giữ đúng tập cũ, nên không thêm cảnh báo (INV-05)
- [ ] Mã tín hiệu theo `event_id` (`ids.InstantSignalID`); thực thể rỗng thay bằng `event_id` (ADR-0036 mục 2)
- [ ] Cách chọn khi quá trần dùng chung cho luật `stats`: giữ trước mỗi thực thể một lần
