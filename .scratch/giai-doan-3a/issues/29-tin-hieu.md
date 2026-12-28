# 29: Mỗi lần khớp để lại một tín hiệu

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, storage, app, platform, normalize
**Thiết kế:** mục 3A.5 (một lần chạy) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 5, [ADR-0042](../../../docs/adr/0042-kafka-khong-xoa-theo-gio.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.4
**Bài học:** `docs/bai-hoc/giai-doan-3a/29-hai-he-mot-thu-tu.md`, ghi hai hệ không có giao dịch chung: thứ tự ghi và khoá tất định thay cho giao dịch phân tán

**What to build:** Luật khớp thì có một dòng tìm được như mọi log (`class_uid=2004`), kể cả khi sau này nó không thành cảnh báo. `jobs` từ đây là bên ghi thứ hai của `events.norm`, nên TD-37 trả ở đây.

**Blocked by:** 28 (luật trong PostgreSQL)

**Kiểm nhanh:** làm luật kêu, rồi `siemctl query 'class_uid=2004'`

- [ ] `TestRule_KillBetweenSignalAndCommit_INV05`: giết `jobs` giữa lúc Kafka xác nhận và lúc PostgreSQL commit; chạy lại ra cùng `signal_id`, một cảnh báo
- [ ] Golden của `signal_id` theo ADR-0036; đảo thứ tự hai trường thực thể thì mã không đổi
- [ ] `TestSignal_ScopeByOrigin_Nano16`: cột `origin_source_ids` trong kho; người không xem được `bastion` không thấy tín hiệu về `bastion`
- [ ] `TestRule_IgnoresFindings_INV05`: luật khớp mọi thứ chạy mười lượt, số cảnh báo không tăng theo tín hiệu của chính nó
- [ ] Cửa sổ đang mở được tính nhiều lần: chỉ ghi lại tín hiệu khi số đếm đã gấp đôi; người đọc lấy dòng mới nhất
- [ ] `TestFill_TwoWriters_TD37`: mất số đo, `normalizer` và `jobs` cùng ghi, tổng không vượt 90%; `jobs` cũng dừng ở 90%. TD-37 còn phần của 3C.2
- [ ] Kafka chết: mốc của luật đứng yên, sức khoẻ nói vì sao; sống lại thì chạy bù và không sót cảnh báo (INV-06)
- [ ] Đối soát, bản lưu và khôi phục thử phủ cả nguồn `findings`; lớp thời hạn mặc định của nó có trong tài liệu
- [ ] `source_auth` mới `internal`, trường proto `origin_source_ids = 32`, migration ClickHouse `0007`
- [ ] `TestSignal_RewriteTakesNewest`: ghi lại thì `time` lùi 1 ms mỗi phiên bản, câu danh sách và câu gom cùng lấy bản mới
- [ ] Đường đếm nhanh và câu tìm bản trùng loại `findings`; câu Xem sự kiện thêm `source_id!=findings`
- [ ] Người bị trừ một nguồn không thấy tín hiệu không có nguồn gốc (đóng khi nghi ngờ)
