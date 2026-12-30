# 33: Đủ 30 luật bật sẵn, có luật tức thời

**Status:** done
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3B.9 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/33-luat-tuc-thoi-hay-theo-lich.md`, chọn loại luật

**What to build:** 30 luật ở chế độ chỉ ghi nhận, gồm luật tra danh sách xấu.

**Blocked by:** 27, 32

**Kiểm nhanh:** `make rules-check` in 30 luật

- [x] Mọi luật đạt mẫu khớp và không khớp
- [x] Mỗi luật có kỹ thuật ATT&CK, tác giả, giấy phép

## Kết quả (30/12/2026)

- 30 luật phát hiện cộng luật thử `thu-duong-di`, nên `make rules-check` in **31** dòng. Đếm luật thử vào 30 thì thiếu một luật phát hiện.
- "Chế độ chỉ ghi nhận": mọi luật thêm từ ticket 20 đều `record`; `do-mat-khau` và `do-mat-khau-siem-go` có từ trước vẫn `alert`, như ticket 20 đã ghi.
- Lúc xong ticket, `ket-noi-ip-xau` in `0/0` ở `rule test` vì mẫu của nó ở test Go. Cùng ngày ADR-0060 được duyệt và làm: mẫu và bảng nay nằm trong tệp luật, `rule test` in `2/2 2/2`.
- Mã ATT&CK mới theo bản hiện hành; `windows-xoa-nhat-ky` đổi `T1070.001` thành `T1685.005` (bản 2). Bản cài cũ giữ bản 1 cho tới khi người vận hành đồng bộ.
- Chưa đo mức kêu nhầm trên log thật; luật Windows và Sysmon chưa thử trên Windows thật (TD-79). `windows-doc-lsass` và `windows-tu-chay-registry` cần Sysmon cấu hình ghi mã 10 và 13; `windows-cai-dich-vu-la` cần bật kiểm toán 4697.
