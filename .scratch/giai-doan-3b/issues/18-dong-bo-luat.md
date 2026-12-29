# 18: Giữ luật trong Git: `rule diff`, `rule sync`, thư mục `content/`

**Status:** done
**Loại:** feat
**Khu vực:** content, siemctl
**Thiết kế:** mục 3B.7; F-22, T-13 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md); [LLD 11c](../../../docs/thiet-ke/11c-tep-luat-va-git.md) mục 3.4–3.6
**Bài học:** `docs/bai-hoc/giai-doan-3b/18-embed-va-io-fs.md`, `embed.FS` và `io/fs`

**What to build:** `rule diff` và `rule sync` giữa thư mục và kho; `content/{rules,parsers,dashboards,lookups}` nhúng bằng `embed`; CI kiểm giấy phép.

**Blocked by:** 17

**Kiểm nhanh:** `siemctl rule sync ./luat/` chạy hai lần, lần hai không đổi gì

- [x] `TestRuleSync_Idempotent`
- [x] `TestContent_License_F22`: tệp trong `content/` thiếu giấy phép cho phép thì đỏ
- [x] Sửa một mục đi kèm thì thành bản sao; có dòng kiểm toán

## Ghi chú khi làm

- Migration `00046_luat_git.sql` thêm `siem.rules.managed` và `removed_at`.
- "Mục đi kèm" ở ticket này là luật. Parser đã chặn trùng id đi kèm từ ticket 08.
- `content/dashboards` và `content/lookups` chưa có ở ticket này: `go:embed` không nhận mẫu không khớp tệp nào, nên ticket tạo tệp đầu tiên thêm dòng embed. `TestContent_License_F22` đi mọi tệp trên đĩa, nên tệp mới ở đó phải có `license`.
- Thêm ngoài ticket: `siemctl rule release <id>`, vì luật do Git quản không tạm dừng được trên web.
- Bản nâng cấp chưa cập nhật luật đi kèm đã gieo (TD-73).
- Chưa thử: e2e, chaos, trình duyệt thật.
