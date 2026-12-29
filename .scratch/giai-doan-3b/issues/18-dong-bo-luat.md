# 18: Giữ luật trong Git: `rule diff`, `rule sync`, thư mục `content/`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content, siemctl
**Thiết kế:** mục 3B.7; F-22, T-13 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/18-embed-va-io-fs.md`, `embed.FS` và `io/fs`

**What to build:** `rule diff` và `rule sync` giữa thư mục và kho; `content/{rules,parsers,dashboards,lookups}` nhúng bằng `embed`; CI kiểm giấy phép.

**Blocked by:** 17

**Kiểm nhanh:** `siemctl rule sync ./luat/` chạy hai lần, lần hai không đổi gì

- [ ] `TestRuleSync_Idempotent`
- [ ] `TestContent_License_F22`: tệp trong `content/` thiếu giấy phép cho phép thì đỏ
- [ ] Sửa một mục đi kèm thì thành bản sao; có dòng kiểm toán
