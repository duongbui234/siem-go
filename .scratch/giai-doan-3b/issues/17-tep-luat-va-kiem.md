# 17: Tệp luật có tác giả, giấy phép, mẫu; `rule validate` và `rule test`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content, detect, siemctl
**Thiết kế:** mục 3B.7; ADR-0034 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/17-kiem-khong-can-may-chu.md`, lệnh kiểm chạy không cần siem-go

**What to build:** Thêm khoá `kind`, `author`, `license`, `tests` vào khuôn tệp luật; `siemctl rule validate` và `rule test` chạy trên máy.

**Blocked by:** 01

**Kiểm nhanh:** `siemctl rule validate ./luat/` in số tệp và lỗi từng tệp

- [ ] `TestRuleValidate_UnknownField` (ca nano 11): trường lạ, thiếu lịch, sai mã ATT&CK, thiếu mẫu là lỗi
- [ ] `rule test` in số mẫu khớp và không khớp
- [ ] Luật đang có trong PostgreSQL vẫn chạy như cũ
