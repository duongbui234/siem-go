# 17: Tệp luật có tác giả, giấy phép, mẫu; `rule validate` và `rule test`

**Status:** done
**Loại:** feat
**Khu vực:** content, detect, siemctl
**Thiết kế:** mục 3B.7; ADR-0034 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md); [LLD 11c](../../../docs/thiet-ke/11c-tep-luat-va-git.md) mục 3.1–3.3
**Bài học:** `docs/bai-hoc/giai-doan-3b/17-kiem-khong-can-may-chu.md`, lệnh kiểm chạy không cần siem-go

**What to build:** Thêm khoá `kind`, `author`, `license`, `tests` vào khuôn tệp luật; `siemctl rule validate` và `rule test` chạy trên máy.

**Blocked by:** 01

**Kiểm nhanh:** `siemctl rule validate ./luat/` in số tệp và lỗi từng tệp

- [x] `TestRuleValidate_UnknownField` (ca nano 11): trường lạ, thiếu lịch, sai mã ATT&CK, thiếu mẫu là lỗi
- [x] `rule test` in số mẫu khớp và không khớp
- [x] Luật đang có trong PostgreSQL vẫn chạy như cũ

## Ghi chú khi làm

- `kind: realtime` bị từ chối với "is not supported yet" cho tới khi có matcher (ticket 26, 27).
- Mẫu là sự kiện đã chuẩn hoá (tên trường OCSF). Mẫu là dòng log thô đi qua parser là ticket 19.
- `rule test` trên log trong kho không có ở CLI (TD-72).
- Luật đi kèm repo được thêm `author`, `license`, `tests`, không đổi `version`: bản cài đang chạy giữ bản đã gieo (xem LLD 11c mục nâng bản).
