# 54: Ghi lại lần đầu thấy tên miền, IP đích, băm tệp, cặp người và IP

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** storage, detect
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.1 tới 3.3; mục 3B.6; G3B-8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/54-aggregatingmergetree.md`, bảng tự gộp `min`, `max`

**What to build:** Bảng `siem.first_seen`; `jobs` gom mỗi phút theo `ingest_time`, lùi 2 phút; bỏ qua `findings`, `audit`.

**Blocked by:** 52

**Kiểm nhanh:** gửi một tên miền mới, sau vài phút bảng có dòng

- [ ] `TestFirstSeen_Recompute_INV08`: gom lại không đổi số
- [ ] Mốc tính theo giờ nhận, không theo giờ trong log
- [ ] Không materialized view trên đường ghi
