# 17: Một `jobs` dừng hình thì bản kia làm tiếp, và lần ghi muộn bị từ chối

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, lease, detect, e2e
**Thiết kế:** mục 3C.4 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0027](../../../docs/adr/0027-luat-theo-lich-nhieu-ban.md); INV-14
**Bài học:** `docs/bai-hoc/giai-doan-3c/17-sigstop.md`, `SIGSTOP`, và vì sao `time.Timer` nổ ngay khi tiến trình tỉnh dậy

**What to build:** PostgreSQL tự cắt giao dịch bị bỏ quên: 10 giây khi đang để không, 30 giây cho cả giao dịch. Thiếu nó thì một `jobs` dừng hình giữa giao dịch giữ khoá dòng, và `SKIP LOCKED` bỏ qua luật đó mãi.

**Blocked by:** 16

**Kiểm nhanh:** dừng hình một `jobs` 60 giây giữa lúc đang chạy luật: đúng một cảnh báo

- [ ] `TestJobs_FrozenProcess_INV14`: tiến trình thật, `SIGSTOP` sau khi thấy truy vấn đang chạy trong ClickHouse
- [ ] `TestJobs_LateWriteRejected_INV14`: tắt chốt tự huỷ, ép ghi bằng quyền đã mất: 0 dòng, cảnh báo và mốc của bản kia giữ nguyên
- [ ] `TestJobs_FrozenInsideTransaction`: dừng hình giữa giao dịch, bản kia vẫn nhận luật trong 45 giây
- [ ] Việc cần giao dịch dài hơn tự nâng hạn cho riêng nó; nạp một bảng tra một triệu dòng vẫn xong
- [ ] Giết một `jobs`: luật chạy lại ở bản kia trong 35 giây
