# 03: `siemctl install` sinh bí mật, chứng chỉ, dựng compose, tạo bảng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10, bước 3–6; G3B-2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/03-exec-va-may-trang-thai-tren-tep.md`, `os/exec` với `CommandContext`, ghi tệp bằng tạm rồi đổi tên

**What to build:** `siemctl` sinh bí mật (0600), mã bản cài, CA và chứng chỉ, tệp Compose; bật Kafka, ClickHouse, PostgreSQL, chờ khoẻ, tạo bảng và topic. Chạy lại được: bước đã xong thì bỏ qua.

**Blocked by:** 02

**Kiểm nhanh:** trên máy trống: `siemctl install` rồi chạy lại lần hai, lần hai không đổi gì

- [ ] `TestInstall_Rerun`: giết ở từng bước rồi chạy lại, kết thúc giống chạy một mạch
- [ ] `TestInstall_OnlyLoopback`: Kafka, ClickHouse, PostgreSQL chỉ nghe ở 127.0.0.1
- [ ] Không bí mật nào nằm trong log, trong dòng lệnh của tiến trình hay trong tệp Compose đọc được bởi người khác
- [ ] Không còn mật khẩu nào phải tự gõ vào tệp
