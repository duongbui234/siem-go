# 03: `siemctl install` sinh bí mật, chứng chỉ, dựng compose, tạo bảng

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10, bước 3–6; G3B-2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/03-exec-va-may-trang-thai-tren-tep.md`, `os/exec` với `CommandContext`, ghi tệp bằng tạm rồi đổi tên

**What to build:** `siemctl` sinh bí mật (0600), mã bản cài, CA và chứng chỉ, tệp Compose; bật Kafka, ClickHouse, PostgreSQL, chờ khoẻ, tạo bảng và topic. Chạy lại được: bước đã xong thì bỏ qua.

**Blocked by:** 02

**Kiểm nhanh:** trên máy trống: `siemctl install` rồi chạy lại lần hai, lần hai không đổi gì

- [x] `TestInstall_Rerun`: giết ở từng bước rồi chạy lại, kết thúc giống chạy một mạch
- [x] `TestInstall_OnlyLoopback`: Kafka, ClickHouse, PostgreSQL chỉ nghe ở 127.0.0.1
- [x] Không bí mật nào nằm trong log, trong dòng lệnh của tiến trình hay trong tệp Compose đọc được bởi người khác
- [x] Không còn mật khẩu nào phải tự gõ vào tệp

## Comments

Ngày 30/12/2026. Ba ô đầu có test (`TestInstall_Rerun`, `TestInstall_OnlyLoopback`, `TestInstall_NoSecretLeaks_T05`, `TestInstall_ComposeEnvironment`) và ô cuối đã chạy thật.

Đã chạy thật trên một dự án, dải mạng, cổng và thư mục tạm riêng (LLD 11b mục 3.13): ba kho khoẻ, bảng và topic tạo xong, chạy lại hai lần không đổi tệp nào và không tạo lại container, `docker inspect` không thấy bí mật, chỉ có cổng ở 127.0.0.1.

Ticket này chưa bật `siem-go`: lệnh thoát 1 và nói phần còn lại chưa dựng (ticket 04).

Chưa thử thật:

- Giết tiến trình giữa chừng: mới giả lập (test huỷ `ctx` ở từng bước ghi tệp và từng lệnh `compose`).
- `-name`, `-ip` trên một mạng thật.
- Máy trống.
- Soát log của ba container trong lần chạy thật (đã soát đầu ra của bộ cài bằng test, và `docker inspect` bằng tay).

Ngoài phạm vi ticket, cần ddevtk xem: bản cài này chưa có lịch sao lưu (TD-76).
