# 60: Bản sao kiểm toán rời khỏi máy

**Status:** done
**Loại:** feat
**Khu vực:** audit, app, siemctl, monitor
**Thiết kế:** mục 3A.3 (ra ngoài) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-07, G3A-11, bài thoát 5. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.13
**Bài học:** `docs/bai-hoc/giai-doan-3a/60-moc-va-chuoi.md`, đọc theo mốc trên một bảng chỉ thêm; so một chuỗi với bản sao của nó

**What to build:** Kẻ chiếm được PostgreSQL và tính lại cả chuỗi băm vẫn bị lộ, vì bản sao đã nằm ngoài máy. Người dò mật khẩu của chính siem-go cũng ra cảnh báo.

**Blocked by:** 29 (tín hiệu); 46 (LLD 10); **ddevtk duyệt [ADR-0049](../../../docs/adr/0049-ma-su-kien-kiem-toan-gom-bam-cua-dong.md)** (công thức `event_id`)

**Kiểm nhanh:** `siemctl audit verify`: "chuỗi liền; bản sao ngoài khớp tới dòng …, … dòng đang chờ xuất"

- [x] `TestAudit_TamperedRow_T07` phần hai: superuser tính lại cả chuỗi, `verify` vẫn đỏ nhờ bản sao và in đúng `seq`. Cùng ticket 02 là bài thoát 5
- [x] `TestAudit_ExportKilled_INV11`: giết `jobs` giữa lúc ghi Kafka và dời mốc; bản sao không có dòng nào đếm hai lần
      (bài không giết tiến trình: nó huỷ context đúng lúc đó; bản sao có 6 dòng vật lý, 3 mã sự kiện)
- [x] Khôi phục từ bản sao lưu rồi `siemctl audit restored` thì `verify` nói đúng là đã khôi phục; lời khai vào nhật ký, bản sao và các kênh. Không khai thì vẫn đỏ (`TestAudit_VerifyAfterRestore`, T-66)
- [x] Đăng nhập là lớp OCSF 3002; luật đi kèm `do-mat-khau-siem-go` (5 lần trong 15 phút) kêu khi dò mật khẩu của chính siem-go
- [x] Nguồn `audit` và cảnh báo mang nguồn đó chỉ người có `audit.read` thấy
- [x] Kafka chết: mốc đứng yên, trang sức khoẻ ghi "bản sao trễ". Chuỗi gãy: báo động, việc xuất dừng ở dòng gãy
- [x] Trang sức khoẻ nói "bản sao đang ở cùng máy" khi kho đối tượng là chính máy này; tài liệu nói khoảng 2 giờ chưa rời máy

## Kết quả (29/12/2026)

ADR-0049 được duyệt trước khi làm. Trên lab: `TestAudit_VerifyAfterRestore` và `TestRule_GuessingSiemGoPasswords` đi hết đường thật (PostgreSQL, `jobs`, Kafka, `event-sink`, ClickHouse, `siemctl`); ba kịch bản diễn tập `kiem-toan-*` ra tin với **máy nhận giả**, chưa có thư thật.

Khác bản LLD đầu, đã sửa LLD 10 mục 3.13: lời khai ghi đầu từng nhánh đã mất kèm băm, không chỉ "sau dòng N"; chỉ luật nêu đích danh `source_id=audit` mới đọc nguồn đó, kể cả lúc thử luật (T-68); gói `audit` chỉ làm một bước chép, `app` bọc thành việc nền.

Còn lại: tới khi tệp lên kho (khoảng 2 giờ) kẻ có root sửa được cả PostgreSQL lẫn ClickHouse mà `verify` không thấy; trang sức khoẻ chỉ nhận ra kho nằm ở đúng máy này (TD-71); chưa khôi phục PostgreSQL thật từ bản sao lưu, bài lùi bảng bằng SQL.
