# 26: Nhớ hàng đợi qua lần khởi động lại

**Status:** done
**Loại:** fix
**Khu vực:** kafkax, app
**Thiết kế:** mục 3.6 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/26-tep-cua-chinh-minh.md`

**What to build:** Trả TD-38 (ddevtk chọn làm ngay, 26/12/2026). `ingest` hay `normalizer` bật lại giữa lúc hàng đợi đang ứ thì nói đúng mức đầy ngay từ lần đo đầu tiên, và dừng nhận đúng lúc, thay vì tưởng còn chỗ trong khi Kafka xoá phần chưa đọc.

**Blocked by:** 09 (Đo hàng đợi); 10 (Ngừng nhận)

**Kiểm nhanh:** `go test -race -tags integration -run 'TestFill_Remembers' ./internal/platform/kafkax`

- [x] `TestFill_RestartMidBacklog_INV01`: tắt êm, chết đột ngột, tắt qua đêm, người khác ghi trong lúc tắt; dòng đối chứng không có trí nhớ thì mất log
- [x] `TestFill_RandomRestarts_INV01`: 40 lịch sử ngẫu nhiên, con số không bao giờ thấp hơn sự thật
- [x] `TestFill_RemembersAcrossRestart_INV01` trên Kafka thật
- [x] Tệp vắng, hỏng, của topic khác: chạy như bản cài mới, không dừng phép đo
- [x] TD-38 đóng

## Comments

**26/12/2026, Claude:** xong. Trên Kafka thật, phần chưa đọc là 50% trần: bật lại không có trí nhớ thì phép đo nói 0,1%, có thì nói 54,5%, và người ghi dừng quanh 90%. Bản mô phỏng: không có trí nhớ thì một đợt lũ ngay sau khi bật lại làm mất phần chưa đọc; có trí nhớ thì dừng ở đúng 90%, như chưa từng khởi động lại.

- Bài đầu tiên không bắt được một chỗ phá: bỏ phần "cộng trả thứ Kafka đã xoá trong lúc tắt" mà mọi bài vẫn xanh. Đã thêm ca: người khác ghi bản ghi nặng gấp mười, và Kafka xoá một đoạn, trong lúc tiến trình này tắt.
- Đối chứng cũng phải sửa: nếu còn đo tiếp mỗi 10 giây thì con số tự về đúng dần. Chỗ mất thật là lũ dồn trước lần đo thứ hai.
- Tệp nằm ở `state_dir`, tên `queue-<topic>.json`, mỗi phút ghi một lần và một lần lúc tắt êm. Chỉ có số.
