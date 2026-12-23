# 20: `siemctl migrate up` tạo topic theo tải đã khai

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, platform, lab, ci
**Thiết kế:** mục 3.5 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/20-bang-du-lieu-thay-script.md`, Struct và slice làm bảng cấu hình, đơn vị trong kiểu

**What to build:** Người vận hành khai tải và độ dài log; lệnh cài tạo năm topic giữ đủ 72 giờ ở tải đó và in ra lời hứa kèm hai con số. Không script shell nào còn tạo topic.

**Blocked by:** 05, 08

**Kiểm nhanh:** `go test -race -tags integration ./internal/siemctl/... ./internal/platform/kafkax/...`; đo lại thời gian dựng lab trên CI

- [x] `TestRetentionBytes`: bốn hàng của bảng dung lượng; thiếu một trong hai số thì lỗi
- [x] `TestMigrate_NeverShrinksTopic_INV01`: không tự giảm thời gian giữ, không tự đổi số partition; in số đang có và số tính ra
- [x] Hai topic chính 12 partition, giữ 72 giờ; topic lỗi và topic cảnh báo có trần riêng
- [x] Lab và CI tạo topic bằng `siemctl`. Script cũ bị xoá; thời gian dựng lab trên CI trước và sau ghi vào Comments
- [x] TD-18, TD-21 đổi thành đã trả

## Comments

Làm ngày 24/12/2026.

- Bước "Dựng lab" trên CI: trước khi đổi, bốn lần chạy xanh liên tiếp mất 67, 77, 74, 77 giây; sau khi đổi (commit `c0940c1`) mất 72 giây. Việc chạy `siemctl` thay script không làm CI chậm đi thấy được.
- Lab đang chạy từ trước còn topic 48 partition, `siemctl` từ chối chúng và không sửa gì. Muốn dùng tiếp thì `make lab-down && make lab-up`, mất dữ liệu của lab.
