# 03: CI nhanh hơn, và bấm một lần thì chạy 20 lần

**Status:** done
**Loại:** ops
**Khu vực:** ci
**Thiết kế:** mục 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** không có, vì ticket này chỉ có cấu hình

**What to build:** Bấm chạy CI bằng tay với số lần lặp thì cả 20 lần test tích hợp chạy song song trong một lượt. Lượt CI bình thường ngắn lại, và mỗi commit có kết quả riêng.

**Blocked by:** 01, 02

**Kiểm nhanh:** `make check`, rồi một lượt CI chạy tay

- [x] CI chạy tay nhận số lần lặp từ 1 đến 20; một lần hỏng không huỷ các lần khác
- [x] Chạy với 20: cả 20 xanh ở lần đầu. Đường dẫn lượt chạy ghi vào Comments
- [x] Push liên tiếp hai commit thì cả hai đều có kết quả; hôm nay commit sau huỷ lượt của commit trước
- [x] Commit chỉ sửa tài liệu thì không chạy test tích hợp; vẫn chạy đủ `make check`
- [x] Job tích hợp chỉ dựng Kafka, ClickHouse, PostgreSQL; `make lab-up` trên máy dev vẫn dựng đủ
- [x] Tạo và kiểm topic của lab chạy song song thay vì lần lượt
- [x] `make check` chạy các bước độc lập song song, đầu ra không lẫn vào nhau, một bước hỏng thì cả lệnh hỏng
- [x] Thời gian từng bước trước và sau ghi vào Comments. Trước: `check` 98 giây, `integration` 241 giây, trong đó dựng lab 128 giây
- [x] Linter bỏ nhóm luật cho gói không còn trong thiết kế, thông điệp trỏ đúng ADR; comment "kho bỏ được bản trùng" trong `normalize` được sửa cho đúng

## Comments

Chạy ngày 23/12/2026 (giờ UTC), trên commit `5b9df99`.

**Lượt 20 lần:** <https://github.com/duongbui234/siem-go/actions/runs/51393793970>. 22 job (plan, check, 20 integration) xanh ở lần đầu, cả lượt 6 phút 14 giây. Mỗi job tích hợp 174 đến 220 giây, trung bình 188. Tài khoản GitHub miễn phí chạy tối đa 20 job cùng lúc, nên 2 job phải chờ.

**Hai commit liên tiếp:** `9863f6a` và `5b9df99` đẩy cách nhau vài giây, cả hai lượt đều xanh ([9863f6a](https://github.com/duongbui234/siem-go/actions/runs/51393751692), [5b9df99](https://github.com/duongbui234/siem-go/actions/runs/51393759168)). Lượt chạy tay trên cùng commit không huỷ lượt push.

**Thời gian trên CI**, lượt [8228cef](https://github.com/duongbui234/siem-go/actions/runs/51392269283) so với lượt `5b9df99`:

| Bước | Trước | Sau |
|---|---|---|
| Job `check` | 125 giây (ticket ghi 98) | 98 giây |
| Riêng `make check` | 99 giây | 67 giây |
| Job `integration` | 218 giây (ticket ghi 241) | 178 giây |
| Riêng dựng lab | 108 giây (ticket ghi 128) | 63 giây |
| Riêng `make test-integration` | 92 giây | 91 giây |

**Trên máy dev:** `make check` 21 giây khi chạy song song, khoảng 30 giây khi lần lượt. Tạo topic (`lab-topics.sh`) 8 giây. `make lab-up` trên lab đang chạy 24 giây.

**Đã thử cho hỏng:** đặt image markdownlint không tồn tại thì `make check` thoát mã 2, các bước khác vẫn chạy hết. Đặt sai số partition thì `lab-topics.sh` thoát mã 1. `ci-plan.sh` từ chối `repeat` bằng 0, 21, `abc`, `1.5`.

**Chưa thử:** "một lần hỏng không huỷ các lần khác" dựa vào `fail-fast: false` trong workflow; chưa có lượt nào có job đỏ để thấy tận mắt.
