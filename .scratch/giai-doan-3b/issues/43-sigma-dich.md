# 43: Dịch một luật Sigma sang ngôn ngữ của siem-go

**Status:** done
**Loại:** feat
**Khu vực:** sigma
**Thiết kế:** mục 3B.7 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/43-kieu-tong-cho-cay.md`, interface đóng và `switch` theo kiểu

**What to build:** `internal/sigma` đọc luật, dịch các phép ở bảng của 3B.7; chỗ không dịch được trả lý do.

**Blocked by:** 38

**Kiểm nhanh:** `go test ./internal/sigma/`

- [x] `TestSigma_Modifiers`: mỗi phép một ca khớp và một ca không
- [x] `FuzzSigmaParse`
- [x] Trường ngoài danh sách của parser thì không dịch, ghi lý do

## Comments

**30/12/2026, làm xong.** Thiết kế chi tiết ở [LLD 13](../../../docs/thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.3, đã sửa trong cùng commit cho khớp mã.

`query.hostname` và mục `dns` đã vào (ADR-0057 được chấp nhận trong lúc làm). Hệ quả cho người dùng: trang sự kiện hiện `query.hostname` thay cho nhãn `dns_query`, và nó tìm được.

**Đo trên SigmaHQ r2026-07-01** (zip khớp SHA-256 đã ghim), bằng một bộ đo tạm không commit; ticket 44 làm `content report` và `sigma-verify` chạy lại được:

- 3.749 tệp, dịch được 2.832; trên các loại log có trong bảng là 2.832/2.929 (96,7%). Một tệp không đọc được (xem "Cho ticket 44").
- `process_creation` của Windows 1.399/1.414; `dns` 10/11; `webserver` 35/83, phần lớn vướng `cs-method` và user agent (TD-78).
- 197 bộ mẫu thật (233 sự kiện; đo trước khi thêm mục `dns`): 196 bộ thuộc luật đã dịch, cả 196 có kêu; 163 đúng số lần `match_count`, 29 bộ `info.yml` không ghi số, 4 bộ khớp nhiều hơn và đã soi tay: sự kiện thừa thoả đúng điều kiện viết trong luật. Sự kiện JSON được dựng lại thành XML bằng bộ đo, không phải XML gốc của máy.

**Giới hạn:**

- Trường `Reference` và khoá `reference` (ADR-0058) là việc của ticket 44, theo bảng chia việc của LLD 13.
- Chưa có `linux/auditd` (cần parser của ticket 41), nên chưa có lý do `never_one_record`; `query.Plan.CanMatch` đã có mà chưa nơi nào gọi.
- Luật của kênh Windows "qua thẳng" chưa được kiểm tên trường bằng máy: tên sai thì vẫn dịch và không bao giờ kêu. Đã gặp ở Defender (tên có dấu cách); hai tên `New Value`, `Old Value` lấy theo trí nhớ, chưa có mẫu.
- Tên kênh của các `service:` lấy theo `tests/thor.yml` của SigmaHQ, chưa thử trên máy Windows thật (TD-79).
- `category: dns` chỉ có sự kiện Sysmon 22 cho tới khi có parser của máy chủ DNS (ticket 41).

**Cho ticket 44:** bản ghim có `rules/windows/driver_load/driver_load_win_vuln_drivers.yml` cỡ 295.078 byte, quá trần 64 KiB một mục của LLD 13 mục 5. Làm đúng LLD thì `sigma.Load` lỗi và kho trống; cần quyết bỏ riêng mục đó hay nâng trần.
