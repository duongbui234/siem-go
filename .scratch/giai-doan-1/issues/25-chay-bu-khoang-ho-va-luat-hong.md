# 25: Chạy bù, khoảng hở, luật hỏng và lùi sau khi sập

**Status:** done
**Loại:** feature
**Khu vực:** detect
**Thiết kế:** mục 3.8, 3.9, 5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/25-recover-va-lui-dan.md`, `recover` ở đúng một chỗ, lùi dần, phân biệt lỗi thử lại được và không

**What to build:** Ngừng lâu thì chạy bù và chỗ không xét được hiện thành khoảng hở. Một luật làm sập `jobs`, quá hạn hay quá to không làm luật khác dừng. Đây là bài thoát số 9. Cần ADR-0041 được duyệt.

**Blocked by:** 24

**Kiểm nhanh:** `go test -race -tags integration -run 'Rule_' ./internal/detect/...`

- [x] `TestRule_Down80h_INV06`: 8 giờ đầu thành khoảng hở `catch_up_limit`, phần còn lại bù từng khúc 1 giờ, cửa sổ hiện tại có ngay
- [x] Bảng ở mục 3.9: `limit`, `too_many_groups`, `too_many_results` (`TestRule_TooManyResults_T43`), `too_old`
- [x] Quá hạn hay quá bộ nhớ 3 lần liền: ngắt, metric, `rule status`; tăng `version` thì chạy lại (`TestRule_RepeatedFailureIsVisible_Nano9`)
- [x] `TestRule_CrashBackoff_Nano14_T16`, `TestRule_InnocentNotDelayed` (ADR-0041)
- [x] Luật hỏng cạnh luật tốt: luật tốt vẫn ra cảnh báo đúng hạn (`_T16`, NFR-17)
- [x] Panic được log bằng kiểu và stack, không kèm giá trị

## Comments

Xong ngày 25/12/2026. Chạy bù 72 giờ trên lab mất khoảng 1,9 giây; khoảng hở `catch_up_limit` đúng 8 giờ. Đường `limit` (quá trần số dòng) mới thử bằng kho giả, chưa bằng một cửa sổ hơn 1.000.000 dòng thật; việc dịch lỗi của ClickHouse ra `LimitError` đã thử với máy chủ thật cho trần dòng đọc, bộ nhớ (ticket 17) và quá giờ (ticket này); mã 396 chỉ mới có trong bảng dịch.
