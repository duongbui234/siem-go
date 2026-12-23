# 11: `event-sink` không chạy khi nhầm kho hay thiếu fsync

**Status:** done
**Loại:** feat
**Khu vực:** sink
**Thiết kế:** mục 3.3, 3.9, 6 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/11-vong-thu-lai.md`, `select` với `ctx.Done()`, `time.Timer`, giãn cách tăng dần

**What to build:** Nối nhầm kho, gắn nhầm ổ trống hay bảng thiếu fsync thì `event-sink` thoát trước khi đọc bản ghi nào. Keeper nhúng hỏng thì có runbook đã thử để đưa kho về ghi được.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/...`

- [x] `TestStartup_WrongClickHouseVolume` và `TestStartup_TableWithoutFsync_INV01`: lỗi nêu thứ đang có và thứ cần
- [x] Kho chưa trả lời thì chờ và hỏi lại, không thoát
- [x] `TestSink_KeeperLostThenRestored_INV11`: chạy đúng các bước của runbook, không mất dòng nào, số `event_id` khác nhau đúng
- [x] Runbook có lệnh chép dán được và kết quả mong đợi của từng bước

## Comments

- Câu kiểm thêm một điều ngoài ticket: bảng sự kiện phải là `Replicated`, vì bảng thường bỏ qua token khối ghi.
- Vòng chờ kho test bằng đồng hồ giả (`TestCheckStore_BacksOffAndStops`, `TestCheckStore_PermanentErrorExits`).
- Đã thử trên lab: khôi phục theo runbook thì ClickHouse **quên hết token khối ghi**. Khối đang dở lúc sự cố có thể thành dòng trùng; runbook và LLD 02 mục 6 ghi điều này.
- Runbook ghi `events.norm` giữ 24 giờ, đúng với lab hôm nay. Ticket 20 nâng lên 72 giờ thì sửa runbook.
