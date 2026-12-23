# 11: `event-sink` không chạy khi nhầm kho hay thiếu fsync

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** sink
**Thiết kế:** mục 3.3, 3.9, 6 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/11-vong-thu-lai.md`, `select` với `ctx.Done()`, `time.Timer`, giãn cách tăng dần

**What to build:** Nối nhầm kho, gắn nhầm ổ trống hay bảng thiếu fsync thì `event-sink` thoát trước khi đọc bản ghi nào. Keeper nhúng hỏng thì có runbook đã thử để đưa kho về ghi được.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/...`

- [ ] `TestStartup_WrongClickHouseVolume` và `TestStartup_TableWithoutFsync_INV01`: lỗi nêu thứ đang có và thứ cần
- [ ] Kho chưa trả lời thì chờ và hỏi lại, không thoát
- [ ] `TestSink_KeeperLostThenRestored_INV11`: chạy đúng các bước của runbook, không mất dòng nào, số `event_id` khác nhau đúng
- [ ] Runbook có lệnh chép dán được và kết quả mong đợi của từng bước

## Comments
