# 22: Tệp luật và `siemctl rule validate`

**Status:** done
**Loại:** feature
**Khu vực:** detect, siemctl
**Thiết kế:** mục 3.7, 3.11 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/22-yaml-nghiem-ngat.md`, giải mã YAML nghiêm ngặt, lỗi gom nhiều chỗ

**What to build:** Một luật là một tệp YAML, đọc nghiêm ngặt. `siemctl rule validate content/rules` nói tệp nào, khoá nào sai, không cần kho nào đang chạy.

**Blocked by:** 15

**Kiểm nhanh:** `go test -race ./internal/detect/... && make build && bin/siemctl rule validate content/rules`

- [x] `content/rules/do-mat-khau.yaml`
- [x] `TestRuleFile_UnknownKey`, `TestRuleFile_Unsupported` (`cooldown`, `mode: draft`…), mỗi khoá một ca sai
- [x] `TestRuleFile_LessThanRejected`: `where` trên cột đếm chỉ `>`, `>=`, không dưới `NOT`
- [x] `entity` khớp `by` của `stats`; `id` trùng, thư mục rỗng, quá 200 tệp hay 64 KiB: lỗi
- [x] Fuzz hàm đọc tệp; bảng gói và `depguard` cho `detect`

## Comments

Xong ngày 25/12/2026. `detect.Parse`, `Load`, `LoadDir`; `siemctl rule validate`. Chặt hơn LLD ở ba chỗ (`.yml`, thư mục con, tài liệu thứ hai) và đã ghi vào LLD 04 mục 3.7. `FuzzParse` chạy 60 giây, khoảng 1,4 triệu đầu vào, không hỏng. Chưa có gì chạy luật: ticket 23, 24.
