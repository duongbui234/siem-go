# 22: Tệp luật và `siemctl rule validate`

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** detect, siemctl
**Thiết kế:** mục 3.7, 3.11 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/22-yaml-nghiem-ngat.md`, giải mã YAML nghiêm ngặt, lỗi gom nhiều chỗ

**What to build:** Một luật là một tệp YAML, đọc nghiêm ngặt. `siemctl rule validate content/rules` nói tệp nào, khoá nào sai, không cần kho nào đang chạy.

**Blocked by:** 15

**Kiểm nhanh:** `go test -race ./internal/detect/... && make build && bin/siemctl rule validate content/rules`

- [ ] `content/rules/do-mat-khau.yaml`
- [ ] `TestRuleFile_UnknownKey`, `TestRuleFile_Unsupported` (`cooldown`, `mode: draft`…), mỗi khoá một ca sai
- [ ] `TestRuleFile_LessThanRejected`: `where` trên cột đếm chỉ `>`, `>=`, không dưới `NOT`
- [ ] `entity` khớp `by` của `stats`; `id` trùng, thư mục rỗng, quá 200 tệp hay 64 KiB: lỗi
- [ ] Fuzz hàm đọc tệp; bảng gói và `depguard` cho `detect`

## Comments
