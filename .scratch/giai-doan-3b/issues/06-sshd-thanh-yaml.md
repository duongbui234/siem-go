# 06: `sshd` chuyển sang tệp YAML và không chậm quá 10%

**Status:** ready-for-agent
**Loại:** refactor
**Khu vực:** normalize
**Thiết kế:** mục 3B.1, F-05 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/06-do-de-doi.md`, `benchstat` và `sync.Pool`: đo trước khi gộp

**What to build:** Parser `sshd` đi kèm nằm trong binary dạng YAML; `internal/normalize/parsers/sshd` bị xoá. `Input` giữ dòng gốc bằng `logging.RawLine` (TD-34).

**Blocked by:** 05

**Kiểm nhanh:** `go test -bench Parser ./internal/normalize/...` in hai số cạnh nhau

- [ ] `TestDecl_SshdGolden`: 23 dòng cũ ra đúng từng byte như `sshd.golden.json`
- [ ] Benchmark `Process` cả dòng, 10 lần: không chậm quá 10%; không đạt thì ghi số và hỏi trước khi nới F-05
- [ ] `FuzzDeclRun_T09`: dòng bất kỳ không panic, không quá trần
- [ ] Không lệnh log hay `fmt` nào đưa được cả dòng ra ngoài (TD-34 đã trả)
