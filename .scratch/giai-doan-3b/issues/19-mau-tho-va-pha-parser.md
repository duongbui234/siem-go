# 19: Mẫu của luật là dòng log thô, và CI cố ý phá parser

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** content, loggen
**Thiết kế:** mục 3B.9 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/19-bai-thu-cua-bai-thu.md`, cố ý làm hỏng để biết bài thử có kiểm gì không

**What to build:** Mẫu đi qua parser thật rồi mới khớp luật; một bước CI bỏ lần lượt từng trường luật cần và đòi bài thử đỏ theo. `make rules-check`.

**Blocked by:** 11, 13, 17

**Kiểm nhanh:** `make rules-check` in bảng luật và số mẫu

- [ ] `TestRules_RawSamples_F21`: mỗi luật ít nhất hai mẫu khớp và hai mẫu không khớp, một mẫu gần giống
- [ ] `TestRules_BrokenParserMustFail`
- [ ] CI chạy `make rules-check`
