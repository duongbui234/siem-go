# 04: Nguồn và token

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** source, siemctl
**Bài học:** `docs/bai-hoc/lat-cat-1/04-token-va-loi-sentinel.md`, "`crypto/rand`, băm, và lỗi sentinel"

**What to build:** Người vận hành khai một nguồn và phát token cho nó bằng `siemctl`; mã Go đổi token thành nguồn. Thu hồi có hiệu lực ở lần tra kế tiếp.

**Blocked by:** 03

- [ ] `source.Store` theo LLD mục 3: `Create`, `List`, `CreateToken`, `RevokeToken`, `Resolve`
- [ ] `siemctl source create|list`, `token create|revoke` theo mục 12.2; token ra stdout, mọi thứ khác ra stderr
- [ ] Tên nguồn sai dạng, `audit`, `findings`, parser lạ, múi giờ lạ: thoát mã 2, thông báo nói phải viết thế nào
- [ ] Database chỉ có băm: test quét mọi cột của `siem.source_tokens` không thấy token
- [ ] Token sai, sai dạng, đã thu hồi: cùng `ErrUnknownToken`. PostgreSQL chết: lỗi nhóm Transient, không phải `ErrUnknownToken`
- [ ] Hai token của một nguồn cùng dùng được; thu hồi một cái không ảnh hưởng cái kia
- [ ] TD-01 đổi thành "Đã trả"

## Comments
