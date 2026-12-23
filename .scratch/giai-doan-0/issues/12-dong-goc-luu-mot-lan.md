# 12: Dòng gốc lưu một lần, đọc lại nguyên vẹn

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, storage
**Thiết kế:** mục 3.8, 3.10 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/12-json-va-netip.md`, `json.RawMessage`, `utf8`, `netip.Addr`

**What to build:** Dòng log gốc không còn nằm hai lần trong Kafka và trong kho. Đọc lại vẫn ra sự kiện OCSF đầy đủ, địa chỉ IP hiện đúng dạng quen thuộc.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/storage/...`

- [ ] `TestStorage_RawRoundTrip`: dòng có NUL và byte không phải UTF-8 đọc lại đúng từng byte
- [ ] Phần OCSF ghi xuống không chứa dòng gốc và phần chưa hiểu; ghép lại lúc đọc thì đủ
- [ ] `TestStorage_IPMissingVsMapped`: không có thì trống, IPv4 hiện dạng IPv4
- [ ] Số byte mỗi dòng trong kho trước và sau, ghi vào Comments

## Comments
