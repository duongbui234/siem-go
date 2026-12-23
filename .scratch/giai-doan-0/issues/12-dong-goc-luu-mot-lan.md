# 12: Dòng gốc lưu một lần, đọc lại nguyên vẹn

**Status:** done
**Loại:** feat
**Khu vực:** normalize, storage
**Thiết kế:** mục 3.8, 3.10 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/12-json-va-netip.md`, `json.RawMessage`, `utf8`, `netip.Addr`

**What to build:** Dòng log gốc không còn nằm hai lần trong Kafka và trong kho. Đọc lại vẫn ra sự kiện OCSF đầy đủ, địa chỉ IP hiện đúng dạng quen thuộc.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/storage/...`

- [x] `TestStorage_RawRoundTrip`: dòng có NUL và byte không phải UTF-8 đọc lại đúng từng byte
- [x] Phần OCSF ghi xuống không chứa dòng gốc và phần chưa hiểu; ghép lại lúc đọc thì đủ
- [x] `TestStorage_IPMissingVsMapped`: không có thì trống, IPv4 hiện dạng IPv4
- [x] Số byte mỗi dòng trong kho trước và sau, ghi vào Comments

## Comments

Đo 100.000 dòng sshd mẫu (dòng gốc trung bình 113 B), một lô 20.000, sau `OPTIMIZE FINAL`:

| Đo | Trước | Sau |
|---|---|---|
| Giá trị một bản ghi `events.norm` | 1131 B | 969 B |
| Một dòng trong kho, `bytes_on_disk` | 160 B | 136,5 B |
| Một dòng trong kho, chưa nén | 1043,9 B | 882,1 B |
| Cột `ocsf_json`, sau nén / chưa nén | 70,6 / 777,5 B | 47,1 / 615,7 B |
| Cột `raw_data`, sau nén / chưa nén | 23,9 / 121,8 B | không đổi |

- Lúc làm thấy một lỗi có sẵn và sửa ở commit riêng: byte không phải UTF-8 trong tên đăng nhập hay tên máy làm `normalizer` dừng mãi (T-40).
