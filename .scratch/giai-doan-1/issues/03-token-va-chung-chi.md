# 03: `siemctl token` và `source cert`: tạo, xem, thu hồi

**Status:** done
**Loại:** feat
**Khu vực:** source, siemctl
**Thiết kế:** mục 3.2 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/03-ngau-nhien-va-bam.md`, `crypto/rand`, `crypto/sha256`, mảng `[32]byte` so với slice, stdout và stderr

**What to build:** Cấp một token cho nguồn, thấy nó đúng một lần, xem danh sách bằng mã 12 ký tự, và thu hồi. Chứng chỉ client của syslog dùng cùng bảng, cùng cách.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/source/... ./internal/siemctl/...`

- [x] `TestTokenCreate_OnlyHashStored_T05`: quét cả database, không thấy token
- [x] `TestTokenRevoke_AmbiguousID`: trùng 12 ký tự đầu thì lỗi, in hai mã đầy đủ, nhận mã dài hơn
- [x] `TestStore_ConcurrentEditsBumpVersion`: hai lệnh cùng lúc không mất số phiên bản nào
- [x] Token chỉ ra stdout; mã token và lời nhắc "dùng được trong 10 giây" ra stderr
- [x] PostgreSQL chết trước `COMMIT`: mã 1, không in token. Mất kết nối lúc `COMMIT`: in token kèm cảnh báo, mã 1
- [x] `source cert add` từ chối tệp có khoá riêng
- [x] Cập nhật T-05 trong `mo-hinh-de-doa.md`

## Comments

24/12/2026, xong. `testkit.Proxy` thêm `CutAt` để cắt đường đúng lúc client gửi một câu lệnh, cho hai ca PostgreSQL chết. Lời hứa "dùng được trong 10 giây" chỉ đúng khi ticket 04 tới 06 nối bản chụp vào cửa nhận.
