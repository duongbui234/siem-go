# 11: Kiểu một máy

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops
**Thiết kế:** mục 3.8 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/11-image-tinh.md`, binary tĩnh (`CGO_ENABLED=0`), `-trimpath`, mã commit trong `debug.ReadBuildInfo`

**What to build:** Hai lệnh là có một siem-go chạy bằng Compose trên một máy, cạnh lab mà không đụng cổng nào.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `scripts/single-check.sh`

- [ ] `scripts/single-check.sh`: dựng, tạo nguồn, gửi, tìm thấy, `down`, `up`, vẫn còn; dọn sạch khi xong
- [ ] Chạy lại bước cài đặt không ghi đè; tệp bí mật là 0600; bí mật không có trong `docker inspect`
- [ ] Kafka fsync mọi topic, kể cả topic nội bộ; Guard kiểm `flush.messages=1` ở hai topic chính
- [ ] Image chạy bằng uid 65532; `docker compose config` trong `make check`; image vào phần quét lỗ hổng
- [ ] Cổng khớp `plan.md` mục 7

## Comments
