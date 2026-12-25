# 08: `Dockerfile`, `deploy/single`, `setup.sh`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** ops
**Thiết kế:** mục 3.8 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/08-image-tinh.md`, binary tĩnh (`CGO_ENABLED=0`), `-trimpath`, mã commit trong `debug.ReadBuildInfo`

**What to build:** Hai lệnh là có một siem-go chạy bằng Compose trên một máy, cạnh lab mà không đụng cổng nào.

**Blocked by:** 05

**Kiểm nhanh:** `scripts/single-check.sh`

- [ ] `scripts/single-check.sh`: dựng, tạo nguồn, gửi, tìm thấy, `down`, `up`, vẫn còn; dọn sạch khi xong
- [ ] `setup.sh` chạy lần hai không ghi đè; `secrets.env` là 0600; bí mật không có trong `docker inspect`
- [ ] Kafka có `log.flush.interval.messages=1`; hai topic chính có `flush.messages=1` và Guard kiểm
- [ ] Image chạy bằng uid 65532; `docker compose config` trong `make check`; image vào phần quét lỗ hổng
- [ ] `plan.md` mục 7 có cổng của kiểu một máy

## Comments
