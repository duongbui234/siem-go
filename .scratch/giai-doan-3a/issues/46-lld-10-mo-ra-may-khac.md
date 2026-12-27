# 46: LLD 10 và phép thử của đợt 4

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** docs, auth, ingest, platform
**Thiết kế:** mục 3A.2, 3A.3 (ra ngoài), 3A.6 (TLS), 3A.7, 8 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** LLD 10 đủ để viết ticket 47 tới 60 mà không phải đoán, và biết chắc bên ngoài cư xử thế nào: Dex, bốn collector, nhân Linux.

**Blocked by:** 44 (kênh và tin đã gửi)

**Kiểm nhanh:** `make docs-check`, rồi đọc mục "đã đo" của LLD 10

- [ ] Phép thử 5, phần Dex: có trả `amr` và nhóm không; khoá người rồi thì refresh token có bị từ chối không. Phần Keycloak ở ticket 62
- [ ] Phép thử 6: bốn collector gặp 503, 413, và phản hồi HEC không có `ackId`, trên máy chủ giả. Bên nào bỏ lô khi gặp 503 thì không khuyên dùng hoặc đổi mẫu
- [ ] Phép thử 8: UDP mất bao nhiêu gói ở 1.000 và 3.000 gói mỗi giây; trên 0,1% ở 1.000 thì tăng bộ đệm của nhân
- [ ] DDL của OIDC, mã hai lớp, tài khoản khẩn cấp, địa chỉ nguồn chạy hai lần liền trên PostgreSQL 18.7
- [ ] Chốt chỗ kế hoạch để ngỏ: `audit verify` phân biệt "đã khôi phục từ bản sao lưu" với "bị sửa" ra sao; đổi cookie sang `__Host-` thì mọi người đăng nhập lại lúc nào; bản cài cũ thay CA thế nào mà Vector không ngừng gửi
- [ ] `buf breaking` xanh với kênh và trường mới của `ingest.proto`
- [ ] Mối đe doạ mới vào `docs/mo-hinh-de-doa.md`; ticket 47 tới 61 sửa cho khớp LLD
