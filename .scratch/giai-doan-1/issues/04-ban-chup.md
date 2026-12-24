# 04: Bản chụp: vòng làm mới, phép kiểm, tệp trên đĩa; `source confirm`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** snapshot, source, siemctl, platform
**Thiết kế:** mục 3.3 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/04-con-tro-nguyen-tu-va-generics.md`, `atomic.Pointer`, generics một tham số kiểu, `time.Ticker` với `select`, `testing/synctest`

**What to build:** Gói `snapshot` giữ cả bảng nguồn trong bộ nhớ, làm mới mỗi 5 giây, từ chối bảng rỗng hay mất quá nửa, và khởi động được từ đĩa khi PostgreSQL chết. Chưa nối vào target nào.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/snapshot/... ./internal/source/...`

- [ ] `TestSnapshot_StartWithPostgresDown_INV15`
- [ ] `TestSnapshot_EmptyTable_T33`, `TestSnapshot_ShrinkNeedsConfirm_T33`; bảng rỗng không được nhận kể cả khi đã xác nhận
- [ ] `TestSnapshot_RevokeLastToken_INV09`: dòng đã thu hồi vẫn được đếm
- [ ] `TestSnapshot_VersionGoesBack`, `TestSnapshot_FullReadEvery60s`
- [ ] `TestSnapshot_CorruptFile_T33`, `TestSnapshot_OtherInstall`, `FuzzSnapshotFile`; tệp quyền 0600, chỉ có mã băm
- [ ] Bản bị từ chối không làm mới tuổi của bản đang giữ
- [ ] `TestSnapshot_ReleasesConnection_Nano19`: pool một kết nối rảnh giữa hai lượt
- [ ] Luật `depguard`: `snapshot` không import `pgx`. Bảng gói và sơ đồ ở `kien-truc.md` khớp mã; cập nhật T-33

## Comments
