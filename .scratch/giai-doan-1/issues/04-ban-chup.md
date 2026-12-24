# 04: Bản chụp: vòng làm mới, phép kiểm, tệp trên đĩa; `source confirm`

**Status:** done
**Loại:** feat
**Khu vực:** snapshot, source, siemctl, platform
**Thiết kế:** mục 3.3 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/04-con-tro-nguyen-tu-va-generics.md`, `atomic.Pointer`, generics một tham số kiểu, `time.Ticker` với `select`, `testing/synctest`

**What to build:** Gói `snapshot` giữ cả bảng nguồn trong bộ nhớ, làm mới mỗi 5 giây, từ chối bảng rỗng hay mất quá nửa, và khởi động được từ đĩa khi PostgreSQL chết. Chưa nối vào target nào.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/snapshot/... ./internal/source/...`

- [x] `TestSnapshot_StartWithPostgresDown_INV15`
- [x] `TestSnapshot_EmptyTable_T33`, `TestSnapshot_ShrinkNeedsConfirm_T33`; bảng rỗng không được nhận kể cả khi đã xác nhận
- [x] `TestSnapshot_RevokeLastToken_INV09`: dòng đã thu hồi vẫn được đếm
- [x] `TestSnapshot_VersionGoesBack`, `TestSnapshot_FullReadEvery60s`
- [x] `TestSnapshot_CorruptFile_T33`, `TestSnapshot_OtherInstall`, `FuzzSnapshotFile`; tệp quyền 0600, chỉ có mã băm
- [x] Bản bị từ chối không làm mới tuổi của bản đang giữ
- [x] `TestSnapshot_ReleasesConnection_Nano19`: pool một kết nối rảnh giữa hai lượt
- [x] Luật `depguard`: `snapshot` không import `pgx`. Bảng gói và sơ đồ ở `kien-truc.md` khớp mã; cập nhật T-33

## Comments

24/12/2026, xong. Bảng trong bản chụp là các `map` (nguồn theo tên, danh tính theo mã băm), nên người đọc tra thẳng, không dựng chỉ mục riêng. `snapshot.Size` mang cả trần. `depguard` cũng cấm `pgx` ở `ingest` và `normalize` (đã thử chặn được). Bản cài có nguồn mà chưa có token hay chứng chỉ nào thì chưa có bản chụp.
