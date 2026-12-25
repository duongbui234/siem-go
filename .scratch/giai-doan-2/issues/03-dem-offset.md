# 03: Đếm offset, tìm chỗ thiếu, giữ mốc; `siemctl reconcile status`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** reconcile, platform, storage, siemctl
**Thiết kế:** mục 3.1, 3.3, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/03-tap-hop-va-dai.md`, hợp các dải chồng nhau bằng `slices.SortFunc`, interface khai ở phía người dùng

**What to build:** Xoá tay một khối trong kho thì trong một lượt `reconcile status` nói thiếu bao nhiêu và ở dải nào. Chưa tự bù.

**Blocked by:** 01, 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/reconcile/... ./internal/storage/... ./internal/platform/kafkax/...`

- [ ] Migration `00006_doi_soat`; `siem_app` chèn được nhưng không sửa được `reconcile_excused`
- [ ] `Inspector`: `Bounds`, `Committed`
- [ ] `TestCount_OverlapDoesNotHideLoss`: năm dòng có lý do, một dòng trong đó lại có trong kho, thêm một dòng thiếu thật: vẫn ra thiếu 1
- [ ] `TestReconcile_BlindCounter`: kho trả số sai thì mốc không tiến
- [ ] Mốc không lùi; partition mà nhóm chưa chốt gì thì bỏ qua; topic tạo lại là dòng trạng thái mới
- [ ] Quá 300 triệu offset: phần mới được kiểm trước, phần cũ quay vòng qua `sweep_to` (trần nhỏ đi trong bài thử)
- [ ] `siem_reconcile_missing_offsets`; `reconcile status`

## Comments
