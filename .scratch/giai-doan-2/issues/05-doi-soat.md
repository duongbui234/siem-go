# 05: Đối soát: thiếu bao nhiêu, ở đâu

**Status:** done
**Loại:** feat
**Khu vực:** reconcile, platform, storage, siemctl
**Thiết kế:** mục 3.1, 3.3, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/05-tap-hop-va-dai.md`, hợp các dải chồng nhau bằng `slices.SortFunc`, interface khai ở phía người dùng

**What to build:** Xoá tay một khối trong kho thì trong một lượt `siemctl reconcile status` nói thiếu bao nhiêu và ở dải nào. Chưa tự bù.

**Blocked by:** 01 (Dọn `kafkax`: `Record`, một chỗ hỏi offset); 04 (Việc nền đầu tiên: canh hạn giữ log mỗi ngày)

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|Count|Missing' ./internal/...`

- [x] Migration `00006_doi_soat`; `siem_app` chèn được nhưng không sửa được `reconcile_excused`
- [x] `Bounds` có thêm offset đầu tiên từ một giờ cho trước
- [x] `TestCount_OverlapDoesNotHideLoss`: năm dòng có lý do, một dòng trong đó lại có trong kho, thêm một dòng thiếu thật: vẫn ra thiếu 1
- [x] `TestReconcile_BlindCounter`: kho trả số sai thì mốc không tiến
- [x] Mốc không lùi; partition mà nhóm chưa chốt gì thì bỏ qua; topic tạo lại là dòng trạng thái mới
- [x] Quá 300 triệu offset: phần mới được kiểm trước, phần cũ quay vòng (trần nhỏ đi trong bài thử)
- [x] Topic sai cấu hình thì `jobs` thoát; Kafka chết thì luật vẫn chạy
- [x] `siem_reconcile_missing_offsets`

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD: đếm bằng một câu `ASOF JOIN` nhận danh sách dải thay cho `CountOutside` và tập bit; phép tính trên dải thành gói `platform/offsets`; số đo đọc lại từ `job_state` nên bản không giữ quyền cũng có, và là `NaN` trước lượt đầu. Đã thử trên lab: gửi 5.995 dòng, xoá một khối 66 dòng, lượt sau báo đúng `partition 8 [862, 928)`. 66 dòng đó để nguyên cho ticket 06 bù.
