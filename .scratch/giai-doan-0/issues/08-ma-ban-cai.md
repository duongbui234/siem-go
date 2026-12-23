# 08: Mỗi bản cài có một mã

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, platform, alertcase
**Thiết kế:** mục 3.2, 3.3, 4.2 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/08-cau-hinh-va-ham-quyet-dinh.md`, Thẻ struct, `errors.Join`, hàm quyết định thuần

**What to build:** `siemctl migrate up` ghi hoặc sinh mã bản cài và in dòng phải chép. Cấu hình lệch với database thì chương trình không chạy và nói rõ lệch ở đâu. `alertcase` chuyển sang schema `siem`.

**Blocked by:** 04

**Kiểm nhanh:** `go test -race -tags integration ./internal/siemctl/... ./internal/platform/... ./internal/alertcase/...`

- [x] `TestResolveInstall`: mọi hàng của bảng ở mục 3.3; `TestStartup_InstallID`: ba ca trên database thật
- [x] Kho trống mà bản cài đã có mã thì lỗi; thêm `-new-store` thì qua
- [x] Thiếu mã, kiểu cài hay tải thiết kế thì báo mọi chỗ thiếu trong một lần, mã thoát 2
- [x] Kiểu cài khác với database thì từ chối chạy
- [x] `siem-go` và `siemctl` đọc cùng một mục cấu hình; cấu hình mẫu của lab và CI ghi sẵn mã
- [x] `TestAppRole_CannotChangeSchema_T12`: role ứng dụng không tạo được bảng, không sửa được kiểu cài

## Comments

Cấu hình mẫu là `deploy/lab/siem.yaml` (lab) và biến `SIEM_INSTALL_*` trong `internal/e2e` (CI chạy test integration, không chạy `siemctl` từ tệp).

Thêm ngoài LLD (đã ghi vào mục 3.3): `siemctl migrate up` giữ khoá advisory của PostgreSQL quanh việc đọc và ghi mã.

Bảng `install` của ClickHouse ở migration `0003_install`, còn là `MergeTree`; ticket 10 đổi sang `ReplicatedMergeTree`.

PostgreSQL của lab đã dựng trước ticket này còn hai schema `alertcase`, `detection` không ai dùng; `make lab-down` rồi dựng lại là sạch.
