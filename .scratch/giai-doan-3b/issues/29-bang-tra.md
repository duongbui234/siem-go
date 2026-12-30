# 29: Bảng tra có phiên bản và lệnh `siemctl lookup`

**Status:** done
**Loại:** feat
**Khu vực:** lookup, siemctl, storage
**Thiết kế:** mục 3B.5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/29-tra-dai-dia-chi.md`, tra dải địa chỉ hẹp nhất

**What to build:** Bảng `lookups`, `lookup_versions`; khoá chính xác hoặc dải CIDR, chuẩn hoá lúc nạp; ba bảng trống có sẵn; bản chụp tới `matcher`, `jobs`, `api`.

**Blocked by:** 25

**Kiểm nhanh:** `siemctl lookup` nạp một tệp 10 dòng, `list` in bản số 1

- [x] Một bản là một dòng `bytea`, không sửa; hai dòng cùng khoá là lỗi
- [x] Trần một triệu dòng, 64 MB, 20 cột, 50 bảng (INV-10)
- [x] Khoá IP khớp dải hẹp nhất, có IPv6 và dải lồng nhau
- [x] Người thêm, sửa bảng có dòng kiểm toán (T-13)

## Comments

30/12/2026 (Claude). Xong. Thiết kế ở [LLD 12](../../../docs/thiet-ke/12-matcher-va-bang-tra.md) mục 3.10.1 và 3.10.2.

- **Bản chụp tới `matcher`, `jobs`, `api` chuyển sang ticket 30**, nơi lệnh `lookup` là người dùng đầu tiên của nó.
- Không cần ADR-0052: ticket này không đụng ClickHouse.
- Tra dải dùng đoạn trải phẳng thay cây tiền tố: 67 MB cho một triệu địa chỉ, 389 ns mỗi lần tra (kế hoạch ước 91 MB, 50 ns).
- "Kiểm nhanh" trên bản cài thật chưa chạy (ddevtk thử sau); đường lệnh chạy trong `TestSiemctl_EveryMutationAudited`, còn nhánh chuyển tệp của `siemctl.sh` mới thử với `compose.sh` giả.
