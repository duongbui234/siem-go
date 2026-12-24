# 06: Cửa syslog tra chứng chỉ trong bản chụp; tệp chặn khẩn; xoá bộ đọc YAML

**Status:** done
**Loại:** feat
**Khu vực:** ingest, source, siemctl, app, ops
**Thiết kế:** mục 3.4, 3.6 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/06-zero-value-an-toan.md`, Zero value nghĩa là "không biết", map với khoá là mảng, ghi tệp bằng đổi tên

**What to build:** Thu hồi một chứng chỉ thì kết nối syslog đang mở cũng không gửi được nữa. PostgreSQL chết thì vẫn chặn được bằng một lệnh trên máy đó. Tệp YAML khai nguồn biến mất.

**Blocked by:** 03, 05

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/app/... ./internal/siemctl/... ./internal/e2e/...`

- [x] `TestDirectory_Verdict_INV09`: đủ sáu dòng của bảng ở mục 3.4
- [x] `TestSyslog_RevokedCertClosesOpenConn_INV09`: bản ghi kế tiếp không được nhận
- [x] `TestSnapshot_LocalBlock_T31` khi PostgreSQL dừng; `TestBlocklist_BadFileKeepsBlocks_T31`
- [x] `token block --local`, `unblock --local` và cặp tương tự ở `source cert`, không cần PostgreSQL
- [x] Xoá `ingest/identity/yaml.go`, khoá `ingest.registry_file`, `internal/app/registry_test.go`; `lab-certs.sh` in hai lệnh `siemctl source` cần gõ
- [x] Luật `depguard`: `ingest` không import `pgx`, `source`, `snapshot` (F-20)
- [x] TD-01 chuyển thành đã trả; cập nhật T-31

## Comments

Xong 24/12/2026. Khác ticket: `Verdict` tách ba cách từ chối (`Unknown`, `Revoked`, `Blocked`) cho nhãn `reason`; "hai lệnh `siemctl source`" thành bốn lệnh cho hai nguồn mẫu; `internal/app/registry_test.go` đã xoá từ ticket 05. Chạy thử trên lab: PostgreSQL dừng, `block --local` đóng kết nối đang mở ở bản ghi kế tiếp; `revoke` cũng vậy sau 11 giây.
