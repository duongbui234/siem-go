# Bài 3A-01. Quyền nằm ở database, không ở câu `if`

## 1. Ticket này làm gì

`api` là chỗ duy nhất sắp nhận yêu cầu của trình duyệt. Trước ticket này nó đăng nhập PostgreSQL bằng `siem_app`, cùng tài khoản với `jobs`, `ingest` và `normalizer`: chiếm được `api` là ghi được cảnh báo, nguồn, token. Giờ nó đăng nhập bằng `siem_api`, chỉ đọc cảnh báo và đổi trạng thái của chúng:

```text
$ psql "postgres://siem_api:…@localhost:5433/siem" -c "UPDATE siem.alerts SET event_count = 1"
ERROR:  permission denied for table alerts
```

## 2. Đi theo một đầu vào

Đầu vào: một bản cài cũ, `secrets.env` chưa biết gì về `siem_api`, lên bản mới.

`deploy/single/up.sh` gọi `missing-secrets.sh` trước `siemctl migrate up`:

```bash
if ! have SIEM_INSTALL_KEY; then …; fi        # bản cài này đã có khoá → không vào
if ! have SIEM_PASSWORD_SIEM_API || ! have SIEM_API_POSTGRES_DSN; then   # thiếu cả hai → vào
  password=$(hex 24)                          # password = 48 ký tự hex
  dsn=$(sed -n "s|^SIEM_POSTGRES_DSN=postgres://siem_app:[^@]*@\(.*\)$|postgres://siem_api:$password@\1|p" "$file")
  # SIEM_POSTGRES_DSN=postgres://siem_app:aa…@127.0.0.1:5434/siem?sslmode=disable
  # dsn          = postgres://siem_api:<password>@127.0.0.1:5434/siem?sslmode=disable
fi
```

Rồi `siemctl migrate up` chạy `pgmigrate.Up`:

```go
for _, r := range ServiceRoles { // ["siem_app", "siem_api"]
	if passwords[r] == "" {      // cả hai đã có → không vào; thiếu thì dừng ngay, chưa đụng database
		missing = append(missing, r)
	}
}
```

`bootstrap.sql` tạo role (đã có thì bỏ qua), đặt mật khẩu, rồi goose chạy tệp `00016_quyen_api.sql`:

```sql
GRANT USAGE ON SCHEMA siem TO siem_api;          -- vào được schema, chưa đọc được gì
ALTER DEFAULT PRIVILEGES … REVOKE … FROM siem_app; -- bảng tạo SAU dòng này không tự cấp gì
GRANT SELECT ON siem.install, siem.alerts TO siem_api;
GRANT UPDATE (status, verdict, note, acknowledged_at, closed_at, updated_at)
    ON siem.alerts TO siem_api;                  -- quyền theo cột: event_count không có trong danh sách
```

Cuối cùng `siem-go` khởi động. `newAPI` đưa thẳng `api.postgres_dsn` vào target, không còn rơi về `postgres.dsn`; `Config.validate` từ chối khi nó trống, kèm tên khoá.

## 3. Khái niệm Go mới

**Phân quyền là việc của database, Go chỉ cầm một DSN.** Ở NestJS bạn hay viết `@UseGuards(RolesGuard)`: quyền là một đoạn mã đứng trước handler, và một handler quên gắn guard là hở. Ở đây, câu SQL sai của `api` bị PostgreSQL từ chối dù mã Go viết gì. Hai lớp không thay nhau: ticket 04 thêm kiểm quyền theo người dùng ở Go, còn role này giới hạn thiệt hại khi chính mã Go bị lợi dụng.

**Test đăng nhập bằng đúng từng role.** `testkit.PostgresDSNAs(t, dsn, "siem_api", …)` trả DSN tới cùng database nhưng đăng nhập khác. Test của `api` (`targetEnv`) giờ chạy bằng `siem_api`, nên một câu SQL mới mà quên cấp quyền làm đỏ test, không phải chờ tới bản cài thật.

**Một hàm trợ giúp cho cả hai chiều.** `expectPrivilege(t, conn, role, stmt, allowed)` đỏ khi lệnh cần chạy được mà hỏng, và khi lệnh cần bị từ chối mà lỗi **không phải** SQLSTATE `42501`. Chiều sau quan trọng: viết sai tên bảng cũng là một lỗi, và nếu chỉ kiểm `err != nil` thì câu viết sai "đạt" mãi. Đọc mã lỗi bằng `errors.As` như [bài 02 giai đoạn 1](../giai-doan-1/02-loi-sentinel-va-giao-dich.md).

**Gom mọi trường thiếu vào một lỗi.** `Config.validate` dồn lỗi vào `[]error` rồi `errors.Join` ([bài 08 giai đoạn 0](../giai-doan-0/08-cau-hinh-va-ham-quyet-dinh.md)): người vận hành thấy một lượt mọi trường thiếu. (Lúc viết bài này `api.token` cũng bắt buộc; từ [bài 04](04-tham-so-bat-buoc.md) để trống được.)

## 4. Vì sao không làm cách khác

- **Giữ việc rơi về `postgres.dsn` cho tiện.** Bản cài quên khai DSN của `api` vẫn chạy, bằng `siem_app`, và không ai biết mình mất lớp bảo vệ. Lần đầu biết là khi một câu ghi lẽ ra bị từ chối lại chạy được.
- **Một script đổi quyền của `siem_app` cho chặt hơn, không thêm role.** `jobs` và `api` cần quyền khác nhau: `jobs` chèn cảnh báo, `api` không được. Một role thì luôn là hợp của hai nhu cầu.
- **Thu luôn quyền sửa trạng thái cảnh báo của `siem_app` trong đợt này.** `migrate up` chạy trước khi đổi bản, nên nút đóng của bản đang chạy hỏng ngay, và quay về bản cũ là hỏng hẳn. Mở rộng trước, thu hẹp ở lần nâng sau (3A.1c).

## 5. Thử phá

Đã tự thử ngày 27/12/2026 (`go test -tags integration`).

| Đổi trong `00016_quyen_api.sql` | Thấy gì |
|---|---|
| Thay câu `REVOKE … ON TABLES FROM siem_app` bằng `GRANT SELECT ON TABLES TO siem_app` | `TestRoles_NewTableHasNoGrants_T05`: `siem_app` đọc được bảng thử |
| `GRANT UPDATE ON siem.alerts` (cả bảng, không theo cột) | `TestRoles_APIOnlyTriages_T05`: `siem_api` sửa được `event_count` và `source_ids` |
| Bỏ cột `acknowledged_at` khỏi danh sách được sửa | `TestAPI_CloseTwice`: nhận cảnh báo trả 500 |

## 6. Tự kiểm

1. Một migration sau này tạo `siem.users` mà quên viết `GRANT` nào. `api` đọc bảng đó thì sao?
   <details><summary>Đáp</summary><code>permission denied</code> ngay ở test integration đầu tiên. Quên cấp thì hỏng lớn tiếng; trước 00016, quên thu thì im lặng.</details>
2. Vì sao <code>missing-secrets.sh</code> dừng khi có <code>SIEM_API_POSTGRES_DSN</code> mà thiếu mật khẩu?
   <details><summary>Đáp</summary>Sinh mật khẩu mới thì <code>migrate up</code> đặt nó cho role, còn DSN vẫn giữ mật khẩu cũ: <code>api</code> không đăng nhập được, và lỗi chỉ hiện lúc chạy.</details>
3. Vì sao phiếu khôi phục không cần mật khẩu của <code>siem_api</code>?
   <details><summary>Đáp</summary>Dựng lại trên máy mới thì <code>setup.sh</code> sinh mật khẩu mới và <code>migrate up</code> đặt lại cho role. Mất mật khẩu cũ không mất gì.</details>
