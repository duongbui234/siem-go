# LLD 07. Người dùng, quyền, kiểm toán và những trang web đầu tiên

**Trạng thái:** Đã duyệt (ddevtk, 27/12/2026), gồm chín chỗ ở mục 12. Mã: ticket 01 tới 10.

**Thuộc giai đoạn:** [giai đoạn 3A](../ke-hoach/giai-doan-3a.md), đợt 1: các lát 3A.1a, 3A.1b, 3A.3a, 3A.6a. **Spec:** [.scratch/giai-doan-3a/spec.md](../../.scratch/giai-doan-3a/spec.md). **Ticket:** 01 tới 11 trong [.scratch/giai-doan-3a/issues/](../../.scratch/giai-doan-3a/issues/).

**Thay đổi 28/12/2026 (ticket 10):** mục 3.8 ghi theo mã: webhook giữ từng byte cũ, mốc giờ nằm sẵn trong câu của sự cố được đổi lúc dựng thư, `siemctl install timezone` có `-if-unset`, bản cài mới khai qua `SINGLE_TIME_ZONE`.

**Thay đổi 28/12/2026 (ticket 09):** ghi cách đổi mật khẩu và đóng phiên trên `/me` (mục 3.4).

**Thay đổi 28/12/2026 (ticket 08):** trang một cảnh báo: ai đã đóng đọc từ kiểm toán, phản hồi của từng cách gửi form, ô ghi chú (mục 3.6, 3.7); `Mount` dùng hai mux (mục 3.2); trần thân riêng cho form đóng (mục 5); số đo trên 500.000 dòng kiểm toán (mục 3.0).

**Thay đổi 28/12/2026 (ticket 07):** trang `/alerts`: ghi cách lật trang, phần tự hỏi lại gồm cả thẻ và số đếm, trang dữ liệu chờ kho được kiểm (mục 3.2, 3.7), số đo trên 200.000 cảnh báo (mục 3.0).

**Thay đổi 28/12/2026 (ticket 06):** câu giữ chỗ lần thử ghi thêm một bản ghi WAL, vì đo thấy tên lạ trả lời sớm hơn tên thật đúng một lần fsync (mục 3.4); cặp gộp của dòng kiểm toán tính theo chữ đã gõ chứ không theo tên được ghi, và kèm việc (mục 3.6).

**Thay đổi 28/12/2026 (ticket 05):** ghi ba chỗ mã làm rõ hơn bản đầu: `Host` nhận mọi địa chỉ loopback (mục 3.1); thêm mã lỗi `wrong-host`, và hai lời từ chối trước bảng đường trả `problem+json` ở mọi đường (mục 3.10); `GET /` chuyển tới trang đầu (mục 3.7).

**Thay đổi 27/12/2026 (2):** 3A.1c không thu hết quyền sửa trạng thái của `siem_app`, vì ADR-0047 cần một phần quyền đó (mục 11).

**Thay đổi 27/12/2026:** bản đầu.

Đọc [kế hoạch 3A](../ke-hoach/giai-doan-3a.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL ở mục 4 và SQL ở mục 3 đã chạy trên PostgreSQL 18.7, trên lược đồ của 15 migration đang có
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.4, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.1); T-49 tới T-53 đã vào [mô hình đe doạ](../mo-hinh-de-doa.md)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt (27/12/2026)

## 1. Phạm vi

**Mục tiêu:** mở trình duyệt trên chính máy này, đăng nhập bằng tên của mình, thấy cảnh báo, đọc vì sao nó kêu, nhận nó, đóng nó. Mỗi thao tác để lại một dòng kiểm toán mang tên người làm. Người chỉ được xem vài nguồn thì chỉ thấy cảnh báo của các nguồn đó.

**Không làm ở đây:** ô tìm kiếm, khoá API (đợt 2); trang luật, nguồn, quản trị (đợt 3); TLS, OIDC, mã hai lớp, đẩy bản sao kiểm toán ra ngoài (đợt 4). Vì vậy web chỉ nghe loopback, và người, vai trò tạo bằng `siemctl`.

| Mã | Đợt này giữ nó thế nào |
|---|---|
| INV-09 | Mỗi yêu cầu tra phiên ở PostgreSQL một lần; khoá người là hết quyền ở yêu cầu kế |
| INV-10 | Bảng trần ở mục 5 |
| T-04 | Giá trị từ log chỉ hiện thành chữ, không chạy được |
| T-07 | Bảng kiểm toán chỉ thêm, có chuỗi băm. Bản sao ngoài là 3A.3b |
| T-25, TD-04 | Mới trả **một phần**: đã biết người nào làm gì trên web, nhưng token tĩnh còn sống tới 3A.1c. Trả nốt bằng khoá API, [LLD 08](08-tim-kiem.md) mục 3.1 |

## 2. Chạy thử khi xong

Kết quả là dự kiến, chưa chạy.

```sh
make lab-up && make migrate && make build && make run
eval "$(make -s lab-env)"
bin/siemctl role create truc-may-chu -like analyst -source bastion
bin/siemctl user create admin-1 -role admin            # hỏi mật khẩu hai lần, không hiện chữ
bin/siemctl user create truc-1 -role truc-may-chu
bin/siemctl install timezone Asia/Ho_Chi_Minh
xdg-open http://localhost:8086                         # /login → /alerts

bin/siemctl user disable truc-1                        # trang truc-1 đang mở: bấm gì cũng về /login
bin/siemctl audit list -last 5
# SEQ  LÚC                   AI             VIỆC          VẬT        KẾT QUẢ
# 7    2026-12-28T02:14:09Z  cli:ddevtk     user.disable  truc-1     ok
# 6    2026-12-28T02:13:40Z  truc-1         alert.close   5ce1…      ok
bin/siemctl audit verify
# 7 dòng, chuỗi liền. Chưa có bản sao ngoài để so.
```

## 3. Thiết kế

### 3.0 Đã đo ngày 27/12/2026

Trên laptop này, PostgreSQL 18.7 trong container, ổ thật, `fsync` bật.

| Câu hỏi | Số | Đổi gì trong thiết kế |
|---|---|---|
| 50 giao dịch song song cùng nối vào chuỗi kiểm toán | 1.118 dòng mỗi giây, một nửa chờ dưới 44 ms, 99% dưới 54 ms. Tách khoá và đọc thành hai lượt thì 993 | Vượt xa mức 100 của kế hoạch: không cần ghi theo cụm. Bản sao đồng bộ ở giai đoạn 4 sẽ chậm hơn, phải đo lại |
| Đọc lại và kiểm chuỗi 20.716 dòng | 28 ms, 0 chỗ gãy | `audit verify` đọc cả bảng, không cần mốc |
| Argon2id 19 MiB, 2 vòng | 22 ms mỗi lần | |
| RAM khi băm cùng lúc 1, 2, 4 | 58, 113, 214 MiB | Kế hoạch đoán 4 × 19 = 76 MiB. Thực tế gần gấp ba, vì bộ dọn rác không kịp. **Hạ xuống 2 cùng lúc**: vẫn 85 lần mỗi giây |
| Danh sách cảnh báo của người không xem được gì, trên 200.000 cảnh báo | 36 ms, đọc cả bảng | Chưa cần chỉ mục |
| 100 lần đăng nhập sai cùng lúc vào một tài khoản | Đúng 5 lần được thử | Đếm **trước** khi băm (mục 3.4) |
| Số đếm ba thẻ (`LIMIT` 1.000) trên 200.000 cảnh báo, đo ngày 28/12 | Xem mọi nguồn 3–24 ms; xem 10% 22–72 ms; không xem được gì 59–212 ms | Đủ nhanh cho vài chục người; TD-46 |
| Cả trang `/alerts` qua HTTP trên dữ liệu đó | Xem mọi nguồn 4–15 ms; xem 10% 14–39 ms | |
| Tìm ai đã đóng một cảnh báo trong 500.000 dòng kiểm toán, đo ngày 28/12 | 93 ms, đọc cả bảng | Chỉ hỏi khi mở một cảnh báo đã đóng. Chưa thêm chỉ mục; TD-47 |

### 3.1 Một yêu cầu đi qua đâu

Ví dụ: `truc-1` bấm "Đóng" ở cảnh báo `5ce1…`.

```text
POST /alerts/5ce1…/close   Host: localhost:8086
1. Host là localhost, *.localhost hay địa chỉ loopback?   → phải; khác thì 421
2. http.CrossOriginProtection                             → same-origin: qua; trang khác gửi thì 403
3. X-Request-Id mới, no-store, nosniff, CSP
4. bảng đường: "POST /alerts/{id}/close"                  → Perm alerts.triage, Action alert.close
5. cookie siem_session_5f3a90c1                           → SHA-256 → một câu SQL
      → truc-1, vai trò truc-may-chu, quyền {alerts.read, alerts.triage}, nguồn {bastion}
      → phiên còn hạn, người chưa bị khoá
6. quyền có alerts.triage?                                → có; không thì 403, kèm một dòng kiểm toán "denied"
7. handler, trong MỘT giao dịch
      UPDATE cảnh báo … AND source_ids nằm trong {bastion} → 1 dòng; 0 dòng thì 404
      audit.Append                                         → dòng 42
      COMMIT
8. 303 về /alerts/5ce1…
```

**Vì sao có bước 1.** `CrossOriginProtection` so `Origin` với `Host`. Trang lạ ở `evil.example` đổi DNS của chính nó sang `127.0.0.1` thì hai thứ đó bằng nhau, và yêu cầu lọt (đã thử: 200). Cookie không đi theo, nhưng trang đó dùng được trình duyệt của bạn để đoán mật khẩu. Khi có TLS (3A.6d) thì chứng chỉ sai tên chặn thay.

**Vì sao tên cookie có mã bản cài.** Trình duyệt không tách cookie theo cổng ([RFC 6265 mục 8.5](https://www.rfc-editor.org/rfc/rfc6265#section-8.5)). Lab ở 8086 và bản cài hằng ngày ở 8087 cùng là `localhost`: chung một tên cookie thì đăng nhập bên này là văng bên kia. Tám ký tự đầu của `install.id` tách chúng ra.

`SameSite=Lax` không thay được bước 2, vì `localhost:3000` với `localhost:8086` vẫn là "cùng trang" theo luật của `SameSite`.

### 3.2 Bảng đường và một chỗ kiểm quyền

Gói `internal/api` giữ kiểu `Route` và hàm `Mount`; `internal/web` trả một `[]api.Route`; `internal/app` nối hai bên. `web` import `api`, không ngược lại.

```go
// Route là một đường. Mux chỉ bị chạm trong Mount, nên không có Route thì không có đường.
type Route struct {
    Pattern string          // "POST /alerts/{id}/close"; bắt buộc có phương thức
    Perm    auth.Permission // một quyền, hoặc auth.SignedIn, hoặc auth.Public. Rỗng: không khởi động
    Action  string          // tên trong kiểm toán; đường khác GET mà để rỗng cũng không khởi động
    Passive bool            // trang tự hỏi lại: không tính là đang dùng, không kéo dài phiên
    Handler func(http.ResponseWriter, *http.Request, auth.Principal)
}

// Principal là người đứng sau một yêu cầu. Giá trị zero không có quyền nào và không thấy nguồn nào.
type Principal struct {
    Actor  string         // "truc-1", "token:static"; đi vào cột actor của kiểm toán
    UserID uuid.UUID      // zero với token tĩnh
    Role   string         // tên vai trò, để trang /me in; rỗng với token tĩnh
    Scope  contract.Scope
    perms  []Permission   // trường riêng: chỉ gói auth điền được
}
```

- `auth.SignedIn` là phần thêm so với kế hoạch: `/me` và `/logout` cần phiên nhưng không cần quyền nào.
- Người đã đăng nhập mà thiếu quyền thì `guard` gọi `Gate.Denied` trước khi từ chối; đó là chỗ duy nhất biết ai bị từ chối việc gì. Đường chỉ đọc không có `Action` thì ghi `access.denied`.
- Đường `Passive` hỏi là ai bằng `Gate.IdentifyPassive` (với web là `auth.Peek`: đúng người, không ghi `last_seen_at`). `Mount` chỉ nhận `Passive` trên đường `GET`.
- Trang web nào đọc hay đổi dữ liệu (quyền khác `Public`, `SignedIn`) thì trả 503 tới khi `api` đã kiểm xong kho, như REST: chưa kiểm thì có thể đang nối nhầm database.
- Đường lạ và phương thức sai không nằm trong bảng: `Mount` tự thêm cho mỗi đường một mẫu không kèm phương thức (405) và mẫu `/` (404), cùng đòi `SignedIn`, nên người chưa đăng nhập không dò được đường nào có thật. Người gọi `Mount` chỉ đưa cách viết hai câu trả lời đó (`Gate`). Hai loại mẫu này nằm ở một mux riêng mà mux chính chỉ hỏi tới khi không mẫu có phương thức nào khớp: chung một mux thì `/alerts/rows` và `GET /alerts/{id}` không xếp được cái nào cụ thể hơn, và `ServeMux` dừng ngay lúc khởi động (`TestMount_LiteralBesideWildcard`).
- **Từ chối trông thế nào** tuỳ đường: dưới `/v1/` là `problem+json`; còn lại là trang HTML. Chưa đăng nhập ở web thì 303 về `/login?next=…`. `next` chỉ nhận đường dẫn trong trang: bắt đầu bằng đúng một dấu `/`, không có ký tự điều khiển, và không có `\` ở đâu trước dấu `?` (`http.Redirect` bỏ các đoạn `.` và `..` sau lúc kiểm, nên `/a/../\evil` từng thành `/\evil`, tức máy khác).
- Hết phiên đúng lúc bấm một nút `POST` thì trang đăng nhập nói thẳng: "Phiên đã hết. Thao tác vừa rồi **chưa** được ghi."

**Danh tính lấy từ đâu:**

| Có gì trong yêu cầu | Là ai |
|---|---|
| `Authorization: Bearer`, chỉ dưới `/v1/` | Token tĩnh. Sai thì 401, **không** thử cookie |
| Cookie phiên | Người của phiên đó, dùng được cho cả web lẫn `/v1/` |
| Không có gì | Chưa đăng nhập |

**Token tĩnh trong đợt 1** (đợt 2 đã bỏ nó, [LLD 08](08-tim-kiem.md) mục 3.1). Nó được đúng những gì hôm nay nó làm được: `alerts.read`, `alerts.triage`, mọi nguồn. Kiểm toán ghi `token:static`, tức biết là đóng bằng token chứ **không** biết ai. `api.token` từ nay để trống được, và trống thì không có token nào. 3A.1c bỏ hẳn nó.

### 3.3 Quyền và phạm vi nguồn

```go
// Scope là tập nguồn được xem. Giá trị zero KHÔNG thấy gì: quên điền thì thiếu, không lộ.
type Scope struct { /* trường riêng */ }
func AllSources() Scope
func OnlySources(ids []string) Scope

func (s *Store) List(ctx context.Context, scope contract.Scope, status Status, after Position, limit int) ([]Alert, error)
```

Mọi hàm đọc và đổi của `alert.Store` đòi `Scope`, trừ `Record` là chỗ luật ghi vào. Điều kiện thêm vào từng câu SQL, `$5` là "mọi nguồn", `$6` là danh sách:

```sql
AND ($5::boolean OR (source_ids <> '{}' AND source_ids <@ $6::text[]))
```

`source_ids <> '{}'` là bắt buộc vì tập rỗng nằm trong mọi tập. Hôm nay bảng có ràng buộc cấm tập rỗng, nhưng điều kiện này không được dựa vào nó.

Cảnh báo ngoài phạm vi là 404, ở cả xem, nhận và đóng. Vai trò thiếu quyền là 403.

**Quyền của ba vai trò dựng sẵn nằm trong mã Go,** không trong bảng: dòng của chúng trong `siem.roles` để `permissions` rỗng và `builtin = true`. Bản sau thêm quyền thì `admin` có ngay, không cần migration. Vai trò tự tạo thì ghi rõ từng quyền trong bảng, nên quyền mới **không** tự đến với nó: chạy lại `siemctl role update <vai trò> -like analyst`. Quyền lạ trong bảng bị bỏ qua.

Đợt 1 chỉ có hai quyền thật: `alerts.read` cho cả ba vai trò, `alerts.triage` cho `admin` và `analyst`. Quyền khác thêm vào cùng khối cần nó.

**Quản trị viên cuối.** Khoá người và đổi vai trò chạy trong một giao dịch:

```sql
SELECT user_id FROM siem.users WHERE role_id = 'admin' AND disabled_at IS NULL ORDER BY user_id FOR UPDATE;
```

Khoá xong mới sửa, rồi đếm lại; còn 0 thì huỷ. Hai quản trị khoá nhau cùng lúc: người sau chờ khoá dòng, đọc lại thấy mình là người cuối, bị từ chối.

### 3.4 Đăng nhập

```text
POST /login   login=truc-1  password=…  next=/alerts/5ce1…
1. thân ≤ 8 KiB; login bỏ khoảng trắng, về chữ thường; mật khẩu về dạng Unicode NFC
2. địa chỉ gửi đang phải chờ?     → 429 kèm Retry-After, không băm gì; chưa thì tính luôn lần này,
                                    hoá ra không sai thì trả lại (đếm trước, như tài khoản)
3. xin một trong 2 chỗ băm        → chờ tối đa 2 giây, hết thì 503 "đang bận"
4. giữ chỗ lần thử (câu SQL dưới) → có băm của truc-1
                                    không có: tên lạ, bị khoá, hay đang phải chờ → dùng băm giả
5. Argon2id rồi so                → 22 ms ở cả hai nhánh, nên giờ trả lời không lộ tên nào có thật
6a. sai  → địa chỉ thêm một lần sai; kiểm toán (mục 3.6); 401
6b. đúng → một giao dịch: đếm về 0 nếu băm vẫn y nguyên và người chưa bị khoá; xoá phiên hết hạn;
           giữ tối đa 20 phiên của người đó; tạo phiên; kiểm toán; COMMIT; rồi mới gửi cookie
           303 về next
```

```sql
WITH attempt AS (
    UPDATE siem.users SET
        failed_logins = failed_logins + 1,
        retry_at = CASE WHEN failed_logins + 1 >= 5
            THEN now() + least(interval '1 second' * 2 ^ least(failed_logins + 1 - 5, 6), interval '60 seconds') END
    WHERE login = $1 AND disabled_at IS NULL AND (retry_at IS NULL OR retry_at <= now())
    RETURNING user_id, password_hash)
SELECT EXISTS (SELECT 1 FROM siem.users WHERE login = $1), attempt.user_id, attempt.password_hash,
    pg_logical_emit_message(true, 'siem.login', '')::text
FROM (SELECT 1) AS one LEFT JOIN attempt ON true;
```

- **Vì sao có `pg_logical_emit_message`.** `UPDATE` trúng một dòng thì `COMMIT` chờ đĩa; không trúng dòng nào thì không chờ. Đo ngày 28/12/2026: tên lạ 0,3 ms, tên thật 1 ms, tức đo giờ là biết tên nào có thật. Ghi một bản ghi WAL rỗng làm cả hai cùng chờ đĩa (1,0 so với 1,2 ms). Chỉ xin mã giao dịch không đủ: PostgreSQL không chờ đĩa cho giao dịch chưa viết WAL.
- Cột `EXISTS` để kiểm toán ghi tên thật của người đang phải chờ hay bị khoá, và `unknown` cho tên không có.

- **Đếm trước, băm sau.** Nếu băm rồi mới đếm thì 100 yêu cầu cùng lúc đều thấy "chưa sai lần nào". Đếm trước thì PostgreSQL khoá dòng, và đúng 5 lần lọt (đã thử). Tiến trình chết giữa chừng thì mất một lần thử, vô hại.
- **Một câu trả lời cho mọi lý do:** "Sai tên hoặc mật khẩu, hoặc tài khoản đang phải chờ. Đợi một phút rồi thử lại." Nói riêng "tài khoản đang bị chậm" là cho người lạ biết tên đó có thật.
- **Địa chỉ gửi** đếm trong bộ nhớ của từng `api`: từ lần sai thứ 20 trong 10 phút thì chờ 1 giây, gấp đôi mỗi lần, tối đa 60 giây. IPv6 gộp theo /64. Nó chặn kiểu thử một mật khẩu với nhiều tên, thứ mà đếm theo tài khoản không thấy. Hai bản `api` thì đếm riêng, nên kẻ tấn công được gấp đôi; đếm theo tài khoản nằm ở PostgreSQL nên không bị thế. Đăng nhập đúng không xoá số đếm này, vì người có một tài khoản thật sẽ dùng nó để xoá.
- **NFC:** chữ "ậ" gõ ở máy này là một mã, ở máy khác là ba mã ghép lại. Không chuẩn hoá thì mật khẩu tiếng Việt đúng ở laptop mà sai ở điện thoại.
- Băm lưu dạng `$argon2id$v=19$m=19456,t=2,p=1$muối$băm`. Lúc đọc, tham số lớn hơn 64 MiB hay 10 vòng bị từ chối, để ai sửa được một dòng trong bảng cũng không làm cạn RAM.

**Phiên.** Token 32 byte ngẫu nhiên, luôn mới ở mỗi lần đăng nhập; bảng chỉ giữ SHA-256. Cookie `HttpOnly`, `SameSite=Lax`, `Path=/`, hết hạn sau 12 giờ. Mỗi yêu cầu một câu:

```sql
SELECT u.user_id, u.login, u.role_id, r.permissions, r.source_ids, r.builtin, i.time_zone
FROM siem.sessions s JOIN siem.users u USING (user_id) JOIN siem.roles r USING (role_id) CROSS JOIN siem.install i
WHERE s.token_sha256 = $1 AND s.expires_at > now() AND s.last_seen_at > now() - interval '60 minutes'
  AND u.disabled_at IS NULL;
```

`last_seen_at` chỉ ghi lại khi đã cũ hơn một phút, để không phải ghi ở mỗi yêu cầu. Trang cảnh báo tự hỏi lại mỗi 15 giây, nên đường của nó là `Passive`: nếu không, một màn hình bỏ quên sẽ không bao giờ hết hạn vì không dùng.

**Đổi mật khẩu và đóng phiên, ở `/me`.** Cả hai làm trên người của phiên đang gọi; không form nào chở tên người hay mã phiên.

- Đổi mật khẩu phải gõ mật khẩu cũ. Nó được kiểm y như đăng nhập (cùng số đếm theo địa chỉ và theo tài khoản, cùng chỗ băm), nên cầm một phiên không đoán được mật khẩu nhanh hơn người đứng ngoài. Mật khẩu mới được kiểm luật trước, để gõ quá ngắn không tốn một lần thử. Sai mật khẩu cũ là một dòng `user.password` `denied`.
- Một giao dịch: đặt băm mới nếu băm cũ còn y nguyên và người chưa bị khoá; xoá **mọi** phiên, kể cả phiên đang dùng; tạo phiên mới cho trình duyệt đang đổi; dòng `user.password`.
- "Đóng mọi phiên khác" xoá mọi phiên trừ phiên đang gọi, ghi `auth.close_sessions` kèm số phiên đã đóng. Không có phiên nào khác thì không ghi gì.
- Danh sách phiên chỉ gồm phiên còn dùng được: địa chỉ, `User-Agent` (cắt 256 byte, qua bộ lọc ký tự giấu mặt), lúc đăng nhập, lần cuối (chính xác tới một phút).

### 3.5 Mật khẩu và người dùng, bằng `siemctl`

```text
siemctl role create <tên> -like viewer|analyst [-source <nguồn>]...   không có -source: mọi nguồn
siemctl role update <tên> [-like …] [-source …]... [-all-sources] | role list
siemctl user create <tên> -role <vai trò> [-password-stdin]
siemctl user password <tên> [-password-stdin]
siemctl user role <tên> <vai trò> | disable <tên> | enable <tên> | unlock <tên> | list
```

- Mật khẩu 15 tới 128 ký tự, đếm sau khi chuẩn hoá NFC. Bị từ chối khi chứa tên đăng nhập hay có dưới 5 ký tự khác nhau. Không bao giờ nhận qua tham số dòng lệnh, vì ai trên máy cũng đọc được nó bằng `ps`. **Không** cắt khoảng trắng, ở cả `siemctl` lẫn trang đăng nhập. `-password-stdin` chỉ đọc từ ống: ở terminal nó bị từ chối, vì chữ gõ sẽ hiện ra.
- Tên đăng nhập được bỏ khoảng trắng và đưa về chữ thường ở mọi chỗ nhận (`auth.NormaliseLogin`).
- `role update` không đưa `-source` thì giữ danh sách nguồn; muốn bỏ giới hạn thì `-all-sources`. Vai trò tự tạo chỉ giống được `viewer` hay `analyst`.
- Không có lệnh xoá người: kiểm toán trỏ tới tên đó. Nghỉ việc thì `disable`.
- `disable`, `password` xoá mọi phiên của người đó trong cùng giao dịch (từ ticket 05, khi có bảng phiên). `disable` và `role` đi qua luật "quản trị viên cuối". `password` cũng xoá số lần sai.
- `-source` phải là nguồn có thật.
- Đợt 1 `siem_api` chỉ ghi được `password_hash`, `failed_logins`, `retry_at` của bảng người. Quyền tạo người và đổi vai trò cấp cùng trang `/admin` ở đợt 3.

### 3.6 Kiểm toán

```go
// Do là cửa thường dùng: mở giao dịch, chạy change, ghi dòng mà change trả về, COMMIT.
// change trả ErrNoChange khi không đổi gì: giao dịch bị huỷ, không có dòng, Do trả nil.
func Do(ctx context.Context, db pgdb.Beginner, change func(tx pgx.Tx) (Entry, error)) error

// Append ghi một dòng vào giao dịch đang mở. Gọi CUỐI CÙNG, ngay trước Commit:
// từ đây tới Commit, mọi giao dịch kiểm toán khác phải đứng chờ.
func Append(ctx context.Context, tx pgx.Tx, e Entry) error

type Entry struct {
    Actor, Action, Object string     // "truc-1", "alert.close", "5ce1…"
    Result                Result     // OK, Denied
    ClientIP              netip.Addr // zero khi là siemctl
    RequestID             string
    Detail                any        // thành JSON dạng chữ; không bao giờ có mật khẩu, token, khoá
}
```

Đọc thì có `Reader.ActorOf(action, object)`: người của dòng `ok` mới nhất, rỗng khi không có. Trang một cảnh báo dùng nó để nói ai đã đóng, thay vì giữ thêm một cột `closed_by`.

Hai lượt đi về với PostgreSQL, không kể `COMMIT`:

```sql
-- lượt 1, ba câu gửi chung
SET LOCAL idle_in_transaction_session_timeout = '10s';
SELECT pg_advisory_xact_lock(7381239);
SELECT coalesce(l.seq, 0), l.hash, clock_timestamp()
FROM (SELECT 1) AS one LEFT JOIN LATERAL (SELECT seq, hash FROM siem.audit_log ORDER BY seq DESC LIMIT 1) AS l ON true;
-- Go tính seq + 1 và băm, rồi lượt 2: INSERT
```

- **Ba câu, không gộp làm một.** Ở `READ COMMITTED` mỗi câu thấy dữ liệu tại lúc nó **bắt đầu**. Gộp khoá và đọc vào một câu thì phần đọc thấy ảnh chụp trước khi chờ khoá, tức dòng cuối cũ.
- **Giờ lấy từ PostgreSQL, sau khi có khoá,** nên `at` không lùi theo `seq` dù hai máy `api` lệch giờ. Nó đã là micro giây, nên không phải cắt trước khi băm như kế hoạch viết.
- **Dòng `idle_in_transaction…`:** một `siemctl` bị treo đúng lúc giữ khoá thì chặn mọi lần đăng nhập và đóng cảnh báo. Sau 10 giây PostgreSQL cắt nó và nhả khoá.
- **Băm:** SHA-256 của `siem-audit-v1`, `seq`, `at` tính bằng micro giây, rồi từng trường (`actor`, `action`, `object`, `result`, `client_ip`, `request_id`, `detail`) kèm độ dài 8 byte đứng trước, rồi `prev_hash`. Mọi số là 8 byte big-endian; `client_ip` trống là chuỗi rỗng. Có độ dài nên `("ab","c")` khác `("a","bc")`. Dòng đầu có `prev_hash` là 32 byte 0. Một golden test giữ công thức này, và bài sửa bảng tính lại mã bằng SQL, vì đổi công thức là mọi dòng cũ gãy.
- **Không biết `COMMIT` đã xong chưa** thì lỗi là `pgdb.ErrCommitUnknown`. Gói có giao dịch riêng (như `source.Store`) chạy được bên trong `Do`: giao dịch của nó thành savepoint.
- Thao tác lặp lại mà không đổi gì (bấm "Đóng" hai lần) thì không có dòng thứ hai.
- `alert.close` ghi kết luận trong `detail`, **không** ghi ghi chú: ghi chú là chữ tự do, có thể mang thứ không được nằm trong một bảng không ai xoá được, và nó đã ở trên cảnh báo.

**Đăng nhập sai và bị từ chối quyền** không có giao dịch nào để đi cùng, và người lạ gây ra được bao nhiêu tuỳ thích. `audit.Folder` ghi chúng có trần: mỗi cặp (việc, tên, địa chỉ) ghi 5 dòng mỗi 10 phút, sau đó cộng dồn thành một dòng tổng, `detail` là `{"count":…,"since":…}`; cả `api` ghi tối đa 200 dòng loại này (kể cả dòng tổng) mỗi 10 phút, quá thì cộng vào một dòng chung `audit.overflow` của `api:overflow`. Địa chỉ IPv6 gộp theo /64. Phần cộng dồn nằm trong bộ nhớ, nên `api` bị giết thì mất con số đó, không mất dòng đã ghi; tắt êm thì ghi nốt, sau khi cổng đã xử lý xong yêu cầu cuối, trong một hạn 5 giây cho cả lượt.

- **"Tên" trong cặp là chữ người gọi đã gõ,** chỉ giữ SHA-256 trong bộ nhớ. Nếu tính theo tên được ghi thì mọi tên lạ chung một cặp, sau 5 lần thôi ghi dòng và trả lời nhanh hơn tên thật.
- **Dòng được ghi trên đường trả lời,** không xếp hàng, và không bị huỷ khi người gọi đóng kết nối.

**Tên không có thật không được chép vào kiểm toán,** chỉ ghi `unknown`: người ta hay gõ nhầm mật khẩu vào ô tên, và bảng này không ai xoá được.

**`siemctl` cũng ghi.** Mọi lệnh đổi dữ liệu trong PostgreSQL chạy qua một hàm (`audited`): mở giao dịch, làm, `Append`, `COMMIT`. Người làm là `cli:` cộng tên người dùng của hệ điều hành. Trong container thì không có tên đó, nên `compose.sh` đưa vào bằng `SIEM_OPERATOR` (người đã gõ `sudo`, không thì người đang gõ); người gõ sửa được biến này, và chấp nhận được, vì họ đang cầm mật khẩu quản trị.

| Lệnh | Thao tác ghi lại | Đối tượng |
|---|---|---|
| `source create`, `update`, `confirm` | `source.create`, `source.update`, `source.confirm` | tên nguồn; `confirm` để trống |
| `source accept-format` | `source.accept_format` ([LLD 11e](11e-bao-doi-dinh-dang.md)) | tên nguồn |
| `token create`, `revoke`; `source cert add`, `revoke` | `token.create`, `token.revoke`, `cert.add`, `cert.revoke` | mã ngắn của danh tính |
| `retention set` | `retention.set` | `class N` |
| `reconcile run`, `ack`; `archive ack` | `reconcile.run`, `reconcile.ack`, `archive.ack` | để trống |
| `backup run`, `backup kit check`, `restore verify` | `backup.run`, `backup.kit_check`, `restore.verify`, ghi cả khi không đạt | để trống |
| `notify add`, `update`, `test`, `retry`, `drop` | `notify.add` … `notify.drop` | tên kênh |
| `smoke setup`; `smoke` | `smoke.setup`; `notify.test`, `alert.close` | mã ngắn; tên kênh, mã cảnh báo |
| `migrate up`, `down` | `migrate.up` mỗi lượt chạy xong, `migrate.down` | để trống |
| `role create`, `update` | `role.create`, `role.update` | tên vai trò |
| `user create`, `password`, `role`, `disable`, `enable`, `unlock` | `user.create` … `user.unlock` | tên đăng nhập |

Lệnh nhờ `jobs` làm rồi chờ (`reconcile run`, `notify test`) `COMMIT` yêu cầu cùng dòng kiểm toán **rồi mới chờ**, vì `jobs` chỉ thấy yêu cầu sau `COMMIT` (`lease.Submit` rồi `Pending.Wait`; `notify.QueueTest` rồi `Await`). Thu hồi lần hai, `ack` khi không còn gì, `drop` khi không có tin chờ: không có dòng. Chỗ không ghi được, phải nói: `block --local` (dùng khi PostgreSQL chết); phần nằm ngoài PostgreSQL của `migrate`, `backup run`, `restore verify` không chung giao dịch; bước `migrate down` gỡ chính bảng kiểm toán thì chỉ còn dòng cảnh báo ở log.

`siemctl audit list [-last <n>]` và `siemctl audit verify` có luôn ở đợt này: chưa có trang `/admin` thì không có chỗ nào khác để xem. `verify` mới kiểm được chuỗi, và nói rõ là chưa so với bản sao ngoài. **Chỗ nó chưa thấy:** xoá vài dòng **cuối cùng**, hay tính lại cả chuỗi, bằng tài khoản quản trị PostgreSQL. Phần còn lại vẫn liền, nên chỉ bản sao ngoài (3A.3b) mới bắt được.

### 3.7 Trang web

| Đường | Quyền | Có gì |
|---|---|---|
| `GET /` | SignedIn | 303 về trang đầu: `/alerts`, trước ticket 07 là `/me` |
| `GET /login`, `POST /login` | Public | Form. `GET` không chạm PostgreSQL |
| `POST /logout` | SignedIn | Xoá phiên |
| `GET /alerts` | alerts.read | Ba thẻ Mới, Đã nhận, Đã đóng, kèm số đếm tối đa "999+"; 50 dòng mỗi trang |
| `GET /alerts/rows` | alerts.read, Passive | Phần bảng của trang đầu, cho việc tự hỏi lại |
| `GET /alerts/{id}` | alerts.read | Câu "vì sao", số liệu, nút nhận, form đóng |
| `POST /alerts/{id}/ack`, `/close` | alerts.triage | Đổi trạng thái rồi 303 về trang cảnh báo |
| `GET /me`, `POST /me/password`, `POST /me/sessions/close` | SignedIn | Phiên của tôi, đổi mật khẩu, đóng phiên khác |
| `GET /static/…` | Public | Một tệp CSS, một tệp JS, nhúng trong binary |

```text
┌ siem-go ─────────────── Cảnh báo ──────────────────── truc-1 · Đăng xuất ┐
│ [Mới 3]  [Đã nhận 1]  [Đã đóng 999+]            tự cập nhật mỗi 15 giây  │
│ MỨC  LÚC                   LUẬT          AI / CÁI GÌ       SỐ    NGUỒN   │
│ 4    28/12 09:06 +07:00    Dò mật khẩu   ip = 45.9.1.2     12    bastion │
└──────────────────────────────────────────────────────────────────────────┘
```

- **Danh sách.** `status` chọn thẻ (mặc định `new`); 50 dòng một trang, đường "Cũ hơn" mang `after=<micro giây>.<mã cảnh báo>` của dòng cuối. Con trỏ không ký: nó chỉ là chỗ bắt đầu đọc, và câu đọc nào cũng lọc theo phạm vi của người xem. Tham số sai là trang 400. Chỉ trang đầu tự hỏi lại; trang sau mà tự đổi thì dòng đang đọc trượt đi.
- **Phần tự hỏi lại gồm cả thẻ và số đếm,** không chỉ bảng: số đếm cũ cạnh bảng mới thì không tin được cái nào. Cả hai dùng một mẫu con tên `rows`.
- **REST và web gọi chung một chỗ.** `api.Triage` mở giao dịch, đổi cảnh báo, ghi kiểm toán, commit; `api.CheckClose` kiểm kết luận và ghi chú. Hai bên chỉ khác cách đọc yêu cầu và cách trả lời.
- **Trang một cảnh báo** hiện câu "vì sao", số liệu, và chỉ những nút mà vai trò và trạng thái cho phép. Gửi form thì:

  | Kết quả | Trả lời |
  |---|---|
  | Ghi được, hay làm lại đúng việc đã ghi | 303 về `/alerts/{id}` |
  | Thiếu kết luận, ghi chú quá 4.096 byte hay có NUL | 400, dựng lại trang, giữ chữ đã gõ |
  | Người khác đã đóng trước | 409, dựng trang ngay: ai đóng, lúc nào, kết luận gì, và ghi chú vừa gõ để chép. Không chuyển hướng vì chữ đó chỉ còn trong yêu cầu này |
  | Không có, sai dạng, hay ngoài phạm vi | 404, cùng một trang |

  Ô chữ của trình duyệt gửi chỗ xuống dòng thành CR LF; web đổi về LF để cùng một ghi chú qua hai cửa là cùng một chuỗi. Byte không phải UTF-8 thành `U+FFFD`, như đường JSON.
- **Dựng trang vào bộ đệm trước,** nên lỗi giữa mẫu thành trang 500 chứ không phải nửa trang.
- **Ký tự giấu mặt.** Trước khi gửi, cả trang đi qua một bộ lọc: ký tự điều khiển, ký tự đảo chiều như U+202E, ký tự độ rộng bằng không đổi thành dấu thấy được, ví dụ `⟨U+202E⟩`. `html/template` không làm việc này (đã thử: nó để nguyên U+202E và mã ESC). Lọc cả trang chứ không từng giá trị, nên không có giá trị nào bị quên; mẫu của ta không dùng ký tự nào trong số đó. Một ngoại lệ: ô chữ trả lại đúng cái người đó vừa gõ trong form bị từ chối, vì lọc thì gửi lại là lưu cả dấu `⟨U+FE0F⟩` thay cho ký tự (`⚠️` có một ký tự như vậy).
- **JavaScript:** khoảng 30 dòng, mỗi 15 giây lấy `/alerts/rows` khi thẻ đang mở và thay phần bảng. Thấy bị chuyển về `/login` (hay 403) thì tải lại trang; không lấy được thì giữ bảng cũ và nói rằng nó cũ. Tắt JavaScript thì mọi thứ khác vẫn chạy.
- Đợt này chưa có `/search`, nên trang cảnh báo hiện câu truy vấn và khoảng giờ dạng chữ để chép. Không in sẵn một lệnh `siemctl query` hoàn chỉnh: giá trị trong đó do kẻ tấn công đặt, và người ta sẽ dán nó vào shell.

### 3.8 Giờ theo múi giờ của bản cài

Phần của [ADR-0048](../adr/0048-mot-mui-gio-cho-ban-cai.md) mà đợt 1 cần: cột `siem.install.time_zone`, lệnh `siemctl install timezone <tên> [-if-unset]`, và mọi chỗ in giờ cho người (web, câu "vì sao" trên web, thư, tin) dạng `28/12 09:06 +07:00`. `NULL` là chưa khai, tức UTC, in `+00:00`.

- **Gói `platform/localtime`** là chỗ duy nhất đọc tên múi giờ và viết dạng đó. Bảng IANA nhúng trong binary (`time/tzdata`), vì image không có `/usr/share/zoneinfo`. `Local` và `localtime` bị từ chối: đó là giờ của máy đang chạy. Tên hỏng chỉ vào được bảng bằng SQL tay; chỗ hiện giờ khi đó dùng UTC, vì giờ nào cũng kèm độ lệch nên không ai bị lừa.
- **Web:** giá trị đi cùng câu tra phiên (mục 3.4), nên đổi là trang kế tiếp đã đúng, không có bản nhớ nào để cũ. Hai mốc để chép trên trang một cảnh báo là RFC 3339 theo múi đó, độ lệch bằng số.
- **Thư, Telegram, Slack:** `jobs` đọc múi giờ ngay trong câu nhận tin. Câu chữ của sự cố do `monitor` và `detect` viết sẵn có mốc RFC 3339; các mốc đó được đổi lúc dựng tin.
- **Không đổi một byte:** JSON của REST (kể cả `reason`), thân webhook (mang cả tiêu đề, thân tin và dữ liệu, và bên nhận là máy), kiểm toán, bản lưu, đầu ra của `siemctl`. Cửa sổ của luật chia theo UTC, nên `alert_id` không đổi.
- **Đổi** bằng `siemctl`, có dòng kiểm toán `install.timezone` với `from` và `to`. Tên sai bị từ chối trước khi nối database.
- **Bản cài mới:** `setup.sh` ghi múi giờ của máy vào `compose.env` (`SINGLE_TIME_ZONE`), `up.sh` khai nó bằng `-if-unset`, nên không đè giá trị người vận hành đã chọn; khai hỏng thì cảnh báo chứ không chặn việc lên. Bản cài đang chạy có `compose.env` không có dòng đó, nên không tự đổi.

Phần "in ra luật có dùng hàm giờ" của ADR chưa có gì để in, vì các hàm đó là của đợt 2.

### 3.9 Tài khoản `siem_api` và bản cài đang chạy

- `bootstrap.sql` thêm role `siem_api`; `pgmigrate.ServiceRoles` thêm nó, nên `migrate up` đòi `SIEM_PASSWORD_SIEM_API`.
- `api.postgres_dsn` thành **bắt buộc**. Hôm nay để trống thì nó dùng nhờ `siem_app`; giữ như vậy thì thiếu cấu hình sẽ thành lỗi "không có quyền" khó hiểu lúc chạy.
- Bản cài cũ chưa có mật khẩu này: `install-key.sh` đổi thành `missing-secrets.sh`, thêm mọi bí mật còn thiếu, không bao giờ thay cái đang có.
- **Phiếu khôi phục không thêm mục nào.** ADR-0046 đoán là có. Dựng lại trên máy mới thì `setup.sh` sinh mật khẩu mới và `migrate up` đặt lại cho từng role; `siem_app` hôm nay cũng không có trên phiếu.
- `siem_app` **còn** sửa được trạng thái cảnh báo cho tới 3A.1c. Thu quyền đó trong đợt này thì `migrate up` làm hỏng nút đóng của bản đang chạy, và quay về bản cũ là hỏng hẳn. Mở rộng trước, thu hẹp ở lần nâng sau.

### 3.10 Lỗi của API bằng tiếng Anh

[Quy tắc code mục 7](../quy-tac-code.md#7-tên-gói-và-comment) và G3A-19 nói thông báo lỗi của API là tiếng Anh. Trước ticket 04, mã viết `title`, `detail` bằng **tiếng Việt** ở cả `api` lẫn cửa nhận: sai so với quy tắc, và kế hoạch 3A đã tả nhầm là đang có. Ticket 04 đổi cả hai sang tiếng Anh. Client không vỡ: hợp đồng là trường `type`. Web dịch theo `type`.

Thêm ba mã: `urn:siem:problem:forbidden` (403), `urn:siem:problem:too-many-requests` (429) và `urn:siem:problem:wrong-host` (421, `Host` không phải tên loopback). Hai lời từ chối xảy ra **trước** bảng đường, là `Host` lạ và yêu cầu từ trang khác, trả `problem+json` cả ở đường của web: người bị chúng không phải người đang dùng trang của siem-go.

## 4. Dữ liệu

Năm migration, đã chạy trên PostgreSQL 18.7 sau 15 migration đang có, mỗi tệp hai lần liền.

```sql
-- bootstrap.sql: role siem_api LOGIN, cùng cách với siem_app
-- 00016_quyen_api.sql
GRANT USAGE ON SCHEMA siem TO siem_api;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM siem_app;
GRANT SELECT ON siem.install, siem.alerts TO siem_api;
GRANT UPDATE (status, verdict, note, acknowledged_at, closed_at, updated_at) ON siem.alerts TO siem_api;

-- 00017_kiem_toan.sql
CREATE TABLE IF NOT EXISTS siem.audit_log (
    seq        bigint      PRIMARY KEY CHECK (seq > 0),       -- không dùng identity: ROLLBACK làm nó thủng lỗ
    at         timestamptz NOT NULL,
    actor      text        NOT NULL CHECK (actor <> ''),
    action     text        NOT NULL CHECK (action ~ '^[a-z]+(\.[a-z_]+)+$'),
    object     text        NOT NULL,
    result     text        NOT NULL CHECK (result IN ('ok', 'denied')),
    client_ip  inet,
    request_id text        NOT NULL,
    detail     text        NOT NULL CHECK (octet_length(detail) <= 16384), -- chữ, không jsonb: jsonb xếp lại khoá, băm lệch. 00022 nâng trần lên 65536 (LLD 08)
    prev_hash  bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash       bytea       NOT NULL CHECK (octet_length(hash) = 32)
);
GRANT SELECT, INSERT ON siem.audit_log TO siem_api;
GRANT SELECT ON siem.audit_log TO siem_app;                    -- 3A.3b đẩy bản sao ra ngoài

-- 00018_nguoi_dung.sql
CREATE TABLE IF NOT EXISTS siem.roles (
    role_id     text    PRIMARY KEY CHECK (role_id ~ '^[a-z][a-z0-9-]{1,31}$'),
    permissions text[]  NOT NULL,                              -- rỗng khi builtin: quyền nằm trong mã Go
    source_ids  text[]  CHECK (source_ids IS NULL OR array_position(source_ids, NULL) IS NULL), -- NULL: mọi nguồn
    builtin     boolean NOT NULL DEFAULT false
);
INSERT INTO siem.roles (role_id, permissions, builtin)
VALUES ('admin', '{}', true), ('analyst', '{}', true), ('viewer', '{}', true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS siem.users (
    user_id       uuid        PRIMARY KEY,
    login         text        NOT NULL UNIQUE CHECK (login ~ '^[a-z][a-z0-9._-]{1,63}$' AND login <> 'unknown'),
    role_id       text        NOT NULL REFERENCES siem.roles,
    password_hash text,
    failed_logins integer     NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    retry_at      timestamptz,
    disabled_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON siem.roles, siem.users TO siem_api;
GRANT UPDATE (password_hash, failed_logins, retry_at) ON siem.users TO siem_api;

-- 00019_phien.sql
CREATE TABLE IF NOT EXISTS siem.sessions (
    token_sha256 bytea       PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    user_id      uuid        NOT NULL REFERENCES siem.users,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    client_ip    inet,
    user_agent   text        NOT NULL DEFAULT '' CHECK (octet_length(user_agent) <= 256)
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON siem.sessions (user_id, created_at);
GRANT SELECT, INSERT, DELETE ON siem.sessions TO siem_api;
GRANT UPDATE (last_seen_at) ON siem.sessions TO siem_api;

-- 00020_mui_gio.sql
ALTER TABLE siem.install ADD COLUMN IF NOT EXISTS time_zone text CHECK (time_zone <> '');
```

Cột của OIDC, mã hai lớp và tài khoản khẩn cấp trong DDL của kế hoạch thêm ở đợt 4, cùng mã dùng chúng.

Đã thử từng quyền bằng cách đăng nhập thật: `siem_app` không đọc được người và phiên; không role nào sửa, xoá hay `TRUNCATE` được kiểm toán; bảng mới quên `GRANT` thì cả hai role đều bị từ chối; `siem_api` không sửa được `event_count` của cảnh báo.

## 5. Trần

| Trần | Giá trị | Chạm thì | Số này từ đâu |
|---|---|---|---|
| Phiên: không dùng; tổng | 60 phút; 12 giờ | Về trang đăng nhập | Kế hoạch |
| Phiên của một người | 20 | Xoá cái cũ nhất | Đoán |
| Băm mật khẩu cùng lúc; chờ tới lượt | 2; 2 giây | 503 kèm `Retry-After` | Đo ở mục 3.0. Kế hoạch ghi 4 |
| Sai liên tiếp một tài khoản | Từ lần 5: 1, 2, 4… tối đa 60 giây | Câu 401 chung | Kế hoạch |
| Sai từ một địa chỉ | Từ lần 20 trong 10 phút, cùng cách lùi | 429 kèm `Retry-After` | Đoán: cả văn phòng chung một địa chỉ |
| Địa chỉ được nhớ | 10.000 | Bỏ cái cũ nhất | Đoán |
| Mật khẩu | 15 tới 128 ký tự | Từ chối | NIST khi chỉ có mật khẩu; 128 là người viết chọn |
| Thân form | 8 KiB; riêng form đóng 13 KiB | 413 | Ghi chú tối đa 4 KiB, và trình duyệt mã hoá một byte ngoài ASCII thành ba ký tự |
| Dòng "bị từ chối" trong kiểm toán | 5 mỗi cặp, 200 cả `api`, mỗi 10 phút | Cộng vào dòng tổng | Kế hoạch; 200 là đoán |
| `detail` của một dòng kiểm toán | 64 KiB (16 KiB trước migration 00022, LLD 08) | Lỗi, thao tác bị huỷ | Người viết chọn |
| Giữ khoá kiểm toán mà không làm gì | 10 giây | PostgreSQL cắt kết nối | Đoán |
| Số đếm trên thẻ | 1.000 | Hiện "999+" | Đọc tối đa 1.000 dòng khớp |
| Nguồn trong một vai trò | 500 | Từ chối lúc tạo | Đoán |

Bảng `siem.audit_log` **không** có trần: khoảng 0,4 KB mỗi dòng, nghìn dòng một ngày là 150 MB một năm. Dọn nó thì chuỗi mất gốc; xét lại khi có bản sao ngoài (3A.3b).

## 6. Khi lỗi

| Tình huống | Người dùng thấy | Bên trong |
|---|---|---|
| PostgreSQL chết | Trang 503 tĩnh, `/v1/` trả 503. Cookie còn nguyên, PostgreSQL sống lại là dùng tiếp | Không bao giờ 401: 401 làm trình duyệt bỏ phiên. `/readyz` vẫn 200 |
| PostgreSQL chết giữa lúc `COMMIT` | 503 | Có thể đã ghi. Bấm lại an toàn: đóng y như cũ thì không đổi gì và không có dòng thứ hai |
| Không ghi được kiểm toán | 503, trạng thái không đổi | Chung giao dịch |
| Một tiến trình treo khi giữ khoá kiểm toán | Thao tác khác chờ, 5 giây thì 503 | Sau 10 giây PostgreSQL cắt nó |
| ClickHouse, Kafka chết | Web chạy bình thường | Đợt này không chạm tới chúng |
| Khởi động khi PostgreSQL chưa lên | 503 | `verify` chờ như hôm nay; nay nó thử đọc thêm bảng người và kiểm toán |
| Thiếu `api.postgres_dsn`, hoặc `Route` thiếu `Perm` | Tiến trình không khởi động, nêu tên | |
| Khôi phục từ bản sao lưu | Người bị khoá **sau** lúc sao lưu lại vào được | Phải ghi vào tài liệu khôi phục: xem lại `siemctl user list` |

## 7. Quan sát

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `siem_alert_api_request_seconds` | thêm `route` là mẫu đường | Số giá trị có hạn, vì lấy từ bảng `Route`. Giữ tên cũ dù nay gồm cả web |
| `siem_login_total` | `result` = `ok`, `denied`, `throttled`, `busy`, `error` | |
| `siem_audit_append_seconds` | | Từ lúc xin khoá tới lúc chèn xong hay hỏng. Chỉ `api` phơi; dòng do `siemctl` ghi không được đo |

Log INFO một dòng mỗi yêu cầu như hôm nay, thêm `route` và người làm. Không bao giờ log cookie, token, mật khẩu, hay tên đăng nhập không có thật.

## 8. Chuyển đổi từ mã hiện có

Mỗi dòng một ticket, chạy thử được, cây xanh sau mỗi dòng.

| Ticket | Việc | Lát |
|---|---|---|
| 01 | Role `siem_api`, bỏ quyền mặc định, `api.postgres_dsn` bắt buộc; bản cài cũ tự có mật khẩu mới | 3A.1b |
| 02 | Gói `audit`; mọi lệnh `siemctl` đổi dữ liệu ghi một dòng; `siemctl audit list`, `verify` | 3A.3a |
| 03 | Gói `auth`: vai trò, người, mật khẩu; `siemctl role`, `siemctl user`; quản trị viên cuối | 3A.1a |
| 04 | `Route`, `Mount`, `Principal`, `Scope` cho REST đang có; nhận và đóng có kiểm toán; lỗi API tiếng Anh | 3A.1b |
| 05 | Phiên, khung web, `/login`, `/logout`, `/me` để xem | 3A.1a, 3A.6a |
| 06 | Chống đoán mật khẩu; gộp dòng kiểm toán của lần sai | 3A.1a |
| 07 | `/alerts`: thẻ, số đếm, tự hỏi lại, bộ lọc ký tự giấu mặt | 3A.6a |
| 08 | `/alerts/{id}`: vì sao, nhận, đóng | 3A.6a |
| 09 | `/me`: đổi mật khẩu, đóng phiên khác | 3A.6a |
| 10 | Múi giờ của bản cài | ADR-0048 |
| 11 | Bật trên bản cài hằng ngày | |

Kế hoạch dự kiến 9 ticket. Thêm hai: múi giờ chưa có lát nào nhận, và lần nâng bản cài hằng ngày.

Giữa 05 và 06, trang đăng nhập đã có trần băm và đếm theo tài khoản, nhưng chưa đếm theo địa chỉ. Nó chỉ nghe loopback và chỉ có ở lab, nên chấp nhận được trong một ticket.

## 9. Test

| Kiểm | Tên | Ticket |
|---|---|---|
| `siem_app` không ghi được người, phiên, token, kênh; bảng mới không ai có quyền | `TestRoles_AppCannotWriteUsers_T05`, `TestRoles_NewTableHasNoGrants_T05` | 01, 03 |
| Bản cài sinh trước ticket 01 lên bản mới được, bí mật cũ giữ nguyên | `scripts/single-config-check.sh` | 01 |
| Không ai sửa, xoá, `TRUNCATE` được kiểm toán | `TestAudit_NoUpdateDelete_T07` | 02 |
| Sửa một dòng giữa, xoá một dòng, đổi chỗ hai dòng: `verify` chỉ đúng `seq` | `TestAudit_TamperedRow_T07` | 02 |
| 50 bên cùng ghi, qua hai pool | `TestAudit_ConcurrentAppend` | 02 |
| Công thức băm không đổi; tách trường khác nhau ra băm khác nhau | `TestAudit_HashGolden_T07` | 02 |
| Kẻ giữ khoá bị treo thì bị cắt | `TestAudit_FrozenHolder` | 02 |
| Lệnh `siemctl` nào đổi dữ liệu cũng có dòng; lệnh hỏng thì không | `TestSiemctl_EveryMutationAudited` | 02 |
| Hai quản trị khoá nhau cùng lúc | `TestUsers_LastAdmin_Nano17` | 03 |
| Mật khẩu NFC và NFD là một; băm có tham số quá lớn bị từ chối | `TestPassword_Normalised`, `TestPassword_HugeParams_T50` | 03 |
| Chỉ `Mount` chạm mux; thiếu `Perm` hay `Action` thì không khởi động | `TestRoutes_OnlyMountTouchesMux`, `TestMount_Refuses` | 04 |
| Từng đường: không danh tính, vai trò rỗng | `TestRoutes_EveryRouteDenied` | 04 |
| Người xem `bastion` không thấy cảnh báo góp từ `bastion` và `web`: danh sách, số đếm, URL, nhận, đóng | `TestAlerts_AllSourcesRequired_Nano16` | 04, 07, 08 |
| `Scope` zero không thấy gì | `TestScope_ZeroSeesNothing` | 04 |
| Mỗi đường đổi trạng thái đúng một dòng; làm lại không đổi gì thì không có dòng | `TestAudit_EveryMutatingRoute` | 04 |
| Khoá người, đổi vai trò: yêu cầu kế tiếp đổi theo | `TestSession_DisabledNextRequest_INV09` | 05 |
| Hết 60 phút, hết 12 giờ; trang tự hỏi lại không kéo dài phiên | `TestSession_Limits`, `TestSession_PassiveDoesNotExtend` | 05, 07 |
| PostgreSQL chết: 503, sống lại thì phiên cũ dùng được | `TestAuth_PostgresDown` | 05 |
| Yêu cầu từ trang khác, `Host` lạ, `next` trỏ ra ngoài | `TestWeb_CrossSitePost_T49`, `TestWeb_ForeignHost_T49`, `TestLogin_NextStaysInside_T49` | 05 |
| 200 đăng nhập cùng lúc: RAM tăng dưới 200 MiB | `TestLogin_HashFlood_T50` | 05 |
| 100 lần sai cùng lúc, đúng 5 lần được thử; tên lạ và tên thật cùng câu trả lời, cùng thời gian | `TestLogin_ParallelGuesses_T50`, `TestLogin_SameAnswer_T50` | 05, 06 |
| Một địa chỉ thử nhiều tên; 10.000 lần sai chỉ thành vài dòng kiểm toán, không có tên lạ | `TestLogin_Spray_T50`, `TestAudit_FailuresFolded` | 06 |
| CSP ở mọi đường; chuỗi độc ở mọi trang, đọc lại bằng `x/net/html` | `TestWeb_CSPOnEveryRoute_T04`, `TestWeb_EvilStrings_T04` | 05, 07, 08 |
| Tắt JavaScript vẫn đăng nhập, đóng được | `TestWeb_WorksWithoutScript` | 08 |
| Hai người đóng cùng lúc: người thua thấy ai đã đóng và là gì | `TestWeb_CloseConcurrently`, `TestWeb_AlreadyClosed` | 08 |
| Người chỉ được xem không có nút, gửi thẳng thì 403 | `TestWeb_ViewerCannotTriage` | 08 |
| Giờ luôn có độ lệch; đổi múi giờ thì `alert_id` không đổi | `TestReason_ShowsOffset` (ở `alert`, `web`, `notify`), `TestRule_WindowIgnoresTimeZone_INV05` | 10 |
| Đổi múi giờ thì trang và thư kế tiếp đúng ngay; tên sai bị từ chối; `-if-unset` không đè | `TestWeb_TimeZoneFromInstall`, `TestNotify_InstallTimeZone`, `TestSiemctl_InstallTimezone` | 10 |
| Thân webhook không đổi một byte | `TestWebhook_BodyUnchanged` | 10 |
| Bản cài mới mang múi giờ của máy, bản đang chạy không tự đổi | `scripts/single-config-check.sh` | 10 |
| Nâng từ bản có dữ liệu cũ, rồi khôi phục thử trên lược đồ mới | `make single-check`, `make recovery-test` | 01, 11 |

`TestE2E_BrowserPath` chờ đợt 2, khi có trang xem sự kiện. Trong đợt 1, mỗi ticket có trang thì tôi mở nó bằng trình duyệt thật trước khi báo xong.

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| JWT thay cho phiên trong bảng | Không thu lại được ngay (INV-09), trừ khi thêm một bảng thu hồi, tức lại là phiên |
| Mã chống giả mạo (CSRF token) trong từng form | `http.CrossOriginProtection` làm được mà không phải nhớ thêm nó ở mỗi form |
| Khoá hẳn tài khoản sau N lần sai | Ai biết tên bạn cũng khoá được bạn. Chậm dần vẫn chỉ cho 1.440 lần đoán một ngày |
| Tính băm kiểm toán bằng trigger trong PostgreSQL | `verify` phải viết lại đúng công thức đó bằng Go, hai nơi lệch nhau là báo gãy oan |
| `SERIALIZABLE` thay cho khoá advisory | 50 bên cùng ghi thì gần như ai cũng bị bắt làm lại |
| Quyền của vai trò dựng sẵn nằm trong bảng | Mỗi quyền mới phải kèm một migration, quên là `admin` thiếu quyền |
| Lọc ký tự giấu mặt ở từng giá trị trong mẫu | Quên một chỗ là hở, và không trình biên dịch nào thấy |
| Trang tự tải lại bằng `<meta refresh>` | Mất chữ đang gõ dở |

## 11. Nợ và việc còn mở

- **TD-04** còn tới 3A.1c: token tĩnh, khoá ký con trỏ sinh theo tiến trình.
- Thu quyền ghi `verdict`, `note`, `closed_at` của `siem_app` ở 3A.1c (mục 3.9). Nó **giữ** `status`, `acknowledged_at`, vì [ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md) bắt `jobs` đưa cảnh báo đã nhận về "mới". Hai `CHECK` của bảng chặn phần còn lại; đã thử trên PostgreSQL 18.7 ngày 27/12/2026: về "mới" được, đóng, mở lại và sửa kết luận đều bị từ chối. Cái mất: chiếm được `jobs` thì vẫn đánh dấu "đã nhận" được một cảnh báo mới.
- Khôi phục từ bản sao lưu làm chuỗi kiểm toán quay về dòng cũ rồi viết tiếp, trong khi bản sao ngoài đã có những `seq` đó. 3A.3b phải phân biệt chuyện này với bị sửa.
- Có TLS (3A.6d) thì đổi tên cookie sang tiền tố `__Host-`: mọi người đăng nhập lại một lần.

## 12. Chín chỗ kế hoạch không nói

Hoặc tôi làm khác kế hoạch. ddevtk đã đồng ý ngày 27/12/2026.

| # | Chỗ | Được | Cái mất |
|---|---|---|---|
| A | Token tĩnh sống tới 3A.1c, làm được như hôm nay (mục 3.2) | Script đang dùng không gãy | **Yếu hơn:** tới lúc đó vẫn có đường đóng cảnh báo mà không biết ai. Để trống `api.token` là tắt được ngay |
| B | Băm 2 lần cùng lúc, kế hoạch ghi 4 (mục 3.0) | RAM thêm khoảng 110 MiB thay vì 210, trên container 1 GB | Hơn 170 người đăng nhập trong 2 giây thì có người nhận 503 |
| C | Một câu trả lời cho mọi kiểu đăng nhập hỏng (mục 3.4) | Người lạ không biết tên nào có thật | Bạn gõ **đúng** mật khẩu trong lúc tài khoản đang bị chậm vẫn thấy câu đó |
| D | Không khoá hẳn tài khoản, chỉ chậm dần | Không ai khoá được bạn từ ngoài | Khác khuyến nghị NIST là tối đa 100 lần liền; bù bằng 15 ký tự và 1.440 lần một ngày |
| E | Không có danh sách mật khẩu đã lộ (mục 3.5) | Không nhúng thêm tệp lớn | **Yếu hơn:** một câu 15 ký tự từng bị lộ vẫn được nhận. NIST đòi có danh sách này. Thêm sau được |
| F | Tên không có thật ghi là `unknown` (mục 3.6) | Mật khẩu gõ nhầm ô không nằm mãi trong kiểm toán | Không biết kẻ tấn công đã thử những tên nào |
| G | Vai trò tự tạo không tự nhận quyền mới (mục 3.3) | Không ai được thêm quyền mà không có người cho | Đợt 2 có tìm kiếm, bạn phải chạy lại `role update` cho từng vai trò tự tạo |
| H | `siem_app` còn sửa được trạng thái cảnh báo thêm một đợt (mục 3.9) | Nâng cấp và quay lui không hỏng nút đóng | Tới 3A.1c, chiếm được `jobs` thì đóng được cảnh báo. Sau đó còn phần ghi ở mục 11 |
| I | Đổi lỗi API sang tiếng Anh (mục 3.10) | Mã khớp quy tắc | Ai đang đọc `title` bằng mắt thì thấy chữ khác |
