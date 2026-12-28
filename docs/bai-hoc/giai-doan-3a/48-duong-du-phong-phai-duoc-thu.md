# Bài 48: Đường dự phòng không ai thử thì coi như không có

## 1. Ticket này làm gì

Đợt sau, người trực đăng nhập qua nhà cung cấp danh tính (Keycloak, Entra…), và đúng ngày bên đó chết thì không ai vào được SIEM. **Tài khoản khẩn cấp** là đường dự phòng: một quản trị tạo sẵn, cất đi, chỉ dùng lúc đó. Một đường vào đứng ngoài mọi thứ khác cũng là một cửa sau, nên mỗi lần dùng đều được báo ra mọi kênh, và nó không tự sinh thêm đường được: không đổi vai trò, không gỡ mã hai lớp, không có khoá API.

```bash
export SIEM_INSTALL_KEY=…                       # khoá TOTP được niêm bằng khoá bản cài
bin/siemctl user create -emergency khan-cap     # in một lần: mật khẩu, khoá TOTP, 10 mã khôi phục
# Đăng nhập ở web bằng bộ vừa in, rồi:
bin/siemctl audit list -last 3                  # dòng auth.login có "emergency": true
```

Các kênh nhận tin này:

```text
[siem-go] GẤP: tài khoản khẩn cấp khan-cap vừa đăng nhập từ 203.0.113.9

tài khoản khẩn cấp khan-cap vừa đăng nhập từ 203.0.113.9

Xảy ra lúc 2026-12-29T02:10:05Z.
Nếu không ai trong nhóm vừa làm việc này, coi như tài khoản đã lộ: khoá nó bằng siemctl user disable.
Xem sổ kiểm toán: siemctl audit list
```

Chạy các bài thử:

```bash
go test -count=1 -run 'TestCompose$|TestWeb_Admin|TestWeb_RemoveTOTP' ./internal/notify/ ./internal/web/
# Trên PostgreSQL thật (cần make lab-up):
go test -count=1 -tags integration -run Emergency ./internal/auth/ ./internal/app/ ./internal/siemctl/
```

Điều ticket này **không** chặn: người biết tên tài khoản khẩn cấp gõ sai liên tục thì giữ được nó trong trạng thái phải chờ, đúng lúc bạn cần nó (TD-66). Đặt tên khó đoán.

## 2. Đi theo một đầu vào

`khan-cap` gõ đúng mật khẩu ở `/login`. Người có mã hai lớp chưa được phiên, chỉ được một bước chờ ([bài 3A-47](47-totp.md)). Rồi gõ sáu số, và `CompleteLogin` chạy:

```go
// internal/auth/twofactor.go, trong audit.Do: tất cả dưới đây là MỘT giao dịch
spend(ctx, tx, …)                       // mã đã dùng, xoá số lần sai
DELETE FROM siem.login_steps …          // bước chờ chết
addSession(…, passedNow)                // phiên mới, chưa COMMIT
row := tx.QueryRow(ctx,
    "UPDATE siem.users SET last_login_at = now() WHERE user_id = $1 RETURNING emergency", account.id)
row.Scan(&emergency)                    // true với khan-cap, false với truc-1
detail := map[string]any{"second_factor": "totp"}
if emergency {                          // truc-1: bỏ qua cả khối
    detail["emergency"] = true
    if err := a.raise(ctx, tx, EmergencyUse{Login: "khan-cap", ClientIP: 203.0.113.9}); err != nil {
        detail["alarm"] = "failed"      // chỉ khi xếp tin hỏng
    }
}
return audit.Entry{Action: "auth.login", Detail: detail}, nil   // rồi Append và COMMIT
```

`raise` chạy hàm báo trong một savepoint:

```go
// internal/auth/emergency.go
return pgdb.Transact(ctx, tx, func(sp pgx.Tx) error {   // tx là giao dịch → SAVEPOINT
    return a.alarm(ctx, sp, use)                         // app: notify.TellIssues → INSERT INTO siem.outbox
})                                                       // nil: RELEASE; lỗi: ROLLBACK TO SAVEPOINT
```

Hàm báo do `app` nối vào:

```go
// internal/app/tell.go
notify.TellIssues(ctx, tx, []notify.Issue{{
    ID: uuid.New(),                        // mỗi lần vào một mã mới, nên không bị ON CONFLICT nuốt
    Key: "emergency-login:khan-cap",
    Urgent: true,                          // gấp: kênh chỉ-nhận-việc-gấp cũng nhận
    Why: notify.WhyEvent,                  // chuyện một lần, không có sự cố nào để mở ra xem
    Text: "tài khoản khẩn cấp khan-cap vừa đăng nhập từ 203.0.113.9",
}})
```

Đến đây chưa có gì ra khỏi máy. Sau COMMIT, vòng gửi của `jobs` thấy dòng trong `siem.outbox` và gửi ([bài 2-31](../giai-doan-2/31-outbox.md)). Nhờ vậy:

- kênh treo không làm chậm người đang vội đăng nhập;
- kênh hỏng thì tin nằm lại và được gửi lại;
- tiến trình chết ngay sau COMMIT thì tin vẫn còn;
- giao dịch lùi thì không có phiên **và** không có tin.

### Khi xếp tin hỏng

Giả sử câu `INSERT` vào `outbox` lỗi (một quyền bị thu nhầm). Với PostgreSQL, **một câu lỗi làm hỏng cả giao dịch**: mọi câu sau, kể cả `COMMIT`, đều bị từ chối. Không có savepoint thì lỗi ở tin làm mất luôn phiên, tức đường dự phòng chết vì chuông báo hỏng. Có savepoint thì chỉ phần sau savepoint bị lùi:

```json
{"alarm":"failed","emergency":true,"second_factor":"totp"}
```

### Lời nhắc 90 ngày

Mật khẩu cất nhầm chỗ, khoá bản cài đã đổi, đồng hồ máy lệch: chỉ biết khi thử. Việc nền `emergency-check` (mỗi giờ) hỏi:

```go
// internal/app/jobs.go
logins, _ := users.UntriedEmergencies(ctx, now().Add(-auth.EmergencyUntriedAfter))  // giờ giả + 91 ngày → ["khan-cap"]
// mỗi tên một lease.Problem không gấp → vòng việc nền mở sự cố, trang sức khoẻ hiện, kênh nhận
```

`jobs` chạy bằng `siem_app`, role **không** đọc được bảng người (chiếm được `ingest` hay `jobs` không được thấy băm mật khẩu). Migration `00037` mở một cửa sổ hẹp bằng khung nhìn:

```sql
CREATE OR REPLACE VIEW siem.emergency_accounts AS
    SELECT login, disabled_at IS NOT NULL AS disabled, coalesce(last_login_at, created_at) AS last_tried
    FROM siem.users WHERE emergency;
GRANT SELECT ON siem.emergency_accounts TO siem_app;
```

Khung nhìn chạy bằng quyền của chủ nó, nên `siem_app` thấy đúng ba cột của đúng những dòng đó.

Lời nhắc là một khoá báo động mới, nên nó nợ thêm hai thứ: một dòng trong [bảng báo động](../../van-hanh/bao-dong.md) và một kịch bản diễn tập làm nó kêu (`emergencyUntried` trong `internal/e2e/drill_test.go`). Quên một trong hai thì `TestAlarms_EveryOneCanFire` đỏ; bài này đỏ thật lúc viết ticket. Nó đọc mã bằng `go/ast` để tìm mọi `lease.Problem`, nên tin "vừa đăng nhập" (một `notify.Issue`, không phải sự cố) không nằm trong đó.

### Hình dạng do database giữ

```sql
CHECK (NOT emergency OR role_id = 'admin')
CHECK (NOT emergency OR totp_secret IS NOT NULL)
```

`SetRole`, `siemctl user mfa-remove` và nút gỡ mã ở `/me` không có `if emergency` nào. Câu `UPDATE` của chúng bị database từ chối, và `constraintError` đổi **tên ràng buộc** thành `ErrEmergency`. Đường code viết sau này cũng bị chặn như vậy, kể cả khi người viết không biết có tài khoản khẩn cấp.

Gỡ mã phải bị chặn vì một quản trị không có mã sẽ được mời đăng ký mã ở lần đăng nhập kế: ai cầm mật khẩu lúc đó gắn điện thoại của mình vào.

## 3. Khái niệm Go mới

### Kiểu hàm làm phụ thuộc

```go
// internal/auth/emergency.go
type Alarm func(ctx context.Context, tx pgx.Tx, use EmergencyUse) error

func NewAuthenticator(db DB, denials Denials, key secretbox.Key, alarm Alarm) *Authenticator
```

`auth` không được import `notify` (`depguard` giữ chiều phụ thuộc), nên nó khai **hình dạng** của thứ nó cần và `app` đưa vào. Với một việc duy nhất thì kiểu hàm gọn hơn interface một phương thức. So với NestJS: gần như provider với token và `useFactory`, nhưng không có container; `app` gọi constructor bằng tay, và quên truyền là thấy ngay ở chữ ký.

Bẫy: gọi một biến hàm `nil` là panic. `raise` kiểm `a.alarm == nil` trước. Bản `api` chỉ đọc khoá và phiên truyền `nil`; nếu trang đăng nhập bị nối nhầm `nil` thì người vẫn vào được, còn kiểm toán ghi `"alarm": "failed"`. `TestRun_APIAnnouncesEmergencyLogin_T62` chạy target `api` thật để bắt đúng lỗi nối đó.

### Savepoint qua `pgx.Tx`

`Begin` trên một `pgx.Tx` không mở giao dịch thứ hai mà đặt một savepoint ([bài 3A-02](02-chuoi-bam.md)). `pgdb.Transact` nhận cả pool lẫn giao dịch, nên cùng một hàm làm được cả hai. TypeORM cũng làm vậy với transaction lồng nhau; khác ở chỗ trong Go bạn đưa `tx` đi bằng tham số, không có "giao dịch hiện tại" ẩn.

Bẫy: quên đưa `sp` cho hàm bên trong mà vẫn dùng `tx` thì savepoint vẫn đúng (cùng một kết nối), nhưng quên hẳn savepoint thì không có lỗi biên dịch nào, chỉ có test bắt được.

### Trường không xuất trong một kiểu xuất

```go
type EmergencyKit struct {
    Password, TOTPKey, URL logging.Secret   // siemctl in ra
    RecoveryCodes          []logging.Secret
    hash                   PasswordHash     // chỉ gói auth thấy
    secret                 []byte
}
```

Gói khác đọc được phần để in, nhưng không tự dựng được một bộ dùng được: `auth.EmergencyKit{Password: "de-doan"}` thiếu `hash` và `CreateEmergency` từ chối. TypeScript `private` là quy ước của lớp; Go giấu theo **gói**, nên mọi tệp trong `auth` đều thấy.

## 4. Vì sao không làm cách khác

**Gửi tin thẳng từ trang đăng nhập** (gọi Slack rồi mới trả phiên). Kênh treo 30 giây là người đang xử lý sự cố chờ 30 giây; gửi nền bằng goroutine thì tiến trình chết là mất tin, không ai biết. Hộp thư chờ đã giải cả hai.

**Chỉ ghi kiểm toán, không gửi tin.** Sổ kiểm toán đúng nhưng không ai mở nó lúc 2 giờ sáng. Cửa sau thành hữu dụng với kẻ tấn công chính vì không có gì kêu lên.

**Tạo tài khoản không kèm mã, để đăng ký ở lần vào đầu.** Ai nhặt được tờ giấy ghi mật khẩu trước lần đó thì gắn mã của họ, và người chủ thật bị khoá ngoài.

**Cho `siem_app` `SELECT` trên `siem.users`.** Một dòng `GRANT` thay cho khung nhìn, đổi lại `jobs` và `ingest` bị chiếm đọc được băm mật khẩu của mọi người.

## 5. Thử phá

Mỗi dòng là một chỗ sửa sai đã chạy thật; test đứng tên đỏ.

| Sửa sai | Test đỏ |
|---|---|
| Vào mà không gọi hàm báo | `TestEmergency_KitSignsIn_T62` |
| Gọi hàm báo không qua savepoint | `TestEmergency_BrokenAlarmStillLetsIn_T62` |
| Xếp tin hỏng thì trả lỗi đăng nhập | `TestEmergency_BrokenAlarmStillLetsIn_T62` |
| Báo cả khi người thường vào | `TestEmergency_OnlyItRaisesTheAlarm` |
| `app` không nối hàm báo vào trang đăng nhập | `TestRun_APIAnnouncesEmergencyLogin_T62` |
| Tin không gấp | `TestEmergencyAlarm_QueuesUrgentForEveryChannel_T62` |
| Bỏ ràng buộc "khẩn cấp là admin", hay "phải có mã" | `TestEmergency_KeepsItsShape_T62` |
| `CreateKey` không xét `Emergency` | `TestEmergency_KeepsItsShape_T62` |
| Đếm tài khoản khẩn cấp là quản trị còn lại | `TestEmergency_NotTheLastAdmin` |
| Khung nhìn lấy `created_at` thay vì giờ vào | `TestEmergency_Untried` |
| Ngưỡng nhắc 9 ngày thay vì 90 | `TestEmergencyCheck_RemindsAfter90Days` |
| Quên đưa `emergency-check` vào danh sách việc nền | `TestEmergencyAccount_ReminderFromRealJobs` |
| `siemctl` in thiếu một mã khôi phục | `TestUserCommands_Emergency_T62` |
| Trang quản trị vẫn hiện form đổi vai trò | `TestWeb_Admin_EmergencyAccount` |

## 6. Tự kiểm

1. Tin đã nằm trong `outbox` mà chưa gửi, tiến trình `api` chết. Tin có mất không?
2. Vì sao `ID` của tin là `uuid.New()` mỗi lần, mà tin về sự cố sức khoẻ thì dùng lại mã sự cố?
3. Bỏ savepoint, câu `INSERT` tin bị lỗi nhưng code bỏ qua lỗi và đi tiếp. Người đó có phiên không?
4. Người viết sau thêm một trang "hạ quyền hàng loạt" bằng `UPDATE siem.users SET role_id = 'viewer'`. Tài khoản khẩn cấp ra sao?
5. Vì sao lời nhắc 90 ngày không tính tài khoản đã bị khoá?

<details><summary>Đáp án</summary>

1. Không. Nó đã COMMIT cùng phiên, và vòng gửi nằm ở `jobs`, không ở `api`.
2. Khoá của `outbox` là (kênh, loại, `ref_id`). Sự cố được kể lại ở mỗi lượt nên phải cùng khoá để khỏi lặp; hai lần đăng nhập là hai chuyện.
3. Không. Sau câu lỗi, PostgreSQL từ chối mọi câu tiếp theo của giao dịch, kể cả câu ghi kiểm toán, nên đăng nhập hỏng.
4. Cả câu `UPDATE` bị từ chối vì ràng buộc `users_emergency_is_admin`. Trang đó hỏng rõ ràng thay vì lặng lẽ hạ quyền đường dự phòng.
5. Nó không còn là đường dự phòng. Nhắc người ta thử một cửa đã khoá chỉ làm lời nhắc thành tiếng ồn. Việc "không còn tài khoản khẩn cấp nào" được nhắc gấp khi bật OIDC (ticket 52).

</details>
