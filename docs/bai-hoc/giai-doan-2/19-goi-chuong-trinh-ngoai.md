# Bài 19. Gọi một chương trình khác

## 1. Ticket này làm gì

PostgreSQL quay về được một lúc bất kỳ trong 14 ngày, từ bản sao lưu nằm ngoài máy. Mỗi ngày một bản đầy đủ, và mỗi đoạn nhật ký ghi trước (WAL) rời máy ngay khi đóng.

```sh
make recovery-test
```

```text
--- PASS: TestBackup_PointInTime (26.18s)     ghi A, sao lưu, ghi B, xoá nhầm cả bảng → quay về giữa: có đủ A và B
--- PASS: TestBackup_IdleIsNotLate (29.76s)
--- PASS: TestBackup_StoreDown (84.46s)
```

siem-go không tự sao lưu. Nó gọi pgBackRest, chương trình mà người ta đã dùng nhiều năm cho việc này. Phần khó còn lại là gọi cho đúng.

## 2. Đi theo một đầu vào

Đầu vào: `siemctl backup run` trên một bản cài đã khai chỗ sao lưu. `PgBackRest.Backup` gọi ba lệnh, lệnh đầu đi qua `run`:

```go
cmd := exec.CommandContext(ctx, name, args...)
// name = "docker"
// args = exec --user postgres siem-go-single-postgres-1 pgbackrest --stanza=siem stanza-create
cmd.Env = append(os.Environ(), env...) // env rỗng ở đây
cmd.Stdout, cmd.Stderr = &stdout, &stderr
err := cmd.Run()                       // nil: chỗ của bản cài đã có trong kho
return stdout.Bytes(), nil
```

Rồi `backup --type=full`, ba giây. Rồi `info --output=json`:

```json
[{"backup":[{"label":"20261225-124005F","type":"full","error":false,"timestamp":{"start":1798202405,"stop":1798202408},
  "info":{"size":32336928,"repository":{"size":3856544}}}],"name":"siem","status":{"code":0,"message":"ok"}}]
```

`parseInfo` ra một `Backup{Label: "20261225-124005F", Size: 32336928, Bytes: 3856544}`: 32 MB trong máy, 3,9 MB trên kho.

Bây giờ kho đối tượng chết, và ta gọi lại `info`. pgBackRest vẫn **thoát 0**:

```json
[{"backup":[],"name":"siem","repo":[{"status":{"code":99,"message":"[HostConnectError] unable to get address for 'seaweedfs'"}}],
  "status":{"code":99,"message":"other"}}]
```

Chỉ nhìn mã thoát và danh sách thì đó là "chưa có bản sao lưu nào". `parseInfo` nhìn `status.code`, thấy 99, và trả lỗi mang lý do thật nằm ở `repo[].status`.

## 3. Khái niệm Go mới

**`exec.CommandContext` không qua shell.** Tham số là một mảng, đi thẳng tới chương trình. Tên container có dấu cách hay `;` cũng chỉ là một chuỗi. Giống `child_process.execFile`, không giống `exec` của Node.

**Lỗi có hai loại.** Chương trình chạy rồi thoát khác 0 thì lỗi là `*exec.ExitError`, có `ExitCode()`. Không chạy được (không có lệnh đó, thiếu quyền) thì là lỗi khác. `run` tách bằng `errors.AsType`, vì người đọc cần hai câu khác nhau.

**Hết hạn trông như bị giết.** `ctx` hết hạn thì Go gửi `SIGKILL`, và lỗi của `Run` là "signal: killed". Không ai đọc câu đó mà hiểu là "quá hai giờ". `run` hỏi `ctx.Err()` trước và trả `context.Cause(ctx)`.

**Giết con không giết cháu.** `ctx` huỷ thì tiến trình `docker` chết. `pgbackrest` trong container là con của `containerd`, không phải của ta, nên nó chạy tiếp. Ở đây không sao: pgBackRest tự khoá, lần gọi sau báo "đang có người chạy". Với chương trình khác thì phải nghĩ tới chuyện này trước.

**Bí mật không bao giờ nằm trên dòng lệnh.** `ps aux` cho mọi tài khoản trên máy đọc tham số của mọi tiến trình. Môi trường thì chỉ chủ tiến trình và root đọc được (`/proc/<pid>/environ` là 0400). Tệp 0400 thì tốt hơn nữa:

| Đường | Ai đọc được |
|---|---|
| `pgbackrest --repo1-cipher-pass=…` | ai cũng được, bằng `ps` |
| `docker run -e PASS=…` | thêm `docker inspect`, nằm mãi trong cấu hình container |
| biến môi trường của lệnh `docker compose` | chủ và root, trong vài giây |
| `/etc/pgbackrest/conf.d/secret.conf`, 0400, uid 70 | tiến trình cần nó, và root |

**Một kiểu hàm làm chỗ thay.** `type Command func(ctx, name, args...) ([]byte, error)`. Mã thật dùng `Exec`; bài thử đưa vào một hàm ghi lại lời gọi. Không cần interface khi chỉ có một hàm.

## 4. Vì sao không làm cách khác

- **`pg_dump` mỗi đêm.** Một lệnh là xong, nhưng mất máy lúc chiều thì mất cả ngày cảnh báo. WAL rời máy mỗi phút.
- **Chép thư mục dữ liệu.** Chép lúc PostgreSQL đang ghi thì ra một thứ không mở được. Dừng nó mỗi đêm thì không ai muốn.
- **Để `jobs` tự gọi.** `jobs` sẽ phải cầm quyền điều khiển Docker, tức là quyền root trên máy. Ai chiếm được `jobs` thì chiếm được cả máy. systemd gọi `siemctl`, và `jobs` chỉ nhìn `pg_stat_archiver`.
- **Báo động khi lần đẩy WAL cuối quá 10 phút.** Đêm không có gì mới thì không có đoạn nào để đẩy, và đêm nào cũng kêu. Câu hỏi đúng là "có đoạn nào đã đóng mà chưa ra được không".
- **`archive-push-queue-max`.** Nó tránh đầy đĩa bằng cách bỏ WAL. Bỏ một đoạn là mất khả năng quay về mọi lúc sau đó, và không ai được báo.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Không nhìn mã trạng thái của `info` | `TestParseInfo`, ca kho chết: lỗi `nil` |
| Báo theo tuổi của lần đẩy cuối | `TestProblems`: "không ai ghi suốt đêm" thành sự cố gấp |
| Không dùng `context.Cause` | `TestExec`: "exit code -1" thay cho "quá hạn" |
| Lượt hỏng xoá báo cáo cũ | `TestBackupStatus`: "chưa có bản nào" dù đang giữ 14 bản |

Ba lỗi khác không phải tự bày ra, mà do container thật nói:

1. `role "postgres" does not exist`. pgBackRest nối bằng tên role mặc định, còn quản trị của ta tên là `siem_admin`.
2. Kho trả lời "không đọc được CA": tệp chứng chỉ 0600 của người cài, còn pgBackRest là uid 70.
3. Bản khôi phục tắt giữa lúc phát lại WAL. `max_connections` của nó thấp hơn bản gốc, và PostgreSQL không chịu phát lại khi thiếu.

Lỗi thứ ba chỉ hiện khi khôi phục **qua** một đoạn WAL có ghi tham số đó. Bài quay về giữa chừng thì xanh. Không có bài thứ hai thì lần đầu thấy nó là lần mất máy thật.

## 6. Tự kiểm

1. `exec.Command("sh", "-c", "docker exec " + name)` khác gì cách ở trên?
   <details><summary>Đáp</summary>Shell đọc lại chuỗi đó. <code>name</code> là <code>x; curl …</code> thì chạy thêm lệnh. Mảng tham số thì không có bước đọc lại nào.</details>
2. Kho đối tượng chết 15 phút. PostgreSQL có mất gì không?
   <details><summary>Đáp</summary>Không. Nó giữ WAL trên đĩa và thử lại mãi. Cái mất là đĩa trống, và nếu máy hỏng đúng lúc đó thì mất phần chưa ra.</details>
3. Vì sao bản dựng lại phải có <code>archive_mode=off</code>?
   <details><summary>Đáp</summary>Nó mang cấu hình của bản thật, gồm cả lệnh đẩy WAL. Để yên thì nó đẩy WAL của mình vào đúng kho sao lưu của bản thật.</details>
4. `siemctl backup status` chạy trong container, còn `backup run` chạy trên máy chủ. Vì sao?
   <details><summary>Đáp</summary><code>status</code> chỉ hỏi PostgreSQL. <code>run</code> phải gọi <code>docker exec</code>, mà quyền dùng Docker thì không được đưa vào container.</details>
