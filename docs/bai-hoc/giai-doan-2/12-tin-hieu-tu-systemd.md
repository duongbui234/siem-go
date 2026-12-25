# Bài 12. SIGTERM đi từ systemd tới `main`

## 1. Ticket này làm gì

Log thật của máy này (journald) chảy vào siem-go mỗi ngày, qua Vector. Bật máy thì tự lên, tắt máy thì tắt êm, và lên bản mới bằng một lệnh:

```sh
make single-upgrade
```

`make single-daily-check` thử cả vòng đó với journald thật của máy, trong một dự án riêng, rồi xoá sạch.

## 2. Đi theo một đầu vào

Đầu vào: một lần tắt máy. systemd dừng unit `siem-go.service`, và tin đó phải tới được dòng `<-ctx.Done()` trong siem-go.

```ini
ExecStart=/etc/siem-go/current/single/compose.sh /etc/siem-go up --detach   # chạy xong rồi thoát
RemainAfterExit=yes     # lệnh trên đã thoát mà unit vẫn "active (exited)", chờ tới lúc tắt máy
ExecStop=/etc/siem-go/current/single/compose.sh /etc/siem-go stop           # chạy lúc này
TimeoutStopSec=240      # quá 240 giây thì systemd cắt chính lệnh ExecStop
```

`docker compose stop` không gửi tín hiệu nào. Nó gọi API của `dockerd`, và `dockerd` mới là bên gửi. Giờ thật của một lượt, lấy từ `docker events`:

```text
0,000 s  vector      SIGTERM
0,002 s  loggen      SIGTERM
0,037 s  loggen      thoát 0
0,040 s  vector      thoát 0
0,049 s  siem-go     SIGTERM          # cả hai bên gửi đã thoát mới tới lượt nó
0,087 s  siem-go     thoát 0
0,097 s  postgres    SIGINT           # image của PostgreSQL chọn tín hiệu riêng: "tắt nhanh"
0,097 s  clickhouse, kafka  SIGTERM
0,263 s  postgres    thoát 0
0,999 s  kafka       thoát 143        # 128 + 15: JVM tắt êm xong vẫn trả mã này
3,483 s  clickhouse  thoát 0
```

Thứ tự này là `depends_on` của `compose.yaml` đi ngược: bên gửi log dừng trước, kho dừng sau cùng. Trong container, `siem-go` là pid 1 và nhận SIGTERM:

```go
ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
err := app.Run(ctx, os.Args[1:], os.Environ(), os.Stdout) // chặn ở đây hàng tháng
// SIGTERM tới → ctx bị huỷ → Run thôi nhận, ghi nốt, trả nil (tối đa 30 giây)
stop()
if err != nil { … }          // không vào
os.Exit(app.ExitCode(err))   // 0
```

Mã 0 đó đi ngược lên: `dockerd` ghi `exitCode=0`, `compose stop` thoát 0, systemd ghi unit là `inactive`, không phải `failed`.

## 3. Khái niệm mới

**systemd không thấy tiến trình siem-go.** Với một dịch vụ thường, systemd là cha của tiến trình và gửi SIGTERM thẳng cho nó. Ở đây thì không. Đo bằng một container thử, bật từ một unit của systemd:

```text
unit:      MainPID=0  ControlGroup=  ActiveState=active  SubState=exited
container: cgroup 0::/system.slice/docker-f2bb….scope, cha containerd-shim
```

Container là con của `containerd-shim`, trong nhóm của Docker. Unit không giữ tiến trình nào. Bỏ `ExecStop` thì `systemctl stop` xong ngay, báo thành công, và siem-go vẫn chạy.

**Hạn tắt lồng nhau.** Mỗi lớp có đồng hồ riêng và không biết đồng hồ của lớp trong:

| Lớp | Hạn | Hết hạn thì |
|---|---|---|
| `app.Run` | 30 giây | Bỏ phần còn dở, thoát mã khác 0, có log nói vì sao |
| Docker (`stop_grace_period`) | 40 giây | SIGKILL: không `defer`, không log, mã 137 |
| systemd (`TimeoutStopSec`) | 240 giây | Cắt lệnh `compose stop` giữa chừng |

Hạn ngoài phải dài hơn hạn trong, và hạn của systemd phải dài hơn **tổng** ba lượt: 30 + 40 + 60 = 130. Cũng container thử đó, cần 3 giây để tắt:

```text
Docker 10s, systemd 20s   systemctl stop: 3193 ms, mã 0                       log có "xong"
Docker  1s, systemd 20s   systemctl stop: 1163 ms, mã 137                     log dừng ở "terminated signal received"
Docker 10s, systemd  1s   systemctl stop: 1155 ms, Result=timeout, và container vẫn đang chạy
```

Dòng thứ hai nguy hiểm nhất: `Result=success`. systemd không biết container đã bị giết.

**Pid 1 không giống tiến trình khác.** Kernel bỏ qua tín hiệu gửi cho pid 1 khi nó không đăng ký nhận. Đo bằng `docker stop -t 5`:

```text
sleep 100               mã 137 sau 5,5 giây   # không đăng ký: SIGTERM rơi mất, chờ tới SIGKILL
Go, không Notify        mã 143 sau 0,4 giây   # runtime của Go có đăng ký, và tự thoát: không chạy defer
Go, có Notify           mã 0   sau 0,3 giây
```

Vì vậy `ENTRYPOINT` phải ở dạng mảng, `["/siem-go"]`. Dạng chuỗi thì pid 1 là `sh`, và `sh` không chuyển SIGTERM cho con.

**`Type=oneshot` đi cùng `RemainAfterExit`.** `up --detach` xong việc là thoát. Thiếu `RemainAfterExit` thì systemd coi dịch vụ đã xong việc và chạy `ExecStop` **ngay lúc đó**: siem-go bị dừng ngay sau khi lên. Thử với hai lệnh `echo`:

```text
Starting …   DA-GOI-EXECSTART   DA-GOI-EXECSTOP   Finished …      ActiveState=inactive
```

**Đổi tên là nguyên tử.** `current` là một symlink chỉ tới bản đang dùng. `ln -sfn` xoá rồi tạo lại, nên có một khoảnh khắc không có `current`. `single-upgrade.sh` tạo symlink tên khác rồi `mv -T` đè lên: `rename(2)` là một bước. Cùng cách với ghi tệp bằng `os.Rename` ở [bài 06 của giai đoạn 1](../giai-doan-1/06-zero-value-an-toan.md).

## 4. Vì sao không làm cách khác

- **`Type=simple` với `compose up` không có `--detach`.** systemd canh được một tiến trình, nhưng đó là lệnh `docker compose`, không phải siem-go. Lệnh ấy chết thì systemd tưởng siem-go chết. Việc bật lại từng container đã có `restart: always` của Docker lo.
- **`ExecStop` dùng `down`.** `down` xoá container, mất luôn log của chúng, đúng thứ cần đọc sau một lần tắt xấu.
- **Chạy bản hằng ngày thẳng từ cây mã.** Sửa `compose.yaml` để thử là đổi luôn thứ chạy lúc bật máy lần sau. Mỗi phiên bản được chép vào `releases/`.
- **Bộ đệm trên đĩa cho Vector.** Nghe chắc hơn, và LLD đã chọn nó. Đo thì ngược lại. siem-go giả trả 503 mãi, xem con trỏ journald sau 13 giây: bộ đệm đĩa thì con trỏ vẫn tiến, bộ đệm RAM thì đứng yên. Vector coi "đã vào bộ đệm đĩa" là xong, mà bộ đệm chỉ fsync mỗi nửa giây; mất điện lúc đó là mất. Với RAM thì journald là nơi giữ duy nhất, và con trỏ chỉ tiến sau câu 200.
- **`current_boot_only: false` cho Vector.** Đúng ý nhất, nhưng Vector từ chối chạy, xem mục 5.
- **Để `siem-go` tự đọc journald.** Thêm một định dạng nhị phân phải tự đọc, trong khi mọi nguồn khác cũng gửi qua HTTP.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| `TimeoutStopSec=120` trong unit | `single-config-check`: "120 giây, Compose cần tới 130" |
| Bỏ `RemainAfterExit=yes` | `single-config-check`: "thiếu thì systemd chạy ExecStop ngay sau khi lên" |
| Đổi bộ đệm của Vector sang đĩa | `single-config-check`: "mất một trong các khoá giữ log" |
| Đưa token vào `environment` của `vector` | `single-config-check`: "hiện trong cấu hình đã ghép" |
| Bỏ `--merge`, giữ `--boot=all` | `vector-test`: "Vector bỏ qua phần của lần bật máy trước". Tên cờ nghe đúng, mà không có tác dụng |
| Máy chủ giả trả 401 trong 6 giây đầu, rồi 200 | Vector: "Not retriable; dropping the request", mất 50 trên 100 bản ghi. Trả 503 thì đủ 100. Vì vậy `up.sh` chờ token có hiệu lực rồi mới bật Vector |

Ba lỗi thật lộ ra khi bài chạy lần đầu, không cái nào `vector test` thấy được, vì nó chỉ chạy phần đổi dòng:

1. Vector mặc định không điền biến môi trường vào cấu hình, nên địa chỉ gửi là nguyên chữ `${INGEST_URL}`.
2. Compose nói "Started" cho một container thoát sau nửa giây rồi tự bật lại mãi. `up.sh` in "đang gửi" trong khi không dòng nào được gửi. Giờ nó chờ 5 giây và xem số lần bật lại.
3. `journalctl --follow` của systemd 250 tới 257 tự thêm `--boot`. Con trỏ nằm ở lần bật máy trước thì phần còn lại của lần đó bị nhảy qua, không báo gì:

```text
journalctl --after-cursor=… --follow            0 dòng của lần trước
journalctl --after-cursor=… --follow --merge    199 dòng, đủ
```

Phần đó là mọi thứ xảy ra từ lúc Vector dừng tới lúc máy tắt, mỗi lần tắt máy. Đúng đoạn mà người muốn giấu việc sẽ chọn.

## 6. Tự kiểm

1. `systemctl stop` trả về thành công sau 1 giây, nhưng log của siem-go dừng giữa câu. Xem gì trước?
   <details><summary>Đáp</summary>Mã thoát của container. 137 là 128 + 9: Docker đã SIGKILL vì <code>stop_grace_period</code> ngắn hơn thời gian tắt. systemd chỉ thấy lệnh <code>compose stop</code> thoát 0.</details>
2. Tăng hạn tắt của `app.Run` lên 60 giây thì phải đổi thêm những số nào?
   <details><summary>Đáp</summary><code>stop_grace_period</code> của siem-go phải hơn 60, và tổng ba lượt vẫn phải dưới <code>TimeoutStopSec</code>. <code>single-config-check</code> so cả hai.</details>
3. Vì sao Vector dừng trước siem-go mà không mất log?
   <details><summary>Đáp</summary>Con trỏ đọc journald chỉ tiến khi siem-go đã trả 200. Phần chưa gửi còn trong journald, lần sau đọc lại từ con trỏ.</details>
4. Bản mới có `migrate` hỏng, rồi máy mất điện ngay lúc đó. Lên lại bằng bản nào?
   <details><summary>Đáp</summary>Bản cũ. <code>current</code> chỉ đổi sau khi <code>migrate</code> xong.</details>
