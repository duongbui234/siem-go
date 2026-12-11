# Ngày 1 (25/11): Domain SIEM, định dạng log, Go nền tảng qua `loggen`

**Tag:** `day-01` · **Thời lượng:** 12 giờ · **Code:** `internal/loggen/`, `cmd/loggen/`

## Mục tiêu cuối ngày

- [ ] Giải thích được SIEM là gì, pipeline có những khâu nào, log khác event, alert, incident ra sao.
- [ ] Đọc và tự viết tay được một dòng syslog RFC 3164, RFC 5424, CEF, nginx combined; tính được PRI.
- [ ] Đọc hiểu toàn bộ `internal/loggen`: mỗi dòng code làm gì và **vì sao** viết như vậy.
- [ ] Nắm được các khái niệm Go: package, struct, method, interface, slice, map, error, goroutine, channel, select, context, defer, test.
- [ ] Làm xong bài tự làm (mục 7) và nhờ Claude review.
- [ ] Tự trả lời thành tiếng được các câu hỏi ngày 1 trong [`interview-qa.md`](../interview-qa.md#ngày-1).

## Lịch gợi ý

| Giờ | Việc |
|---|---|
| 0:00–0:30 | Mục 1: chuẩn bị môi trường |
| 0:30–2:30 | Mục 2: lý thuyết SIEM |
| 2:30–4:00 | Mục 3: định dạng log |
| 4:00–8:00 | Mục 4: đọc code (nghỉ trưa xen giữa) |
| 8:00–9:30 | Mục 5–6: chạy thử và thí nghiệm |
| 9:30–11:00 | Mục 7: bài tự làm |
| 11:00–12:00 | Mục 8: câu hỏi phỏng vấn, ghi `notes/day-01.md` và `notes/gaps.md` |

---

## 1. Chuẩn bị môi trường (30 phút)

```sh
cd ~/code/mini-siem
go version          # cần go1.25 trở lên
make                # xem danh sách lệnh
make check          # gofmt + vet + test: phải xanh
make loggen         # sinh log 10 giây
```

**Editor:** VS Code cài extension **Go** (của Go Team at Google). Khi nó hỏi cài công cụ (`gopls`, `dlv`...) thì đồng ý hết. `gopls` cho bạn "Go to Definition" (F12), hover xem kiểu và tài liệu: đây là cách đọc code nhanh nhất. `dlv` là debugger: đặt breakpoint trong file test rồi bấm "debug test" ngay phía trên tên hàm.

**Mẹo đọc tài liệu trong terminal:**
```sh
go doc time.Ticker
go doc -all context | less
```

---

## 2. Lý thuyết: SIEM và pipeline log (2 giờ)

### 2.1 SIEM là gì

**SIEM** (Security Information and Event Management) gom log từ mọi nơi trong tổ chức (máy chủ, máy trạm, firewall, ứng dụng web, cloud) về một chỗ, chuẩn hoá, lưu trữ, rồi **phân tích để phát hiện tấn công** và phục vụ **điều tra**.

Người dùng chính là **SOC** (Security Operations Center): đội trực 24/7, nhận cảnh báo, điều tra, ứng phó. Công ty như ACME bán SOC dưới dạng dịch vụ (SOCaaS, MDR), nghĩa là **một SIEM phục vụ nhiều khách hàng**. Từ đó sinh ra yêu cầu **đa tenant**: dữ liệu khách A tuyệt đối không lẫn sang khách B. Đây là lý do mọi `Record` trong code đều có `Tenant`.

### 2.2 Log, event, alert, incident

| Khái niệm | Là gì | Ví dụ | Số lượng |
|---|---|---|---|
| **Log** | Dòng văn bản thô do hệ thống ghi | `Failed password for root from 5.188.1.2 port 51514 ssh2` | hàng tỷ/ngày |
| **Event** | Log đã được parse và chuẩn hoá thành trường có cấu trúc | `{event.outcome: failure, user.name: root, source.ip: 5.188.1.2}` | như log |
| **Alert** | Một rule phát hiện khớp trên một hoặc nhiều event | "≥ 20 lần đăng nhập SSH sai từ 5.188.1.2 trong 1 phút" | hàng trăm/ngày |
| **Incident** | Một hoặc nhiều alert được analyst xác nhận là tấn công thật | "Bastion bị brute force và đăng nhập thành công" | vài cái/tuần |

Pipeline là một **cái phễu**: từ hàng tỷ log xuống vài incident. Nhiệm vụ của backend là làm phần miệng phễu: nhận đủ, không mất, nhanh, rẻ.

### 2.3 Các khâu của pipeline

```
Thu thập  →  Vận chuyển  →  Parse/chuẩn hoá  →  Làm giàu  →  Lưu trữ  →  Phát hiện/Tìm kiếm
(collect)    (transport)     (parse/normalize)   (enrich)     (store)      (detect/search)
 agent,        Kafka,          syslog→ECS          GeoIP,       ES (nóng)    rule, tương quan,
 syslog        hàng đợi        CEF→ECS             threat intel  ClickHouse   dashboard, điều tra
                                                                (lâu dài)
```

Tháng này ta xây đúng từng khâu này. Khi phỏng vấn, mọi câu hỏi kỹ thuật đều thuộc một khâu, và câu hỏi hay nhất luôn là: **"khâu đó hỏng thì sao?"**

### 2.4 EPS và ước lượng quy mô

**EPS** (events per second) là đơn vị đo tải của SIEM, cũng là đơn vị tính tiền của nhiều sản phẩm SIEM.

Ước lượng mẫu (phải nhẩm được khi phỏng vấn):
- Doanh nghiệp vừa: 2.000–10.000 EPS. SOC phục vụ 50 khách: 50.000–200.000 EPS.
- Một event trung bình khoảng 500 byte → 100.000 EPS × 500 B = **50 MB/s ≈ 4,3 TB/ngày** dữ liệu thô.
- Lưu 90 ngày ≈ 390 TB thô. Elasticsearch thường tốn 1–1,5 lần dung lượng thô (index, replica), ClickHouse nén còn 1/5–1/10. **Đây chính là lý do công ty dùng cả hai**: ES cho dữ liệu nóng cần tìm kiếm toàn văn nhanh, ClickHouse cho dữ liệu lưu lâu và phân tích tổng hợp với chi phí thấp.

### 2.5 Nguồn log hay gặp

| Nguồn | Ví dụ | Use case phát hiện |
|---|---|---|
| Xác thực Linux | sshd, sudo, PAM (`/var/log/auth.log`) | brute force, leo thang đặc quyền |
| Web server / WAF | nginx, Apache, ModSecurity | SQLi, XSS, quét lỗ hổng, credential stuffing |
| Windows | Security Event Log (4624 đăng nhập, 4625 thất bại), **Sysmon** | mã độc, di chuyển ngang, đánh cắp mật khẩu |
| Thiết bị mạng | firewall, IDS/IPS (Suricata), proxy, DNS | quét cổng, kết nối tới C2, rò rỉ dữ liệu |
| Cloud | AWS CloudTrail, Azure AD | lộ khoá truy cập, đổi quyền IAM |
| EDR | agent trên máy trạm | hành vi tiến trình |

**Đọc (40 phút):**
- [What is SIEM? (Microsoft)](https://www.microsoft.com/en-us/security/business/security-101/what-is-siem)
- [Elastic Security: overview](https://www.elastic.co/guide/en/security/current/es-overview.html): lướt để biết một SIEM thật có những màn hình nào.
- [MITRE ATT&CK](https://attack.mitre.org/): lướt bảng ma trận chiến thuật. Mỗi kịch bản trong loggen ứng với một kỹ thuật: brute force là T1110, quét cổng T1046, khai thác ứng dụng web T1190, PowerShell T1059.001.

---

## 3. Lý thuyết: định dạng log (1,5 giờ)

### 3.1 Syslog RFC 3164 (BSD, cũ nhưng vẫn phổ biến)

```
<86>Nov 25 09:15:02 acme-bastion-01 sshd[2211]: Failed password for root from 5.188.1.2 port 51514 ssh2
 │  └─ timestamp ──┘ └── hostname ──┘ └─ tag ─┘  └──────────────── message ─────────────────────────┘
 └ PRI
```

**PRI = Facility × 8 + Severity.** `<86>` = 10 × 8 + 6 → facility 10 (authpriv), severity 6 (info). Muốn tách ngược: facility = PRI / 8 (chia nguyên), severity = PRI % 8.

**Nhược điểm** (câu hỏi phỏng vấn kinh điển):
1. Không có **năm**: collector phải đoán. Log "Dec 31 23:59:59" đến lúc 00:00:02 ngày 1/1 là của năm cũ.
2. Không có **múi giờ**: phải cấu hình theo nguồn.
3. Chỉ chính xác tới **giây**: không sắp được thứ tự các sự kiện trong cùng một giây.
4. Định dạng lỏng lẻo: mỗi thiết bị viết một kiểu, nên RFC 3164 chỉ "mô tả cách mọi người đang làm", không phải chuẩn chặt.

### 3.2 Syslog RFC 5424 (2009)

```
<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 tenant="acme"] Failed password ...
 │  │ └──────── TIMESTAMP ─────────┘ └─ HOSTNAME ──┘ APP  PROCID MSGID └── STRUCTURED-DATA ──┘ └─ MSG
 │  └ VERSION
 └ PRI
```

- Thời gian đầy đủ theo RFC 3339 (có năm, múi giờ, phần lẻ giây).
- `-` là **NILVALUE**: trường không có giá trị.
- **STRUCTURED-DATA**: `[id param="giá trị" ...]`, gắn metadata có cấu trúc. Ba ký tự `"` `\` `]` trong giá trị phải escape.
- SD-ID tự đặt phải có dạng `tên@số_doanh_nghiệp`. Ta dùng 32473, số dành cho tài liệu và ví dụ (RFC 5612).

### 3.3 Vận chuyển syslog (chuẩn bị cho ngày 2)

| Cách | Cổng | Ưu | Nhược |
|---|---|---|---|
| UDP (RFC 5426) | 514 | đơn giản, nhanh, nguồn không bị chặn | **mất gói không ai biết**, giới hạn kích thước gói |
| TCP (RFC 6587) | 514/601 | tin cậy hơn, có backpressure | phải tách bản ghi (**framing**) |
| TLS (RFC 5425) | 6514 | mã hoá, xác thực | tốn CPU, phải quản lý chứng chỉ |

Câu hỏi cần nghĩ trước cho ngày 2: qua TCP, làm sao biết một bản ghi kết thúc ở đâu? Có hai cách: dấu `\n` (LF framing) hoặc ghi độ dài ở đầu (octet counting: `123 <86>1 ...`). Đây là lý do loggen có bất biến **message không chứa `\n`**.

### 3.4 CEF (Common Event Format)

```
CEF:0|MiniSIEM|vFW|1.0|200|traffic denied|3|rt=1764036902123 src=5.188.1.2 spt=51514 dst=10.0.0.5 dpt=22 proto=TCP act=deny
     │   vendor  │product│ver│sigID│   name    │sev│               extension (key=value)
     └ version
```

- 7 trường header ngăn bởi `|`, sau đó là extension `key=value`.
- Khoá extension có từ điển chuẩn: `src` `dst` `spt` `dpt` `act` `rt` `suser`...
- Escape: trong header escape `\` và `|`; trong extension escape `\` và `=`, xuống dòng ghi thành `\n`.
- Rất nhiều thiết bị bảo mật xuất CEF; ArcSight (một SIEM lâu đời) đặt ra nó. Họ hàng của nó là **LEEF** của IBM QRadar.

### 3.5 Nginx combined

```
14.161.22.7 - - [25/Nov/2026:09:15:02 +0700] "GET /products?id=1'%20OR%20'1'='1 HTTP/1.1" 403 162 "-" "sqlmap/1.8.11"
```

IP client, ident (luôn `-`), user (thường `-`), thời gian, request line, status, số byte, referer, user agent.

### 3.6 Sysmon

| Event ID | Ý nghĩa | Dùng để bắt |
|---|---|---|
| 1 | Process Create (có CommandLine, ParentImage, Hashes) | lệnh lạ, tiến trình cha bất thường |
| 3 | Network Connection | kết nối ra C2 |
| 10 | ProcessAccess | đọc bộ nhớ LSASS (đánh cắp mật khẩu) |
| 11 | FileCreate | thả file mã độc |
| 22 | DNS Query | truy vấn tên miền độc |

Kịch bản `encoded-powershell` minh hoạ chuỗi tấn công phổ biến: WINWORD.EXE (mở file `.docm` có macro) → sinh `powershell.exe -nop -w hidden -enc <base64>` → kết nối ra Internet. **Tiến trình cha là Office mà con là shell** là dấu hiệu mạnh.

### 3.7 ECS (chuẩn bị cho ngày 5)

Mỗi nguồn đặt tên trường một kiểu: sshd không có trường, nginx gọi là `remote_addr`, CEF gọi là `src`, Sysmon gọi là `SourceIp`. Nếu không chuẩn hoá, mỗi rule phát hiện phải viết lại cho từng nguồn. **ECS** (Elastic Common Schema) quy định một bộ tên chung: `source.ip`, `destination.port`, `user.name`, `process.command_line`, `event.outcome`... Chuẩn hoá về ECS là nhiệm vụ chính của khâu normalizer.

**Đọc (30 phút):**
- [RFC 5424](https://datatracker.ietf.org/doc/html/rfc5424): đọc §6 (định dạng), lướt phần còn lại.
- [RFC 3164](https://datatracker.ietf.org/doc/html/rfc3164): §4.1.
- [ECS field reference](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html): lướt các nhóm `source`, `destination`, `user`, `process`, `event`.

---

## 4. Đọc code (4 giờ)

Đọc **theo đúng thứ tự** dưới đây. Mỗi file đều có comment giải thích khái niệm Go lần đầu xuất hiện. Gặp chỗ chưa hiểu thì tra [`go-cho-dev-ts.md`](../go-cho-dev-ts.md) trước, sau đó mới hỏi Claude.

### 4.1 `internal/loggen/record.go` (20 phút)

- **Go:** package, `type Kind string`, `const` + `iota`, struct, field viết hoa/thường, method với receiver giá trị.
- **Domain:** Facility, Severity, PRI.
- **Tự hỏi:** vì sao `Scenario` nằm trong Record mà không bao giờ được mã hoá ra log?

### 4.2 `internal/loggen/encode.go` (50 phút)

- **Go:** interface ngầm định, `struct{}` rỗng, trả `(Encoder, error)`, `fmt.Errorf`, `[]byte`, `append`, `strconv.AppendInt`, `time.AppendFormat`, layout thời gian `2006-01-02`, duyệt chuỗi theo byte.
- **Thiết kế:** kiểu "append" để không cấp phát. Đọc kèm `TestEncoders_KhongCapPhat` và `BenchmarkRFC5424` trong `encode_test.go`.

Lần theo `RFC5424.Encode` với `dst` rỗng, `FacilityAuthPriv = 10` và `SeverityInfo = 6`. Bản ghi có thời điểm `2026-11-25T09:15:02.123456789+07:00`, `Host = "acme-web-02"`, `App = "nginx"`, `PID = 0`, `Kind = KindNginx`, `Tenant = "acme]lab"` và `Message = "xin chào"`.

```go
dst = append(dst, '<')                              // <
dst = strconv.AppendInt(dst, int64(r.Priority()), 10) // <86 vì 10*8 + 6 = 86
dst = append(dst, ">1 "...)                          // <86>1 và một dấu cách
dst = r.Time.AppendFormat(dst, "2006-01-02T15:04:05.000000Z07:00")
// Nối 2026-11-25T09:15:02.123456+07:00, giữ sáu chữ số phần lẻ của giây.
```

Sau khi nối host và app, điều kiện `r.PID > 0` sai nên nhánh `else` nối `-`. Sau `Kind`, điều kiện `r.Tenant == ""` cũng sai nên nhánh `else` tạo khối structured data.

```go
dst = appendSDValue(dst, r.Tenant) // phần giá trị đang nối thành acme\]lab
dst = append(dst, `"]`...)         // dấu ] này mới đóng khối structured data
// r.Message != "" đúng nên hai dòng trong if chạy.
dst = append(dst, ' ')          // thêm dấu cách giữa structured data và message
dst = append(dst, r.Message...) // nối "xin chào" vào cuối
```

```text
<86>1 2026-11-25T09:15:02.123456+07:00 acme-web-02 nginx - nginx [siem@32473 tenant="acme\]lab"] xin chào
```

- **Làm ngay:**
  ```sh
  go test -run '^$' -bench . -benchmem ./internal/loggen
  ```
  Ghi lại ns/op. Trên máy này đo được khoảng **174 ns/op, 0 allocs/op**, tức một nhân CPU mã hoá được khoảng 5,7 triệu dòng/giây.

### 4.3 `internal/loggen/source.go` (30 phút)

- **Go:** interface `Source`, con trỏ `*rand.Rand`, generics `oneOf[T any]`, `panic` dành cho lỗi lập trình, `var` cấp package.
- **Thiết kế:** vì sao mỗi goroutine giữ rng riêng; chọn theo trọng số.

Giả sử `rng.IntN(100)` trả về `12` với danh sách nguồn mặc định.

```go
n := rng.IntN(total) // total = 100, n = 12
for _, ws := range sources {
    if n < ws.Weight { // SSHD: 12 < 5 sai. Nginx: 7 < 50 đúng.
        return ws.Source // chạy ở lượt Nginx, các nguồn sau không được duyệt
    }
    n -= ws.Weight // chạy ở lượt SSHD, n từ 12 còn 7
}
```

### 4.4 Các nguồn: `sshd.go`, `nginx.go`, `sysmon.go`, `firewall.go` (60 phút)

- **Go:** `switch` không cần `break`, `switch n := ...; {}` dạng điều kiện; `fmt.Sprintf`; struct tag `json:"..."` và `omitempty`; `json.Marshal`; `strings.Builder`; `strings.NewReplacer`.
- **Domain:** so từng dòng sinh ra với định dạng ở mục 3. Chạy thử từng nguồn:
  ```sh
  go run ./cmd/loggen -sources sysmon -scenarios none -rate 5 -duration 2s -format raw
  ```

### 4.5 `internal/loggen/scenario.go` (40 phút)

- **Go:** struct chứa hàm (hàm là giá trị), `make([]T, 0, n)`, `for range n` (Go 1.22), slice con `ports[:n]`, `rng.Shuffle` với closure, `[]rune`, thao tác bit `c>>8`.
- **Domain:** bốn kỹ thuật tấn công và **dấu hiệu** để phát hiện mỗi cái (ghi chép lại, ngày 15 cần dùng).

### 4.6 `internal/loggen/generator.go` (60 phút, **quan trọng nhất**)

Đọc chậm, vẽ sơ đồ ra giấy:

```
          Run()
            │  wg.Go × số tenant
   ┌────────┴────────┐
runTenant(acme)   runTenant(globex)       ← mỗi cái một goroutine, rng riêng
   │ ticker 10ms      │ ticker 10ms
   │ owed += rate×Δt  │
   │ send(ctx,out,r)  │ send(...)
   └────────┬─────────┘
            ▼
     out (chan Record, bộ đệm 1024)        ← nhiều bên gửi, một bên nhận (fan-in)
            ▼
     writeAll() trong cmd/loggen           ← mã hoá + bufio + flush định kỳ
```

- **Go:** goroutine, `sync.WaitGroup` + `wg.Go`, `chan<-` và `<-chan`, `select`, `context`, `defer close(out)`, `time.Ticker`, `min` dựng sẵn, `slices.SortStableFunc`.
- **Khái niệm pipeline:** token bucket (tính "nợ" theo thời gian), **backpressure** (channel đầy thì bên sinh chặn), **chống rò rỉ goroutine** (`send` luôn select cùng `ctx.Done()`), **ai đóng channel và khi nào**.

Giả sử tổng tốc độ là `100 EPS`, chia cho hai tenant nên mỗi tenant có `rate = 50`. Xét hai tick đầu của `acme`, cách nhau đúng `10ms`, với kịch bản tắt.

```go
elapsed := min(now.Sub(last), maxCatchUp) // 10ms ở cả hai tick
last = now                              // cập nhật mốc để tick sau lại đo 10ms
owed += rate * elapsed.Seconds()         // tick 1: 0 + 0.5. Tick 2: 0.5 + 0.5.
// Kịch bản tắt nên nextScenario.IsZero() là true và nhánh lên lịch bị bỏ qua.
n := int(owed)     // tick 1: n = 0. Tick 2: n = 1.
owed -= float64(n) // tick 1: giữ 0.5. Tick 2: còn 0.
from := now.Add(-elapsed)
for i := range n { // tick 1 bỏ qua, tick 2 chạy một lượt với i = 0
    t := from.Add(elapsed * time.Duration(i+1) / time.Duration(n))
    // tick 2: t = from + 10ms = now, nên bản ghi mang giờ của tick thứ hai.
    // pending rỗng nên code đi tiếp tới pick và send.
}
```

Nếu kênh còn chỗ và context chưa bị huỷ, `send` chọn `case out <- r` và trả `true`. Nếu kênh đầy, `send` chờ. Khi bấm Ctrl+C trong lúc kênh vẫn đầy, `case <-ctx.Done()` trả `false`, rồi `runTenant` thoát qua nhánh `if !send(...)`.

- **Tự hỏi:** nếu `close(out)` đặt trong `runTenant` thay vì trong `Run` thì chuyện gì xảy ra?

### 4.7 `cmd/loggen/main.go` (30 phút)

- **Go:** `package main`, mẫu `main()` gọi `run()`, `flag`, `slog`, `signal.NotifyContext`, `context.WithTimeout/WithCancel`, `bufio.Writer`, `json.Encoder`, `%w`, closure trả về hàm đóng.
- **Thiết kế:** graceful shutdown. Lần theo đường đi khi bấm Ctrl+C: tín hiệu → ctx huỷ → runTenant thoát → wg.Wait xong → close(out) → vòng lặp writeAll thấy kênh đóng → flush → in thống kê → thoát mã 0.

Giả sử `writeAll` dùng `Raw{}`, thống kê đang bằng 0 và còn một bản ghi nginx bình thường có `Message = "xin chào"` trong kênh. Trong lượt nhận đó, `ok = true` nên code bỏ qua `if !ok`. Sau khi ghi thành công vào buffer, `st.total` và `st.byKind[KindNginx]` đều lên `1`. `r.Scenario` rỗng nên nhánh ghi ground truth bị bỏ qua.

```go
buf = enc.Encode(buf[:0], r) // "xin chào", dùng lại vùng nhớ của buf
buf = append(buf, '\n')      // "xin chào\n", đủ một dòng để bw.Write
```

Ở lượt nhận sau khi kênh đã đóng và cạn, `ok = false` nên `return st, bw.Flush()` chạy. Nếu dòng vẫn nằm trong buffer, `Flush` đẩy nó xuống đích ghi trước khi `writeAll` trả về.

### 4.8 Các file test (40 phút)

- `encode_test.go`: table-driven test, `t.Run`, `testing.AllocsPerRun`, benchmark với `b.Loop()`.
- `source_test.go`: kiểm tra định dạng bằng regex, `json.Unmarshal`, giải mã ngược PowerShell.
- `generator_test.go`: **`testing/synctest`**, test thời gian bằng đồng hồ giả; test không rò rỉ goroutine.

```sh
go test -v -run TestGenerator ./internal/loggen
```

---

## 5. Chạy thử (30 phút)

```sh
# Ba định dạng của cùng một luồng log
go run ./cmd/loggen -rate 10 -duration 2s -seed 1 -format rfc5424
go run ./cmd/loggen -rate 10 -duration 2s -seed 1 -format rfc3164
go run ./cmd/loggen -rate 10 -duration 2s -seed 1 -format raw

# Ghi ra file kèm ground truth, rồi xem các bản ghi tấn công
go run ./cmd/loggen -rate 500 -duration 30s -scenario-every 5s -out /tmp/siem.log -truth /tmp/truth.jsonl
wc -l /tmp/siem.log /tmp/truth.jsonl
grep -c 'Failed password' /tmp/siem.log
grep 'sqlmap\|Nikto\|Nuclei' /tmp/siem.log | head
grep -- '-enc ' /tmp/siem.log | head -2

# Xem log chảy theo thời gian thật ở một terminal khác
go run ./cmd/loggen -rate 5 -out /tmp/live.log &
tail -f /tmp/live.log      # Ctrl+C rồi: kill %1
```

Thử giải mã lệnh PowerShell như một analyst SOC:
```sh
grep -o -- '-enc [A-Za-z0-9+/=]*' /tmp/siem.log | head -1 | cut -d' ' -f2 | base64 -d | iconv -f UTF-16LE -t UTF-8
```

---

## 6. Thí nghiệm (1 giờ)

Làm từng thí nghiệm, ghi **quan sát và giải thích** vào `notes/day-01.md`. Xong thì hoàn tác bằng `git checkout -- .`

**TN1. Đo thông lượng.**
```sh
make build
for r in 10000 100000 500000 1000000; do ./bin/loggen -rate $r -duration 5s -out /dev/null -seed 1 2>&1 | tail -1; done
```
Trên máy này đo được: 100k EPS → 499.000 bản ghi trong 5 giây (đủ); 500k EPS → khoảng 2,5 triệu (vẫn đủ). Ở mức nào thì bắt đầu thiếu? Nút thắt nằm ở đâu: một goroutine writeAll duy nhất, hay channel? (Gợi ý: ngày 19 ta dùng `pprof` để trả lời chính xác.)

**TN2. Rò rỉ goroutine.** Trong `generator.go`, sửa thân hàm `send` thành gửi thẳng:
```go
out <- r
return true
```
Chạy `go test -run TestGenerator_HuyThiDungKhongRoRi ./internal/loggen`. Đọc thông báo lỗi của synctest. Giải thích vì sao goroutine kẹt mãi.

**TN3. Data race.** Trong `Run`, tạo MỘT `rng` dùng chung cho mọi tenant (khai báo trước vòng for, rồi truyền vào runTenant thay cho rng riêng). Chạy `go test -race ./internal/loggen`. Đọc báo cáo race: nó chỉ ra hai goroutine nào, dòng nào. Vì sao chạy không có `-race` thì vẫn "có vẻ ổn"?

**TN4. Đóng channel sai chỗ.** Chuyển `defer close(out)` từ `Run` vào đầu `runTenant`. Chạy test và quan sát panic `send on closed channel` / `close of closed channel`.

**TN5. Cái giá của cấp phát.** Thay thân `RFC5424.Encode` bằng một lời gọi `fmt.Sprintf(...)` cho cả dòng rồi `append(dst, s...)`. Chạy benchmark và `TestEncoders_KhongCapPhat`. So sánh ns/op và allocs/op với trước.

**TN6. Backpressure.** Chạy `./bin/loggen -rate 100000 | (sleep 5; head -1)`. Trong 5 giây đầu, bên đọc không đọc gì: loggen có phình RAM không? Vì sao không? (Gợi ý: pipe của hệ điều hành đầy → `Write` chặn → writeAll chặn → channel đầy → `send` chặn.)

---

## 7. Bài tự làm (1–1,5 giờ)

Tạo nhánh: `git switch -c bai-tap/day-01`

**Đề:** thêm kịch bản **`credential-stuffing`** (MITRE T1110.004): kẻ tấn công dùng danh sách tài khoản và mật khẩu bị lộ từ nơi khác, thử đăng nhập vào web.

Yêu cầu:
1. Sinh 40–80 request `POST /login` trong khoảng 20–60 giây, tới cùng một host web.
2. Đến từ **nhiều IP** (10–20 IP khác nhau, mỗi IP vài request) để né rule đếm theo IP. Đây là điểm khác brute force.
3. User agent giống trình duyệt thật (lấy từ `nginxUserAgents`).
4. Status phần lớn 401, khoảng 2–5% là 200 (lấy được tài khoản thật).
5. Mọi bản ghi mang `Scenario: "credential-stuffing"`, định dạng đúng combined (dùng `nginxLine`).
6. Đăng ký vào `DefaultScenarios()`.
7. **Test:** `TestScenarios` tự động kiểm tra kịch bản mới. Viết thêm một test riêng kiểm tra: có ít nhất 10 IP nguồn khác nhau, mọi request là `POST /login`, có cả 401 lẫn 200 (với seed cố định, chọn seed sao cho chắc có 200).
8. `make check` xanh.

Gợi ý: tham khảo `webAttack` và `sshBruteforce`. Lấy IP từ một chuỗi bản ghi bằng regex `^\S+` hoặc `strings.Fields(msg)[0]`.

Xong thì commit và nói với Claude: **"review bài tập ngày 1"**.

**Bài thêm (nếu còn thời gian):** thêm cờ `-list` cho `cmd/loggen`, in danh sách nguồn và kịch bản rồi thoát.

---

## 8. Câu hỏi phỏng vấn

Mở [`interview-qa.md`](../interview-qa.md#ngày-1). Che đáp án, **nói thành tiếng** câu trả lời của bạn trong 1–2 phút, rồi mới mở đáp án so sánh. Câu nào ấp úng thì ghi vào `notes/gaps.md`.

## 9. Đọc thêm (nếu còn sức)

- [Go Concurrency Patterns: Pipelines and cancellation](https://go.dev/blog/pipelines): bài kinh điển, đúng mô hình của dự án.
- [Go Concurrency Patterns: Context](https://go.dev/blog/context)
- [Testing concurrent code with testing/synctest](https://go.dev/blog/synctest)
- [Sysmon (Microsoft Learn)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): danh sách Event ID.
