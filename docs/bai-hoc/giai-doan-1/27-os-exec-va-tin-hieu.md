# Bài 27. Chạy chính mình thành tiến trình khác, rồi cắt đường của nó

## 1. Ticket này làm gì

Thêm `make e2e`: bốn bài đi đúng những cửa người dùng đi (log vào bằng `POST /ingest`, cảnh báo đọc bằng REST), mỗi target là một tiến trình riêng.

| Bài | Làm gì | Đo trên lab 25/12/2026 |
|---|---|---|
| `TestE2E_BruteForce_F07` | Dò mật khẩu, đòi đúng một cảnh báo đúng IP | 74 giây |
| `TestE2E_ClickHouseDown_F04` | Cắt đường tới ClickHouse 1 phút | 140 giây |
| `TestE2E_PostgresDown_INV15` | Cắt đường tới PostgreSQL 1 phút, khởi động lại `ingest` giữa chừng | 73 giây |
| `TestE2E_KafkaStartsLate` | Hai tiến trình đọc bật khi chưa tới được Kafka, chờ 2 phút | 139 giây |

```sh
make lab-up
make e2e                      # cả bốn, chạy song song, khoảng 2 phút 20 giây
E2E_DOWNTIME=10m make e2e     # mỗi kho bị cắt 10 phút
```

Ở mã sản phẩm chỉ có hai thứ mới: `app.WithPostgresDial` và `app.WithClickHouseDial`, đặt cạnh `WithKafkaDial`. Chúng thay cách mở kết nối TCP; không đặt thì không có gì đổi.

## 2. Đi theo một đầu vào

Bài `ClickHouseDown` muốn `event-sink` thấy ClickHouse chết. ClickHouse của lab dùng chung cho mọi bài, nên không `docker stop` được. Theo một lệnh `c.sink.tell(t, "cut clickhouse")` từ bài cha sang tiến trình con.

### 2.1. Bài cha ghi lệnh

```go
func (c *child) tell(t *testing.T, command string) {
	done := ackMarker + command + "\n"                 // "E2E_DONE cut clickhouse\n"
	before := strings.Count(c.out.String(), done)      // 0: con chưa làm lệnh này lần nào
	io.WriteString(c.stdin, command+"\n")              // ghi vào ống nối với stdin của con
	eventually(t, ..., func() bool {                   // thăm 200 ms một lần, tối đa 10 s
		return strings.Count(c.out.String(), done) > before   // 1 > 0: con làm xong
	})
}
```

### 2.2. Tiến trình con đọc và làm

```go
for commands.Scan() {                                  // đọc được "cut clickhouse"
	verb, name, _ := strings.Cut(commands.Text(), " ") // verb = "cut", name = "clickhouse"
	d, known := deps[name]                             // công tắc ClickHouse, known = true
	switch {
	case known && verb == "cut":                       // nhánh này chạy
		d.Cut()                                        // đóng mọi kết nối đang mở
	case known && verb == "stall":                     // không chạy
	case known && verb == "restore":                   // không chạy
	default:                                           // không chạy: chỉ khi lệnh gõ sai
		t.Errorf("lệnh lạ %q", commands.Text())
		continue
	}
	fmt.Println(ackMarker + commands.Text())           // "E2E_DONE cut clickhouse"
}
```

Vì sao phải chờ câu trả lời: `WriteString` trả về khi byte đã vào ống, chưa phải khi con đã đọc. Không chờ thì đợt tấn công gửi ngay sau đó có thể vào kho trước khi đường bị cắt, và câu "kho có 0 dòng" lúc đó đỏ ngẫu nhiên.

### 2.3. Công tắc nằm trên đường nào

`TestAppHelper` đưa ba công tắc vào `app.Run`:

```go
app.Run(ctx, args, os.Environ(), os.Stdout,
	app.WithKafkaDial(deps["kafka"].Dial),
	app.WithClickHouseDial(deps["clickhouse"].Dial),   // → Deps.ClickHouseDial
	app.WithPostgresDial(deps["postgres"].Dial))
```

Rồi đi tiếp: `newEventSink` đặt `chquery.Config.Dial` → `chconn.Open` đổi nó thành `clickhouse.Options.DialContext` → mọi kết nối mới của `event-sink` đi qua một proxy trên máy. Sau `Cut()`, proxy nhận kết nối rồi đóng ngay. `INSERT` lỗi, được xếp là tạm thời, sink báo `SetDependency("clickhouse", false)`:

```text
siem_dependency_up{dependency="clickhouse",target="event-sink"} 0
```

`hold` đọc đúng dòng này, mỗi giây một lần, cùng `/healthz` và `/readyz` (phải 200 suốt). Kafka thì giữ dữ liệu: `ingest` không đụng ClickHouse nên đợt 38 dòng vẫn được 200.

### 2.4. Đáp án

Đợt tấn công sinh bằng kịch bản `ssh-bruteforce` của `loggen`, hạt giống 7:

```go
start := time.Now().UTC().Truncate(5 * time.Minute).Add(-9 * time.Minute)
// bây giờ 20:03:10 ⇒ Truncate ra 20:00:00 ⇒ start = 19:51:00, giữa cửa sổ [19:50, 19:55)
recs := sc.Build(start, rand.New(rand.NewPCG(attackSeed, 0))) // 38 bản ghi "Failed password"
```

Giờ sự kiện nằm trọn trong một cửa sổ đã đóng. Lấy giờ hiện tại thì có lượt đợt tấn công vắt qua ranh cửa sổ: mỗi nửa đủ 10 lần là hai cảnh báo, không nửa nào đủ là không có cảnh báo.

IP không chép tay: `HTTPSender.Send` ghi tệp đáp án chỉ cho những dòng đã được 200, và bài đọc `src_ip` từ đó (`42.112.160.30`). Sau cùng `waitAlert` đòi API trả đúng một cảnh báo:

```text
rule_id=do-mat-khau  entity=src_endpoint.ip=42.112.160.30  event_count=38
```

## 3. Khái niệm Go mới

**`os/exec` và tự chạy lại chính mình.** `os.Args[0]` là đường dẫn binary đang chạy, ở đây là binary test. `exec.Command(os.Args[0], "-test.run=^TestAppHelper$")` mở một tiến trình chỉ chạy đúng một hàm test, và hàm đó gọi `app.Run`. Biến `E2E_CHILD_TARGET` phân biệt hai vai; không đặt thì `TestAppHelper` tự bỏ qua. So với Node: giống `child_process.fork(__filename)`, không cần build binary riêng, và mã trong con được race detector soi như mã trong cha.

- `cmd.Env` trùng khoá thì giá trị **đứng sau** thắng. Nhờ vậy `startChild` chỉ cần nối thêm `SIEM_STATE_DIR=...` vào cuối để ghi đè.
- `cmd.Wait()` phải được gọi đúng một lần. `startChild` gọi nó trong một goroutine rồi đóng kênh `done`; mọi chỗ khác chờ trên `done` (đóng kênh thì ai chờ cũng tỉnh).

**Tín hiệu và nhóm tiến trình.** `proc.Kill()` gửi `SIGKILL`: không bắt được, không `defer` nào chạy. Đóng `stdin` thì ngược lại, là lời mời tắt êm: con đọc hết, huỷ `ctx`, `app.Run` trả về. Con nằm cùng *nhóm tiến trình* với cha (mặc định của `exec`), nên bấm Ctrl-C ở terminal thì `SIGINT` tới cả nhà và không còn tiến trình mồ côi. Cha chết kiểu khác (kể cả bị `SIGKILL`) thì hệ điều hành đóng đầu ống của cha, con đọc thấy hết `stdin` và tự tắt. Vì thế bài không phải đặt `Setpgid` rồi tự giết cả nhóm; việc đó chỉ cần khi con lại đẻ cháu.

**`t.Cleanup` chạy ngược thứ tự đăng ký.** `newInstall` đăng ký xoá nhóm đọc Kafka trước, `startChild` đăng ký tắt con sau, nên lúc dọn con tắt trước rồi mới xoá nhóm (nhóm còn thành viên thì không xoá được). Jest cũng có `afterEach`, nhưng ở Go mỗi hàm trợ giúp tự đăng ký phần dọn của nó, người gọi không phải nhớ.

**`sync.OnceValue`.** `labReachable` bọc một hàm thành hàm chỉ chạy một lần và trả lại cùng kết quả cho mọi người gọi, kể cả gọi đồng thời. Bốn bài song song chỉ thử nối lab một lần.

**Bẫy:** `tell` và `eventually` gọi `t.Fatalf`, mà `Fatalf` chỉ được gọi từ goroutine của bài. Gọi từ goroutine khác thì chỉ goroutine đó thoát, bài vẫn chạy tiếp. Vì vậy vòng đọc lệnh trong con dùng `t.Errorf`.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| `docker stop clickhouse` | Lab dùng chung: các bài song song và lượt `make run` đang mở hỏng theo. Cái mất: không thử được việc kho tự khởi động lại |
| Chạy năm target bằng `app.Run` trong goroutine của bài | Không `SIGKILL` được một mình một target (ticket 28), và biến môi trường, công tắc của năm bản lẫn trong một tiến trình |
| Đặt một proxy ở địa chỉ trong cấu hình thay cho `WithXxxDial` | Được với ClickHouse, PostgreSQL; hỏng với Kafka, vì client nối thẳng tới địa chỉ broker quảng bá. Một cách cho cả ba dễ hiểu hơn |
| `t.Skip` khi lab chưa dựng | Lượt không thử gì hiện màu xanh. Bài hỏng với chữ `KHÔNG CHẠY` |
| Để bốn bài chạy trong `make test-integration` | Chúng phần lớn thời gian là chờ, chiếm chỗ chạy song song của bài khác. Tag `e2e` và job CI riêng |
| Năm tiến trình dùng chung `SIEM_STATE_DIR` | `ingest` khởi động lại lúc PostgreSQL chết có thể đang đọc tệp bản chụp mà `normalizer` ghi, và bài không còn chứng minh một máy `ingest` tự đứng được |

## 5. Thử phá

Đã làm thật, mỗi lần sửa một chỗ rồi trả lại:

| Sửa gì | Bài đỏ và câu báo |
|---|---|
| Có `WithClickHouseDial`, `WithPostgresDial` nhưng chưa nối vào đâu | `ClickHouseDown`: `mới có map[] báo clickhouse chết`. `PostgresDown`: `API trả 503 khi PostgreSQL bị dừng` không bao giờ xảy ra |
| Sink bỏ lô khi `INSERT` lỗi (`retry` trả `nil` sau khi đã báo) | `ClickHouseDown`: `sau 3m0s vẫn chưa được: kho có đủ sự kiện của đợt` |
| `ingest` ping PostgreSQL lúc khởi động | `PostgresDown`: con thoát mã 1, `tiến trình con mở cổng quản trị` không bao giờ tới |
| Bỏ `guard.OnKafka(p.reportKafka)` | `KafkaStartsLate`: `mới có map[] báo kafka chết, muốn đủ 2 tiến trình` |
| Luật đòi `lan >= 100` | `BruteForce`: `API trả 200 [], muốn một cảnh báo đếm 38` |

## 6. Tự kiểm

1. `tell` không chờ dòng `E2E_DONE` thì bài nào có thể đỏ ngẫu nhiên, và đỏ ở câu nào?
   <details><summary>Đáp</summary><code>ClickHouseDown</code>: đợt tấn công gửi trước khi đường bị cắt nên lọt vào kho, câu "kho có 0 dòng trong lúc ClickHouse bị dừng" đỏ.</details>
2. Vì sao `hold` đòi tiến trình nào cũng đã báo kho chết, thay vì chỉ chờ đủ một phút?
   <details><summary>Đáp</summary>Công tắc hỏng thì không kho nào bị cắt, mọi thứ chạy bình thường, và bài xanh mà không thử gì. Số đo <code>siem_dependency_up</code> bằng 0 là bằng chứng đường đã đứt thật.</details>
3. `PostgresDown` giết `ingest` rồi bật lại. Bản mới lấy token ở đâu để trả 200?
   <details><summary>Đáp</summary>Từ tệp bản chụp nguồn trong <code>state_dir</code> mà bản trước đã ghi. Đó là nửa thứ hai của INV-15.</details>
4. Cha bị `kill -9`. Con có sống mãi không?
   <details><summary>Đáp</summary>Không. Hệ điều hành đóng đầu ghi của ống, con đọc thấy hết <code>stdin</code>, huỷ <code>ctx</code> và tắt. Hạn 30 phút của <code>ctx</code> là chốt cuối nếu việc tắt bị kẹt.</details>
