# Bài 28. Nghe dây mạng của chính mình, rồi chết đúng một gói

## 1. Ticket này làm gì

Thêm mười ba ca giết tiến trình. Mỗi ca dựng một bản cài năm tiến trình, giết đúng một tiến trình ở đúng một khe (ví dụ "đã khai dải, chưa `INSERT`"), bật lại, gửi tiếp, rồi đòi ba điều: mọi dòng đã nhận 200 có trong kho, mỗi đợt dò mật khẩu đúng một cảnh báo, số đếm của cảnh báo bằng số dòng đã gửi.

```sh
make lab-up
go test -race -tags integration -run Kill ./internal/e2e/
```

Trên máy 20 lõi ngày 25/12/2026, mười ba ca chạy song song xong trong khoảng 35 giây. Mã sản phẩm không đổi dòng nào: mọi thứ nằm trong `internal/e2e`.

## 2. Đi theo một đầu vào

Ca `sink.before-insert`: `event-sink` đã khai dải offset ở Kafka nhưng chưa gửi `INSERT`. Đợt một có 20 dòng.

### 2.1. Đặt điểm giết

Bài cha gửi một dòng vào `stdin` của tiến trình con, như các lệnh cắt kho ở [bài 27](27-os-exec-va-tin-hieu.md):

```go
c.tell(t, "kill "+point)          // "kill sink.before-insert"
```

Con nhận và ghi vào `killer`:

```go
k.mu.Lock()
defer k.mu.Unlock()
k.armed = point                   // "" → "sink.before-insert"
ack()                             // in "E2E_DONE kill sink.before-insert" khi còn giữ khoá
```

### 2.2. Gói thứ nhất đi qua: khai dải

`sink.Service.flush` commit offset kèm metadata trước khi ghi kho. franz-go ghi yêu cầu đó bằng một lần `Write`, và `kafkaConn.Write` soi 12 byte đầu trước khi cho đi. Byte thật của một lượt:

```text
00 00 00 a6 | 00 08      | 00 0a   | 00 00 00 04      … siem-sink-batch/1|0|19 …
độ dài 166  | api_key 8  | bản 10  | correlation_id 4   metadata
```

```go
key := kmsg.Key(binary.BigEndian.Uint16(b[4:6]))   // 8 = OffsetCommit
switch c.k.kafkaRequest(key, b) {                  // trả pass:
case pass:                                         //   nhánh này chạy
case dieNow:                                       //   không: điểm đang đặt không phải before-declare
case dieOnAnswer:                                  //   không
}
return c.Conn.Write(b)                             // gói đi tới broker như thường
```

Trong `kafkaRequest`, việc đáng kể là một dòng ghi nhớ:

```go
if bytes.Contains(b, sinkIntent) {   // có "siem-sink-batch/" → vào nhánh này
	k.declared = true                 // từ giờ, "INSERT" đầu tiên là đúng khe
	if k.armed == sinkBeforeDeclare {  // không vào: đang đặt before-insert
		return dieNow
	}
	return pass
}
```

### 2.3. Gói thứ hai không bao giờ đi

```go
if bytes.Contains(b, chInsert) {                        // "INSERT INTO events" → vào
	if k.armed == sinkBeforeInsert && k.declared {      // đúng cả hai
		return dieNow
	}
	// …
}
```

`clickhouseConn.Write` nhận `dieNow` và gọi `die()`, không gọi `c.Conn.Write`:

```go
k.mu.Lock()                                                   // giữ luôn, không mở
os.Stdout.WriteString("\n" + killMarker + k.armed + "\n")     // "E2E_KILL sink.before-insert"
syscall.Kill(os.Getpid(), syscall.SIGKILL)
select {}                                                     // chờ nhân giết
```

### 2.4. Bài cha đòi đúng cái chết đó

`diedAt` đòi hai thứ: tiến trình kết thúc bằng tín hiệu `SIGKILL`, và đã in dấu của đúng điểm này. Thiếu dấu thì một panic, hay một lần hết bộ nhớ, sẽ bị tính là đã thử.

### 2.5. Bật lại

Tiến trình mới cùng `instance` vào lại nhóm Kafka, đọc metadata đã commit và làm lại đúng dải. Log thật, 15 ms sau dòng `ready`:

```json
{"msg":"replaying batch declared before last stop","target":"event-sink","partition":5,"offset":0,"first_offset":0,"last_offset":19}
```

Rồi đợt hai tới (offset 20..39). Cuối bài, kho có 40 dòng ở partition 5, offset 0..39, không dòng trùng, và API trả hai cảnh báo, mỗi cảnh báo đếm 20.

### 2.6. Vì sao kéo lịch của luật

Luật chạy mỗi phút, nên chờ nhịp thật thì mỗi ca mất 75 tới 145 giây mà chẳng thử thêm gì. `runDue` đặt `next_run_at = now()` trong `siem.rule_state`; `jobs` thấy ở nhịp 5 giây kế. Nhận quyền, tính và ghi vẫn đi đường thật. Cả bộ từ 146 giây xuống 34 giây.

## 3. Khái niệm Go mới

**Nhúng interface để bọc.**

```go
type kafkaConn struct {
	net.Conn          // nhúng: kafkaConn tự có Close, LocalAddr, SetDeadline…
	k *killer
	// …
}
func (c *kafkaConn) Write(b []byte) (int, error) { /* soi */ return c.Conn.Write(b) }
```

`kafkaConn` là một `net.Conn` mà chỉ phải viết `Write` và `Read`. Trong TypeScript, bạn phải viết `class Spy implements Conn` rồi chuyển tiếp từng phương thức, hoặc dùng `Proxy`. Hai bẫy: phương thức của giá trị bên trong **không** gọi ngược vào bản ghi đè của bạn (không có `this` ảo như class); và lớp bọc che mất những interface phụ mà giá trị thật có (ở đây là `syscall.Conn` mà thư viện ClickHouse dùng để kiểm kết nối). Vì bẫy thứ hai, chỉ bọc khi bài đặt `E2E_KILLABLE`.

**TCP là dòng byte, không phải dòng gói.** Một lần `Read` có thể trả nửa khung, hay một khung rưỡi. `responseFrames.next` gom đủ 8 byte đầu (độ dài và `correlation_id`), bỏ qua phần thân, rồi gom khung kế. Ở Node bạn gặp đúng chuyện này với `socket.on('data')`. Chiều ghi thì dễ hơn vì franz-go ghi trọn một yêu cầu mỗi lần `Write`, điều này là thói quen của thư viện chứ không phải lời hứa của TCP.

**`correlation_id`.** Một kết nối Kafka có thể đang chờ nhiều câu trả lời. Mỗi yêu cầu mang một số, câu trả lời chép lại số đó, nên "giết khi Kafka xác nhận đúng yêu cầu `Produce` này" là: nhớ số lúc ghi, chờ số đó lúc đọc.

**Đọc vì sao tiến trình con chết.**

```go
var exit *exec.ExitError
errors.As(c.err, &exit)                       // lỗi của cmd.Wait
status := exit.Sys().(syscall.WaitStatus)     // phần riêng của Unix
status.Signal() == syscall.SIGKILL
```

Node đưa sẵn `(code, signal)` vào sự kiện `exit`; Go bắt bạn hỏi hệ điều hành qua `Sys()`.

## 4. Vì sao không làm cách khác

- **Proxy ngoài tiến trình, giết từ bài cha.** Proxy thấy gói rồi mới ra lệnh giết; tiến trình vẫn chạy thêm một đoạn, nên "trước khi commit" có khi là sau. Chết từ trong lời gọi `Write` thì gói chắc chắn chưa rời tiến trình.
- **Móc trong mã sản phẩm** (`if testHook != nil { testHook() }`). Dễ viết hơn nhiều, nhưng mã được thử không còn là mã chạy thật, và mỗi điểm mới lại sửa đường nóng.
- **Một điểm cho mỗi tiến trình.** Mỗi khe bắt một lỗi khác nhau; xem bảng dưới.

## 5. Thử phá

Đã tự thử ngày 25/12/2026, mỗi lần một thay đổi trong mã sản phẩm:

| Đổi | Ca đỏ | Câu đỏ |
|---|---|---|
| `publish.Batch.Send` trả `nil` ngay, không chờ Kafka (phá INV-01) | `ingest.before-produce`, `ingest.after-produce` | `POST /ingest trả 200` khi giết; `20/20 dòng đã nhận 200 không có trong kho` |
| `sink.flush` commit offset trước `INSERT` | `sink.before-insert` | `20/20 dòng đã nhận 200 không có trong kho` |
| `normalizer` commit trước khi ghi `events.norm` | `normalizer.before-produce`, `normalizer.after-commit` | như trên |
| Mã cảnh báo dùng `uuid.New()` thay mã bản cài (phá INV-05) | cả ba ca `jobs` | `có 2 cảnh báo, muốn đúng một` |
| Đóng lại cùng kết luận bị từ chối | `api.during-close` | `gửi lại yêu cầu đóng: 409` |

Ở dòng thứ hai, ba ca còn lại của sink vẫn xanh. Đó là lý do phải có nhiều điểm: một lỗi thứ tự chỉ lộ ở đúng khe nằm giữa hai bước bị đảo.

## 6. Tự kiểm

1. Vì sao DSN của bài đặt `default_query_exec_mode=exec`?
   <details><summary>Đáp</summary>Mặc định pgx chuẩn bị câu một lần rồi những lần sau chỉ gửi tên câu. Bộ giết tìm chữ SQL trên dây, nên sẽ không thấy gì từ lần thứ hai.</details>
2. `arm` gọi `ack()` khi còn giữ khoá để làm gì?
   <details><summary>Đáp</summary><code>die()</code> cũng phải lấy khoá đó. Vậy dòng "đã đặt" luôn ra trước khi điểm kịp nổ; nếu không, tiến trình có thể chết trước khi in và bài cha chờ dòng đó tới hết hạn.</details>
3. Giết ở `ingest.after-produce` thì Kafka đã có lô, bên gửi lại gửi lại đúng lô. Sao cảnh báo vẫn đếm 20 chứ không phải 40?
   <details><summary>Đáp</summary>Cùng mã lô và cùng số thứ tự dòng cho cùng <code>event_id</code>. Kho có thể có hai dòng, luật đếm <code>event_id</code> khác nhau (INV-02).</details>
4. Ba ca của `jobs` chờ luật chạy xong một lượt rồi mới đặt điểm. Đặt ngay lúc bật thì sao?
   <details><summary>Đáp</summary>Lượt đầu chạy trên kho rỗng. <code>jobs.after-acquire</code> sẽ nổ ở lượt đó, khi chưa có gì để làm dở, và lần chạy lại không chứng minh được gì về cảnh báo.</details>
5. Kết nối PostgreSQL chết khi "câu trả lời của UPDATE đóng về". Sao không chết ngay sau khi gửi câu đó?
   <details><summary>Đáp</summary>Gửi xong chưa biết máy chủ đã chạy chưa, nên ca thử lúc đỏ lúc xanh. Có câu trả lời thì chắc đã ghi, còn người gọi thì chắc chưa biết.</details>
