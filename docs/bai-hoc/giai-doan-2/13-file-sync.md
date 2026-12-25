# Bài 13. `Write` xong chưa phải là đã ghi

## 1. Ticket này làm gì

Trả lời một câu: đang nhận log mà mất điện thì những dòng đã trả 200 có mất không. Cả bản cài chạy trong một máy ảo, log gửi vào từ ngoài, rồi tiến trình QEMU bị `SIGKILL`. Bật lại đúng ổ đó và so kho với sổ của bên gửi.

```sh
make powercut ROUNDS=20 SEED=7
```

```text
doi-chung-0: gửi 16.9 giây rồi cắt, 3337 dòng đã nhận 200, mất 164 …     # cố ý bỏ hai cấu hình fsync của Kafka
vong-1: gửi 28.5 giây rồi cắt, 5565 dòng đã nhận 200, mất 0, trùng 0, đọc bù 0, cảnh báo 1 …
```

## 2. Đi theo một đầu vào

Đầu vào: một lô hai dòng của đợt dò mật khẩu, mã lô `01a2ad12-0c35-…`. `loggen` gửi, nhận 200, rồi gọi `appendEntry`:

```go
line, err := json.Marshal(LedgerEntry{Batch: b.id, Lines: len(b.records), Body: b.body})
// {"batch":"01a2ad12-0c35-7d11-9a53-1f0c2b7e8a10","lines":2,"body":"PDg1PjEg…"}   Body là []byte nên thành base64
if _, err := l.Write(append(line, '\n')); err != nil { … }  // không vào; dòng đang nằm trong RAM của kernel
if err := l.Sync(); err != nil { … }                        // về được tới đây là dòng đã nằm trên đĩa
return nil                                                  // goroutine này giờ mới được gửi lô kế
```

Điện mất. Sau khi bật lại, bài thử đọc sổ và tính `event_id` của từng dòng, bằng đúng hàm mà cửa nhận dùng:

```go
for line := range bytes.Lines(e.Body) {
	ids.HTTPEventID(in.id, source, e.Batch, uint64(n), bytes.TrimSuffix(line, []byte("\n")))
	n++
}
```

```text
0  <85>1 2026-12-25T11:40:00.511000Z bastion-02 sshd … Failed password for root …    a25df479b34d1bd77b3e8442d81ddfbf
1  <85>1 2026-12-25T11:40:01.205000Z bastion-02 sshd … Failed password for admin …   b202bcce7dbfd3bed040675a7d9e0b94
```

Rồi hỏi kho hai mã đó có mặt không. So từng mã chứ không so số lượng, vì sau khi bật lại vài dòng có thể nằm trong kho hai lần: vòng 0 có 378 dòng như vậy. Đếm thì một dòng thừa che một dòng mất.

## 3. Khái niệm Go mới

**`os.File.Sync`.** `Write` trả về nghĩa là kernel đã nhận, chưa phải ổ đĩa. Giống `fs.write` của Node; `Sync` là `fs.fsync`. Tiến trình chết sau `Write` thì không mất gì, vì kernel vẫn ghi nốt. Mất điện thì mất. Giá của nó, đo trên máy này:

```text
500 lần ghi 200 byte, Sync=false: mỗi lần 1µs
500 lần ghi 200 byte, Sync=true:  mỗi lần 2.073ms
```

Hai nghìn lần chậm hơn. Vì vậy không ai `Sync` mặc định, và quên nó thì không bài thử thường nào thấy. Sổ của ta trả giá đó cho mỗi lô: một cuốn sổ mất dòng cuối sẽ kết tội oan, hay tệ hơn, tha nhầm.

Tạo tệp mới thì còn phải `Sync` cả **thư mục**: tên tệp nằm trong thư mục, không nằm trong tệp. `syncDir` mở thư mục như một tệp rồi gọi cùng hàm.

**`SysProcAttr`: tiến trình con chết theo ai.** Mặc định, con ở chung nhóm với cha và sống lâu hơn cha:

```text
không đặt gì               cha bị kill -9 → con vẫn chạy, thành con của systemd
Setpgid + Pdeathsig        cha bị kill -9 → con chết theo
```

```go
v.cmd.SysProcAttr = &syscall.SysProcAttr{
	Setpgid:   true,            // Ctrl-C ở terminal gửi SIGINT cho cả nhóm; QEMU nhận nó thì tắt êm, và bài đo sai
	Pdeathsig: syscall.SIGKILL, // bài chết thì kernel giết QEMU: không còn máy ảo 4 GB nào chạy mà không ai biết
}
```

`Pdeathsig` chỉ có ở Linux, và nó gắn với **luồng** hệ điều hành đã sinh con chứ không với tiến trình. Go có thể đóng một luồng khi goroutine khoá luồng (`runtime.LockOSThread`) kết thúc; ở đây không ai làm vậy.

**Biết con chết vì gì.** `cmd.Process.Kill()` chỉ gửi tín hiệu. Phải `Wait` rồi đọc `ProcessState` mới biết nó chết vì tín hiệu nào. `cut` đòi đúng `SIGKILL`: QEMU đã tự thoát từ trước thì vòng đó không đo gì cả.

**Hai tầng hạn.** `context.WithTimeoutCause` cho cả vòng (20 phút), và một hạn ngắn hơn cho từng lần hỏi (một phút). Thiếu tầng trong thì một lệnh `ssh` treo ăn hết hạn của cả vòng, và câu lỗi không nói được nó treo ở đâu.

## 4. Vì sao không làm cách khác

- **`kill -9` siem-go.** Kernel vẫn ghi nốt phần nằm trong bộ nhớ, nên quên fsync ở đâu bài cũng xanh.
- **Gửi log từ trong máy ảo.** Sổ mất cùng với thứ nó phải làm chứng.
- **So sổ sau khi đối soát chạy.** Kho mất một khối thì đối soát lấy lại từ Kafka trong 5 phút, và lỗi fsync của ClickHouse biến mất. Bài đòi thêm: từ lúc bật lại, số dòng đọc bù phải là 0.
- **QEMU với `cache=unsafe`.** Nhanh hơn nhiều, vì nó bỏ qua lệnh đẩy của máy ảo. Khi đó mọi vòng đều mất dữ liệu dù siem-go đúng. `checkArgs` đọc dòng lệnh thật từ `/proc` và từ chối.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ `Sync` khi ghi sổ | `TestLedger_SyncedBeforeNextBatch`: thứ tự "200 ghi 503 200 ghi", muốn có "sync" sau mỗi "ghi" |
| Ghi sổ trước khi gửi | Cùng bài: "sổ có 6 lô, cửa nhận 3" |
| `Body` là `string` thay vì `[]byte` | Cùng bài: "event_id tính từ sổ khác event_id của cửa nhận". JSON thay byte `0xff` bằng U+FFFD |
| `cache=unsafe` trong dòng lệnh QEMU | `TestCheckArgs`: "fsync inside the guest would mean nothing" |
| Bỏ hai cấu hình fsync của Kafka, chạy thật | Chính là phép đối chứng: mất 164 trên 3.337 dòng |

Bài này còn tìm ra một điều không liên quan tới điện. Máy ảo dùng Docker 26 của Debian 13, và bản cài không lên được: `unable to find getent command`. Docker bản đó tìm `getent` **bên trong** image khi đưa bí mật vào, mà image của siem-go không có chương trình nào khác. `up.sh` giờ đòi Docker 28 trở lên và nói thẳng.

## 6. Tự kiểm

1. Vì sao sổ được ghi sau khi nhận 200, không phải trước khi gửi?
   <details><summary>Đáp</summary>Sổ chứa lời hứa của siem-go. Lô gửi rồi mà chưa có 200 thì siem-go chưa hứa gì, mất cũng không sai.</details>
2. Dòng cuối của sổ bị cụt. Bỏ qua nó có che giấu một chỗ mất không?
   <details><summary>Đáp</summary>Có thể bỏ sót đúng một lô đã nhận 200 mà <code>loggen</code> chưa kịp ghi. Nó không làm bài báo oan, và 20 vòng thì hàng nghìn lô khác vẫn được so.</details>
3. Máy ảo này không bắt được loại lỗi nào của ổ đĩa thật?
   <details><summary>Đáp</summary>Ổ nói "đã ghi xong" khi dữ liệu còn trong bộ đệm của chính nó. Ở đây thứ đã ra khỏi máy ảo nằm trong RAM của máy chủ, và RAM đó không mất.</details>
4. Bỏ phép đối chứng đi, 20 vòng vẫn xanh. Còn tin được không?
   <details><summary>Đáp</summary>Không. Xanh có thể vì siem-go đúng, hay vì cú cắt không cắt gì. Chỉ phép đối chứng phân biệt được hai điều đó.</details>
