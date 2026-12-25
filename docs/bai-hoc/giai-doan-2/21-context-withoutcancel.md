# Bài 21. Dọn dẹp khi đã bị huỷ

## 1. Ticket này làm gì

Mỗi tuần, máy tự dựng lại cả hai kho từ bản lưu ở ngoài máy, vào một chỗ tạm, rồi so với bản kê. Bản sao lưu chưa khôi phục thử thì chưa biết là có dùng được không.

```text
$ siemctl restore verify
Bước 1: dựng lại PostgreSQL ở chỗ tạm
Bước 2: đọc bản kê 7 ngày gần nhất
Bước 3 và 4: tải 4 tệp, giải mã, nạp vào ClickHouse trống
Bước 5: so 4 tệp mà PostgreSQL ghi nhận với kho đối tượng
ĐẠT lúc 2026-12-25T13:22:05Z, chạy 16s: 4 tệp, 53 sự kiện, 0.1 MB, gồm ngày cũ 2026-11-15
```

Chỗ tạm là hai container và hai volume, có khi nặng vài GB. Lệnh bị Ctrl-C, hết hạn hay bị giết ở bất cứ đâu thì chúng cũng không được nằm lại, và bản đang chạy không được đổi một dòng nào.

## 2. Đi theo một đầu vào

Đầu vào: tệp giữ dải `[30, 45)` của partition 0, trong đó offset 40 và 41 thiếu vì kho từ chối. Bản kê ghi `rows: 13`.

`continuous` kiểm bản kê trước khi tải gì:

```go
excused.Within(f.Range).Len()          // 2: đúng hai offset có lý do
f.Rows < f.Len()-2                     // 13 < 15-2 là sai → tệp đủ, đi tiếp
fs[i-1].To != f.From                   // tệp trước tới 30, tệp này từ 30 → nối nhau
```

`loadFile` nối thẳng kho đối tượng vào ClickHouse, không qua đĩa:

```go
pr, pw := io.Pipe()
go func() {
	err := archive.Open(ctx, cfg.Store, f, cfg.Key, pw) // tải → băm → giải mã → băm → ghi vào pw
	_ = pw.CloseWithError(err)                          // err = nil: bên kia thấy EOF, tức tệp trọn
	opened <- err
}()
loadErr := events.Load(ctx, pr) // INSERT … FORMAT Parquet, đọc từ pr → nil
```

Rồi đếm lại:

```go
rows, ids, err := events.Count(ctx, f.TopicID, f.Partition, f.Range) // 13, 13
rows != f.Rows || ids != f.EventIDs                                  // sai → tệp này đạt
```

Đổi một bit gần cuối tệp thì đi đường khác. `Open` trả `ErrDamaged`, `pw.CloseWithError` đưa đúng lỗi đó sang bên đọc, HTTP bị cắt giữa chừng nên ClickHouse không ghi dòng nào, và `Load` cũng trả lỗi. Cả hai bên cùng lỗi, và phải chọn ai là nguyên nhân:

```go
if err := <-opened; err != nil && !errors.Is(err, errStopped) && !errors.Is(err, io.ErrClosedPipe) {
	return stepOf(StepFiles, f.Key, err) // vào nhánh này: "bước 3", kèm tên tệp
}
```

Nếu bên ghi chỉ than rằng ống đã đóng thì nó là nạn nhân, và lỗi thật nằm ở kho: bước 4.

## 3. Khái niệm Go mới

**`context.WithoutCancel`.** Huỷ `ctx` nghĩa là "dừng việc", nhưng dọn dẹp lại đúng là việc phải làm lúc đó. Lệnh `docker compose down` chạy bằng `ctx` đã huỷ thì chết trước khi kịp làm gì:

```go
defer func() {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanTimeout)
	defer cancel()
	err = errors.Join(err, cfg.Sandbox.Clean(cctx))
}()
```

`WithoutCancel` giữ mọi giá trị trong `ctx` và bỏ phần huỷ. Nó bỏ luôn cả hạn, nên phải đặt hạn mới: dọn mà treo thì lệnh không bao giờ thoát. `context.Background()` cũng chạy được, nhưng mất các giá trị, và người đọc không biết là cố ý hay quên.

**Kết quả có tên và `defer`.** `func Verify(…) (v Verdict, err error)`: hàm trong `defer` chạy sau khi `return` đã gán hai biến đó và trước khi người gọi nhận chúng. Nhờ vậy lỗi dọn dẹp được ghép vào `err`, không che lỗi gốc. Không đặt tên thì `defer` chỉ sửa được một bản sao mà không ai đọc.

**Thứ tự của `defer` là ngược.** Cái đăng ký sau chạy trước. Ở `Verify`, dọn chỗ tạm đăng ký sau dòng tính `v.Took`, nên thời gian in ra gồm cả lúc dọn. Ở `runRestore`, đóng kết nối PostgreSQL đăng ký đầu tiên nên chạy cuối cùng: kết nối đó giữ khoá "chỉ một lượt mỗi lúc", và nhả sớm thì lượt khác bắt đầu trong khi ta còn đang dọn.

**`defer` không chạy khi bị `SIGKILL`.** Không gì chạy cả. Nên `Verify` còn dọn một lần nữa ở **đầu** hàm, cho lần chết trước. Muốn chắc chắn thì phải có cả hai chỗ.

**`io.Pipe` là hai đầu phải cùng đóng.** `Write` chặn tới khi có người `Read`. Bên đọc bỏ đi mà không đóng `pr` thì goroutine bên ghi kẹt mãi, và `<-opened` cũng vậy.

## 4. Vì sao không làm cách khác

- **Chạy trong `jobs`.** Phải đưa cho nó quyền điều khiển Docker, tức quyền root trên máy, trong khi nó xử lý dữ liệu do người lạ gửi. systemd gọi `siemctl` trên máy chủ thì `jobs` không cầm gì thêm.
- **Khôi phục vào một database khác của chính PostgreSQL đang chạy.** Nhầm một cái tên là ghi vào dữ liệu thật.
- **Chép câu tạo bảng vào bài khôi phục.** Tệp cũ có nạp được vào lược đồ mới không là một phần của câu hỏi, nên phải dùng đúng migration của sản phẩm.
- **Tệp khoá trong `/tmp`** để chặn hai lượt cùng lúc. Kernel không cho root mở tệp của người khác trong thư mục ai cũng ghi được, nên một lần chạy tay của bạn sẽ làm lượt hằng tuần của root hỏng. Khoá advisory của PostgreSQL thuộc về bản cài, và tự nhả khi kết nối đứt.
- **Tính phần mất từ tệp mới nhất.** Bản đầu làm vậy. Một partition kẹt cả tuần bị tệp mới của partition khác che mất. Giờ con số lấy từ giờ mà mọi partition đều đã xuất tới.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Dọn bằng `ctx` thay vì `WithoutCancel` | `TestRestoreVerify_NeverTouchesLive` đỏ: bị ngắt xong thì chỗ tạm còn nguyên |
| Bỏ lần dọn ở đầu hàm | `TestRestoreVerify_KilledMidway`: lượt sau hỏng ở bước 1, "remove 'postmaster.pid' only if PostgreSQL is not running" |
| `archive_mode=on` ở bản dựng lại | `TestRestoreVerify_DoesNotPushWAL`: `00000002.history` và ba đoạn WAL lạ nằm trong kho sao lưu của bản thật |
| Bỏ `SYSTEM STOP TTL MERGES` | `TestRestoreVerify_OK_F18` đỏ: ClickHouse tự xoá những dòng đã quá hạn giữ, dù vừa nạp xong |
| Không đóng `pr` khi kho dừng | `TestVerify_BlamesTheRightStep_F18` treo tới khi hết hạn |
| Lỗi của kho luôn thắng | Cùng bài: tệp hỏng bị đổ cho bước 4 |

## 6. Tự kiểm

1. Vì sao không viết `defer cfg.Sandbox.Clean(ctx)` cho gọn?
   <details><summary>Đáp</summary>Ba lý do: <code>ctx</code> có thể đã huỷ, lỗi dọn bị nuốt mất, và tham số của <code>defer</code> được tính ngay lúc đăng ký.</details>
2. Đĩa còn 5 GB. Lệnh thoát mã mấy, và <code>-last</code> nói gì?
   <details><summary>Đáp</summary>Mã 3, "không chạy". Lần đạt cũ vẫn được giữ, nhưng <code>-last</code> thoát lỗi kèm <code>not_run</code>. Tám ngày không có lần đạt thì thành sự cố gấp.</details>
3. Tệp cuối cùng và bản kê của nó cùng biến mất. Bước nào thấy?
   <details><summary>Đáp</summary>Bước 5. Các dải còn lại vẫn nối nhau nên bước 2 không biết; PostgreSQL dựng lại thì còn nhớ tệp đó.</details>
4. Khoá trong tay lệnh này ghi được gì lên hai bucket?
   <details><summary>Đáp</summary>Không gì cả. Đó là khoá chỉ đọc, cùng khoá in trên phiếu. Cấu hình của chỗ tạm có sai thì cũng không phá được bản sao lưu.</details>
