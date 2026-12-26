# Bài 17. Làm lại mà không làm hai lần

## 1. Ticket này làm gì

`jobs` chết ở bất cứ bước nào của việc xuất, rồi chạy lại: các tệp của bản lưu vẫn nối nhau, không hở, không chồng. PostgreSQL bị khôi phục về hôm qua cũng vậy.

```sh
go test -race -tags integration -run 'KillEveryStep|Restored' ./internal/archive
```

Mười ba lần giết, mỗi lần một database và một bucket riêng, khoảng 20 giây.

## 2. Đi theo một đầu vào

Đầu vào: `jobs` chết ở bước 8, **sau** khi kho đối tượng đã nhận bản kê của `[50, 450)` nhưng chưa kịp ghi vào PostgreSQL. Tiến trình mới lên, `run` hỏi đã xuất tới đâu:

```go
parts, err := pending(ctx, a.cfg.DB) // archive_files trống → partition 2: From 50, To 1200
var s *shelf
trusted := h.Epoch() == a.epoch+1    // Epoch() = 2, a.epoch = -1 → 2 == 0 → sai
if !trusted {
	s = newShelf(a.cfg.Store)        // "có thể có tệp mà PostgreSQL không biết"
}
```

`export` lấy dải `[50, 550)`, và vì `s` khác `nil` nên hỏi `adopt` trước:

```go
name, version, err := s.find(ctx, topicID, 2, 50, since, now)
// liệt kê events/dt=2026-12-22/, …-23/ → thấy events/dt=2026-12-23/p=2/0b9d6c1e-50-450.json
m, err := readManifest(ctx, a.cfg.Store, name, version) // From 50, To 450, Rows 400
why, err := a.doubt(ctx, name, m, …)                    // đúng bản cài, đúng topic, kho cũng có 400 dòng, tệp khớp băm → ""
return f, true, insertFile(…)                           // chỉ ghi một dòng vào PostgreSQL
```

`partition` nhận về `f.To = 450` và đi tiếp từ đó: `[450, 950)`, `[950, 1200)`. Không có nhánh "nhận bản kê có sẵn" thì nó xuất `[50, 550)`, và offset 50–449 nằm ở hai tệp.

## 3. Khái niệm mới

**Mỗi bước để lại một dấu, và thứ tự của dấu là lời hứa.** Tệp, rồi bản kê, rồi PostgreSQL. Dấu sau chỉ có khi dấu trước đã chắc:

| Chết khi | Còn lại gì | Lượt sau |
|---|---|---|
| chưa gửi tệp | tệp tạm trên đĩa | dọn, làm từ đầu |
| đã gửi tệp, chưa có bản kê | một phiên bản không ai trỏ tới | gửi phiên bản mới; cái cũ mồ côi, vô hại |
| đã gửi bản kê, chưa `COMMIT` | bản kê | nhận lại |
| đã `COMMIT` | đủ cả ba | không làm gì |

Giống ghi tệp tạm rồi `rename`: bản kê đóng vai `rename`.

**Không so băm để biết "đã làm rồi".** Cách quen là băm nội dung, trùng thì bỏ qua. Ở đây không dùng được: `age` sinh khoá ngẫu nhiên cho mỗi tệp, nên làm lại đúng dải đó cũng ra byte khác.

**`defer` chạy khi hàm về, không chạy khi tiến trình chết.** `export` có `defer os.Remove(tmp.Name())`. Lỗi, `panic`, `ctx` huỷ: nó đều chạy. `kill -9` thì không. Vì vậy `sweep` dọn tệp cũ ở đầu mỗi lượt, và bài thử tự bỏ một tệp rác vào đó để chắc là có người dọn.

**Hàm mà zero value nói sai.** `epoch` lúc đầu là `-1`, không phải `0`. PostgreSQL mới tinh cho lần chạy đầu số 1, và 1 đứng liền sau 0: một bản cài dựng lại sẽ tưởng mình vừa chạy xong, không nhìn lên kho đối tượng, rồi ghi đè lên mọi thứ đang có ở đó. Zero value chỉ dùng được khi nó đúng là "chưa có gì".

## 4. Vì sao không làm cách khác

- **Luôn liệt kê kho đối tượng trước mỗi lượt.** Đúng, nhưng 48 lượt mỗi ngày, mỗi lượt vài lần liệt kê, và kho thuê tính tiền từng lần. Chỉ liệt kê khi có lý do để ngờ.
- **Ngờ khi lượt trước có ghi lỗi.** Bản đầu làm vậy. Bài thử "tiến trình còn sống" đỏ: lượt bị ngắt lúc tắt thì không ghi lỗi nào, và một bản `jobs` khác không biết có chuyện. Số thế hệ của quyền chạy thì không giấu được: ai chạy, tốt hay không, số cũng tăng một. Nó còn che luôn ca PostgreSQL quay về hôm qua, vì số đó cũng quay về.
- **Tin bản kê tìm thấy.** Ai có khoá ghi bucket đều đặt được một bản kê giả vào đúng tên của dải kế tiếp. Nhận nó là bỏ qua dải thật.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Không bao giờ tìm bản kê có sẵn | `KillEveryStep` bước 8 và 9: "bản kê mà PostgreSQL không biết: …-50-450.json" |
| Chỉ ngờ lúc khởi động | `PostgresRestoredToYesterday`: "bản kê của …-200-300 có 2 phiên bản, muốn 1" |
| `noEpoch = 0` | Cùng bài, ca khởi động lại: xuất lại 3 tệp đã có |
| Gửi bản kê trước khi tải tệp về băm lại | Mọi ca: "có 2 phiên bản, muốn 1" |
| Bỏ phần dọn tệp tạm | Mọi ca: "còn sót 1 tệp tạm" |
| Tin số dòng ghi trong bản kê | `ForeignManifestIgnored`: bản kê khai 41 dòng cho 40 dòng thật vẫn được nhận |

## 6. Tự kiểm

1. Vì sao phiên bản mồ côi không cần dọn?
   <details><summary>Đáp</summary>Không gì trỏ tới nó, nên khôi phục không bao giờ đọc nó. Mà <code>jobs</code> cũng không xoá được: khoá của nó không có quyền đó. Hết 12 tháng thì bucket tự xoá.</details>
2. Lượt trước xuất tệp 400 offset, lượt này cỡ tệp là 500. Tệp nhận lại dài bao nhiêu?
   <details><summary>Đáp</summary>400. Dải là của bản kê, không phải của lượt đang chạy.</details>
3. Kho đối tượng chết đúng lúc <code>find</code> đang liệt kê. Coi là "không thấy gì" có được không?
   <details><summary>Đáp</summary>Không. Danh sách dở mà coi là đủ thì ra hai tệp cho một dải. <code>Versions</code> trả lỗi, và cả lượt dừng.</details>
4. Hai bản <code>jobs</code>: A chết ở bước 9, B lên thay sau một lượt tốt của chính nó hồi sáng. B có liệt kê không?
   <details><summary>Đáp</summary>Có. Lượt của A đã làm số thế hệ tăng thêm một, nên số của B không còn liền sau lượt tốt của nó.</details>
