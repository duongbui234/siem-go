# Bài 16. Nối ống `io`

## 1. Ticket này làm gì

Sự kiện đã đối soát rời khỏi máy: mỗi dải offset thành một tệp Parquet đã mã hoá ở kho đối tượng, kèm một bản kê có băm. `jobs` chạy việc này 30 phút một lần.

```sh
bin/siemctl archive status -config deploy/lab/siem.yaml
```

```text
Bản lưu: bucket siem-go-archive ở localhost:8334 dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất 365 ngày.
Đã xuất tới: 2026-12-25T11:57:19Z, trễ 12s
Trong bản lưu: 19 tệp, 8495 sự kiện, 1.4 MB; còn 0 sự kiện đã đối soát chưa xuất
Xuất: lần cuối 2026-12-25T11:57:21Z, không thấy sự cố
```

## 2. Đi theo một đầu vào

Đầu vào: dải `[100, 700)` của partition 3 trong `TestArchive_RoundTrip`. Năm offset 400–404 thiếu vì kho từ chối, nên kho có 595. `seal` lấy dải đó:

```go
plain, stored := sha256.New(), sha256.New()                                    // hai bộ băm, chưa có byte nào
sealed, err := age.Encrypt(io.MultiWriter(tmp, stored), a.recipients...)       // ghi vào sealed → bản mã ra tmp và stored
rows, err := a.cfg.Replica.WriteParquet(ctx, …, io.MultiWriter(plain, sealed)) // kho ghi Parquet vào plain và sealed
// rows = 595. Lúc này khối cuối của bản mã còn nằm trong sealed
if err := sealed.Close(); err != nil { … }                                     // khối cuối ra tmp
if rows != m.Rows { … }                                                        // 595 == 595 → đi tiếp
m.Bytes, err = tmp.Seek(0, io.SeekCurrent)                                     // đang đứng ở cuối tệp = cỡ tệp
m.SHA256Plain, m.SHA256Stored = Digest(plain.Sum(nil)), Digest(stored.Sum(nil))
```

Không dòng nào cầm cả tệp. Mỗi khúc 32 KB đi hết đường ống rồi khúc sau mới tới:

```text
kết nối HTTP ─▶ io.Copy ─▶ MultiWriter ─┬▶ plain  (băm Parquet)
                                        └▶ sealed (age) ─▶ MultiWriter ─┬▶ tmp    (đĩa)
                                                                        └▶ stored (băm bản mã)
```

`upload` gửi `tmp`, tải đúng phiên bản vừa ghi về, băm lại rồi mới gửi bản kê. Một bản kê thật trên lab, rút gọn:

```json
{"version":1, "topic_id":"033c3457-f995-…", "partition":10, "from":459, "to":886, "rows":427, "event_ids":427, "excused":[],
 "version_id":"670b82c5…", "bytes":73175, "sha256_plain":"25b14a2b…", "sha256_stored":"5fc36c01…"}
```

Mở tệp đó không cần siem-go, chỉ cần khoá đọc:

```sh
age -d -i khoa 033c3457-459-886.parquet.age > a.parquet      # sha256 ra đúng 25b14a2b…
clickhouse local -q "SELECT count(), min(offset), max(offset) FROM file('a.parquet')"   # 427  459  885
```

## 3. Khái niệm Go mới

**`io.Writer` là một chỗ nối.** Interface chỉ có một hàm, `Write([]byte) (int, error)`. Tệp có nó, bộ băm có nó, bộ mã hoá có nó, nên ghép kiểu gì cũng được. `hash.Hash` **là** một `io.Writer`: băm là "ghi vào rồi hỏi `Sum`".

**`io.MultiWriter`** nhận một khúc và đưa cho từng người theo thứ tự. Một người lỗi thì dừng, lỗi đi ngược lên tới `io.Copy`: đĩa đầy ở `tmp` làm `WriteParquet` trả lỗi, và kết nối tới kho được đóng.

**So với `stream.pipeline` của Node.** Node đẩy: nguồn phát, đích báo "đầy rồi" bằng `false`, `pipeline` lo `pause` và `resume`. Go không có khái niệm đó. `Write` về thì mới có khúc kế, nên đích chậm thì cả đường ống tự chậm theo.

**`io.TeeReader`** là cùng ý ở phía đọc: đọc tới đâu, chép cho người thứ hai tới đó. Ở đây đường ống bắt đầu bằng ghi nên dùng `MultiWriter`; lúc khôi phục, đường ống bắt đầu bằng đọc, và `TeeReader` hợp hơn.

**`Close` có thể là lần ghi cuối.** `age` ghi theo khối 64 KB và giữ khối dở lại tới `Close`. `gzip.Writer`, `bufio.Writer` (với `Flush`) cũng vậy. Vì thế lỗi của `Close` phải được xét, và `defer sealed.Close()` ở đây là sai: nó chạy sau khi đã đo cỡ tệp và lấy băm.

**Đo xem có ai ôm cả tệp không.** `runtime.MemStats.TotalAlloc` là tổng số byte từng xin, chỉ tăng. 500.000 dòng:

```text
tệp 12.1 MB, cả lượt xin 4.2 MB
đổi io.Copy thành io.ReadAll:   cả lượt xin 26.7 MB
```

## 4. Vì sao không làm cách khác

- **ClickHouse ghi thẳng ra S3.** Nhanh hơn, nhưng nhà cho thuê đọc được mọi dòng log ([ADR-0044](../../adr/0044-ban-luu-ma-hoa-truoc-khi-roi-may.md)).
- **Tệp tạm chưa mã hoá, rồi mã hoá sau.** Dễ viết hơn. Tiến trình chết ở giữa thì bản rõ nằm lại trên đĩa.
- **Ống thẳng từ kho lên S3, không tệp tạm.** Mạng đứt thì phải hỏi lại kho từ đầu, và S3 đòi biết cỡ tệp trước khi gửi.
- **Tin câu "200" của kho đối tượng.** Tệp hỏng mà một năm sau mới biết thì bản gốc đã hết hạn. Tải về băm lại tốn gấp đôi băng thông, và là giá đã chọn.
- **Bỏ dòng thiếu, xuất phần còn lại.** Bản lưu thiếu dòng mà trông như đủ thì tệ hơn chưa có.

## 5. Thử phá

Đã tự thử ngày 25/12/2026, cần ClickHouse, PostgreSQL và SeaweedFS của lab.

| Đổi | Thấy gì |
|---|---|
| Quên `sealed.Close()` | `TestArchive_RoundTrip`: "giải mã …: unexpected EOF" |
| Ghi thẳng vào `tmp`, không qua `sealed` | `TestArchive_CiphertextOnly_T34`: chuỗi mồi có trong tệp tạm và trên kho |
| `io.ReadAll` thay `io.Copy` | `TestArchive_StreamsLargeFile`: "xin 26682616 byte cho một tệp 12149900 byte" |
| Bỏ `wait_end_of_query` | `TestArchive_QueryKilledMidway`: kho trả lời trước khi làm xong nên số dòng là 0, và lượt nào cũng hỏng |
| Trừ số lượng thay vì trừ tập hợp | `TestArchive_ShortRangeNotExported`: dải thiếu một sự kiện vẫn được xuất |
| Bỏ `max_result_rows=0` | "TOO_MANY_ROWS_OR_BYTES (396)": hồ sơ của tài khoản đọc chặn 200.000 dòng |
| Tính độ trễ theo cả topic đã xoá | `TestArchive_DeadTopicDoesNotFreezeLag`: "bản lưu trễ 72h" dù mọi thứ đã xuất |

## 6. Tự kiểm

1. Đĩa đầy lúc tệp tạm được một nửa. Lỗi đi đường nào?
   <details><summary>Đáp</summary><code>tmp.Write</code> trả lỗi → <code>MultiWriter</code> dừng → <code>age</code> trả lỗi đó → <code>MultiWriter</code> ngoài → <code>io.Copy</code> → <code>WriteParquet</code> → <code>seal</code>. Tệp tạm bị xoá trong <code>defer</code>, và chưa có gì lên kho.</details>
2. Vì sao cần hai băm?
   <details><summary>Đáp</summary>Băm bản mã kiểm được tệp mà không cần khoá đọc, nên <code>jobs</code> và lệnh soát làm được. Băm bản rõ chứng minh giải mã ra đúng thứ kho đã gửi, lúc khôi phục.</details>
3. Hai lần xuất cùng một dải cho ra hai <code>sha256_stored</code> khác nhau. Có phải lỗi không?
   <details><summary>Đáp</summary>Không. <code>age</code> sinh khoá phiên ngẫu nhiên cho mỗi tệp. <code>sha256_plain</code> thì giống nhau.</details>
4. Đảo thứ tự trong <code>MultiWriter(plain, sealed)</code> có đổi kết quả không?
   <details><summary>Đáp</summary>Không, khi mọi thứ tốt. Khi <code>sealed</code> lỗi thì <code>plain</code> đã nhận khúc đó hay chưa sẽ khác, nhưng lúc đó cả hai băm đều bị bỏ.</details>
