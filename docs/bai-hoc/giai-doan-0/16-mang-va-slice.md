# Bài 16. `[16]byte` là giá trị, slice thì không

## 1. Ticket này làm gì

Mỗi dòng trong `siem.events` giờ mang ba cột `topic_id`, `partition`, `offset`: từ một dòng chỉ ngược được về đúng một bản ghi trong Kafka, kể cả khi topic cùng tên đã bị xoá rồi tạo lại. Thư lỗi mang thêm `source_topic_id`. Broker trả bản ghi mà không kèm mã topic, hay trả mã khác mã đã thấy, thì tiến trình thoát, không ghi và không commit.

```bash
make lab-up
go test -race -tags integration -run TestSink_RowCarriesKafkaPosition ./internal/sink/
```

Test ghi 60 bản ghi vào 3 partition, trong đó một bản kho sẽ từ chối, rồi đọc kho: 59 dòng, mỗi dòng nằm đúng vị trí của nó, và một thư lỗi ở partition 1, offset 7.

## 2. Đi theo một đầu vào

Một bản ghi của `events.norm`: partition 1, offset 1, trên topic có mã `c187929e-0acc-48cc-94bf-9ca9ba08d3df` (mã và vị trí lấy từ một lần chạy test ở trên).

Broker trả lời fetch. Mã topic nằm ngay trong câu trả lời, cạnh các bản ghi. `Consumer.split` (tệp `internal/platform/kafkax/kafkax.go`) gọi `remember` trước khi giao bản ghi ra:

```go
for _, f := range fetches { // mỗi broker một câu trả lời; ở đây một
	for _, t := range f.Topics { // t.TopicID = c187929e…, t.Partitions[0].Records = [bản ghi offset 1, …]
		if !hasRecords(t) {
			continue // có bản ghi → không vào
		}
		if t.TopicID == ([16]byte{}) { // mã khác 0 → không vào
			return fmt.Errorf("topic %s: %w", t.Topic, ErrNoTopicID)
		}
		if old, ok := c.topicIDs[t.Topic]; ok && old != t.TopicID { // lần đọc đầu: ok = false → không vào
			return fmt.Errorf("topic %s: %w", t.Topic, ErrTopicRecreated)
		}
		c.topicIDs[t.Topic] = t.TopicID // chép cả 16 byte vào map
	}
}
```

Tới lúc ghi, `Service.write` (tệp `internal/sink/service.go`) hỏi mã một lần cho cả vòng rồi đưa xuống writer:

```go
topicID, _ := s.cons.TopicID(s.cfg.Topic) // topicID = bản chép của mã trong map
// …
err := s.writer.Write(ctx, topicID, b)    // lại chép: writer có bản của riêng nó
```

`Writer.Write` gói ba giá trị thành `row.Position`, rồi `row.Decode` và `row.Columns` (tệp `internal/sink/row/row.go`) biến chúng thành cột:

```go
v, err := row.Decode(r.Value, row.Position{TopicID: topicID, Partition: r.Partition, Offset: r.Offset}, w.cfg.Gate)
// Position{c187929e…, 1, 1}

// trong Decode:
if at.Partition < 0 || at.Partition > math.MaxUint16 || at.Offset < 0 { // 1, 1 → không vào
	return Row{}, errPosition
}

// trong Columns:
topicID[i], partition[i], offset[i] = r.at.TopicID, uint16(r.at.Partition), uint64(r.at.Offset)
// topicID[i] là uuid.UUID, nhận thẳng [16]byte; partition[i] = 1; offset[i] = 1
```

Trong kho, dòng đó đọc ra `(c187929e-0acc-48cc-94bf-9ca9ba08d3df, 1, 1)`.

Nhánh còn lại: bản ghi ở partition 1, offset 7 bị ClickHouse từ chối (`VIOLATED_CONSTRAINT (469)`). `insert` chia đôi lô tới khi còn đúng nó, rồi `deadLetter` ghi vị trí vào thư:

```go
v, err := proto.Marshal(&dlqv1.DeadLetter{
	SourceTopic:     r.Topic,
	SourceTopicId:   topicID[:], // slice trỏ vào mảng topicID của chính lần gọi này
	SourcePartition: r.Partition, // 1
	SourceOffset:    r.Offset,    // 7
	// …
```

## 3. Khái niệm Go mới

### Mảng là giá trị

`[16]byte` là mảng: độ dài nằm trong kiểu, và biến **chính là** 16 byte đó. Gán, truyền vào hàm, cất vào map, lấy ra khỏi map đều chép cả 16 byte. `[]byte` là slice: một cửa nhìn (con trỏ, độ dài, sức chứa) vào một mảng nằm chỗ khác; chép slice chỉ chép cửa nhìn.

Một chương trình nhỏ và kết quả thật:

```go
a := [16]byte{0x11, 0x22}
b := a // chép cả 16 byte
b[0] = 0xff
fmt.Printf("a[0]=%x b[0]=%x a==b %v\n", a[0], b[0], a == b) // a[0]=11 b[0]=ff a==b false

s := a[:] // slice trỏ vào chính a
s[1] = 0xee
fmt.Printf("a[1]=%x len=%d cap=%d\n", a[1], len(s), cap(s)) // a[1]=ee len=16 cap=16

m := map[string][16]byte{"t": a}
v := m["t"] // v là bản chép
v[0] = 0
fmt.Printf("m[t][0]=%x v[0]=%x\n", m["t"][0], v[0]) // m[t][0]=11 v[0]=0
```

TypeScript không có thứ này: `Uint8Array` và mảng đều là tham chiếu, `b = a` là cùng một vùng nhớ, và `===` so hai biến có trỏ cùng một đối tượng không chứ không so nội dung.

Vì vậy `Consumer.TopicID` trả `[16]byte` được mà không lo gì: người gọi sửa thoải mái, map bên trong không đổi, và ra khỏi khoá `mu` rồi cũng không còn gì dùng chung giữa các goroutine. Nếu nó trả `[]byte` thì phải chép tay, nếu không người gọi và consumer cùng giữ một vùng nhớ.

### So sánh được, và zero value

Mảng của kiểu so sánh được thì so bằng `==`, từng phần tử, và làm khoá map được. Slice chỉ so được với `nil`. Zero value của `[16]byte` là 16 byte 0, nên "broker không gửi mã" viết là `t.TopicID == ([16]byte{})`. Cặp ngoặc tròn ở đây chỉ để dễ đọc.

### `[:]` cần mảng có địa chỉ

`topicID[:]` chạy được vì `topicID` là biến. Phần tử của map thì không có địa chỉ (map có thể dời nó đi khi lớn lên), nên không cắt trực tiếp được:

```text
cannot slice unaddressable value m["t"] (map index expression of type [16]byte)
```

Gán ra biến rồi cắt: `id := m["t"]; id[:]`. Bẫy đi kèm: `id[:]` trỏ vào `id`, không trỏ vào map.

### `uuid.UUID` nhận thẳng `[16]byte`

`uuid.UUID` khai là `type UUID [16]byte`. `[16]byte` là kiểu không tên có cùng kiểu nền, nên gán thẳng được, như `topicID[i] = r.at.TopicID`. Hai kiểu **có tên** cùng nền thì phải đổi kiểu rõ ràng. TypeScript so kiểu theo hình dạng nên không có ranh giới này (xem [bài 07](07-kieu-rieng.md)).

## 4. Vì sao không làm cách khác

**Hỏi mã topic một lần lúc khởi động.** Ít mã hơn: gọi metadata, giữ lại, dùng cho mọi dòng. Nhưng giữa lần hỏi đó và lần fetch, topic có thể đã bị tạo lại, và các dòng sẽ mang mã của một topic không chứa chúng. Mã đi trong chính câu trả lời fetch thì không lệch được.

**Dùng `fetches.EachTopic` cho gọn.** Nó gộp câu trả lời của mọi broker theo tên topic rồi giữ một mã bất kỳ khác 0. Hai broker trả hai mã khác nhau, đúng lúc topic đang bị tạo lại, sẽ lọt qua.

**Thêm ba cột bằng cách sửa `0001_events.up.sql`.** `chmigrate` chỉ ghi số phiên bản đã chạy, không so nội dung tệp. Bản cài đã chạy `0001` sẽ không bao giờ có ba cột, và `INSERT` hỏng. Vì vậy có `0004_event_position.up.sql` với `ALTER TABLE`.

## 5. Thử phá

1. Trong `remember`, đổi hai vòng `for` thành `fetches.EachTopic`. `go test -race -run TestSplit_TopicID ./internal/platform/kafkax/` đỏ đúng một ca:

   ```text
   --- FAIL: TestSplit_TopicID/hai_broker_hai_mã_trong_một_lần (0.00s)
       topicid_internal_test.go:54: split = 2 bản ghi, <nil>; muốn 0, kafka topic was deleted or recreated
   ```

2. Trong `row.Columns`, ghi `uuid.UUID{}` thay cho `r.at.TopicID`. `TestDecode_AcceptsEdges` đỏ (`cột topic_id = [00000000-… …], muốn [abcd0000-… …]`), và `TestSink_RowCarriesKafkaPosition` đỏ ở từng dòng.

3. Đổi `topicIDs map[string][16]byte` thành `map[string][]byte` rồi sửa hai chỗ ghi và so trong `remember`. Gói không biên dịch nữa:

   ```text
   invalid operation: old != t.TopicID[:] (slice can only be compared to nil)
   ```

## 6. Tự kiểm

1. `func f(x [16]byte) { x[0] = 2 }`, rồi `a := [16]byte{1}; f(a)`. `a[0]` là bao nhiêu?
2. Vì sao `Poll` bỏ cả lần đọc khi mã topic sai, trong khi lỗi fetch thường thì vẫn giao bản ghi của partition khác?
3. `row.Decode` từ chối partition 65536. Không kiểm thì kho nhận giá trị gì?
4. Vì sao `writer.Write` nhận `topicID` qua tham số, không tự hỏi consumer?

<details><summary>Đáp án 1</summary>

Vẫn là 1. `f` nhận bản chép của cả mảng. Muốn sửa bản gốc thì truyền `*[16]byte`, hoặc một slice `a[:]` vào hàm nhận `[]byte`.

</details>

<details><summary>Đáp án 2</summary>

Lỗi fetch thường là chuyện của một partition, bản ghi đã đọc của partition khác vẫn đúng. Mã topic sai nghĩa là không biết offset của những bản ghi này thuộc topic nào; commit theo chúng có thể nhảy qua dữ liệu của topic mới. Tiến trình thoát mà chưa commit, nên lần sau đọc lại từ offset đã commit.

</details>

<details><summary>Đáp án 3</summary>

0. `uint16(65536)` cuộn vòng mà không báo gì, và cột `partition` kiểu `UInt16` nhận 0: dòng chỉ sai chỗ trong im lặng.

</details>

<details><summary>Đáp án 4</summary>

Writer không biết Kafka consumer: nó nhận bản ghi, ghi kho và ghi topic lỗi. Đưa giá trị vào tham số thì test của writer chỉ cần một mảng giả (`var topicID = [16]byte{0x11, 0x22, 0x33}` trong `writer_test.go`), không cần consumer giả.

</details>
