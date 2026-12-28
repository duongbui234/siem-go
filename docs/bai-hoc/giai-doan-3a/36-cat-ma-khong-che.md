# Bài 36: Cắt mà không che

## 1. Ticket này làm gì

Trước ticket này luật nào cũng phải đếm (`stats`). "Mỗi lần có người thêm vào nhóm sudo thì báo" không viết được. Giờ viết được: câu **chỉ có bộ lọc**, mỗi sự kiện khớp là một tín hiệu.

```yaml
window: 5m
entity: [src_endpoint.ip]        # hay event_id: mỗi sự kiện một cảnh báo
query: "class_uid=3002 status_id=2"
```

Đi kèm là một câu hỏi khó: một máy gửi 100.000 sự kiện khớp, máy khác gửi đúng 1. Trần một lần chạy là 2.000. Cắt cái nào để máy ồn không **che** máy im?

```bash
go test -count=1 -run 'Keep|Instant|RuleFile' -v ./internal/detect/
go test -count=1 -tags integration -run 'NoisyHost|PerEvent|TooManyEntities' -v ./internal/detect/   # cần lab
# --- PASS: TestRule_NoisyHostKeepsQuietOne_INV10
```

## 2. Đi theo một đầu vào

Cho gọn, giả sử trần là **3** (thật là 2.000). Cửa sổ có năm sự kiện khớp, kho đưa lên mới trước:

```text
10:00:05  máy a
10:00:04  máy a
10:00:03  máy a
10:00:02  máy a
10:00:01  máy b     ← cũ nhất, và là của máy im
```

### Bước 1: đọc kho (`internal/query/matches.go`)

```go
query.Matches(ctx, w.events, r.Plan, range, sources,
	want,                        // chỉ đọc cột thực thể và cột mà ngoại lệ nhắc
	1_000_000,                   // trần số dòng một cửa sổ
	func(row *query.Row) { … })  // gọi từng dòng, mới nhất trước, đã bỏ bản trùng
```

Hàm không trả `[]Row` mà **gọi lại từng dòng**: một triệu dòng đi qua mà bộ nhớ chỉ giữ thứ người gọi quyết giữ.

### Bước 2: gom trong một cửa sổ (`internal/detect/instant.go`, `window`)

```go
entity, empty := eventEntity(r.entity, row)   // [{src_endpoint.ip, "a"}], false (empty: ticket 38 dùng)
hash := ids.EntityHash(entity)         // [32]byte, làm khoá map
i, known := index[hash]
// dòng 1 (a): known=false → mở lần khớp mới cho a, và luôn làm một tín hiệu
// dòng 2 (a): known=true  → firings[a].EventCount = 2, thêm tín hiệu (còn chỗ)
// dòng 5 (b): known=false → mở lần khớp cho b
```

Thực thể rỗng (sự kiện không có địa chỉ) được thay bằng `event_id`. Không thay thì mười máy cùng thiếu địa chỉ dồn vào một cảnh báo "không rõ ai".

### Bước 3: cắt (`internal/detect/cap.go`, `keep`)

`items` đã xếp mới trước: `a5 a4 a3 a2 b1`.

```go
for i, item := range items {           // lượt 1: mỗi thực thể một cái
	if e := entity(item); !seen[e] {   // a5 → chọn; b1 → chọn
		seen[e] = true
		chosen[i] = true
	}
}
for i := range items {                 // lượt 2: lấp chỗ còn lại theo thứ tự
	if n < limit && !chosen[i] { … }   // a4 → chọn; đủ 3
}
// giữ: a5 a4 b1        bỏ: a3 a2
```

Chỉ có lượt 2 (tức "giữ 3 cái mới nhất") thì máy b mất: đó chính là lỗi "máy ồn che máy im".

Cảnh báo vẫn **đếm đủ**: a = 4, b = 1. Cắt là cắt tín hiệu, không cắt số đếm. Lần chạy ghi khoảng hở `too_many_results` và là "một phần".

### Bước 4: khi vẫn không đủ chỗ

| Chuyện | Khoảng hở | Sự cố gấp "luật không phủ hết" |
|---|---|---|
| Nhiều tín hiệu hơn 2.000, máy nào cũng còn ít nhất một | `too_many_results` | không |
| Hơn 2.000 **thực thể** | thêm `too_many_entities` | có |
| Hơn 1 triệu sự kiện khớp trong một cửa sổ, phần cũ không được đọc | `too_many_events` | có |

### Bước 5: chạy lại phải ra đúng tập cũ

`jobs` tính lại một cửa sổ nhiều lần (log tới muộn, phần lùi 2 phút). Thứ tự ưu tiên là **giờ sự kiện giảm dần, cùng giờ thì `event_id` giảm dần**: không có chỗ cho ngẫu nhiên, nên lần sau giữ đúng những cái lần trước đã giữ, và không đẻ thêm tín hiệu (INV-05).

## 3. Khái niệm Go mới

### Mảng là giá trị, nên làm khoá map được

```go
seen := map[[32]byte]bool{}
seen[ids.EntityHash(entity)] = true
```

`[32]byte` là **mảng** (cỡ nằm trong kiểu), khác `[]byte` là slice. Hai mảng bằng nhau khi từng byte bằng nhau, nên `map` so đúng theo nội dung. Slice không so được bằng `==` nên không làm khoá được: trình biên dịch từ chối.

TypeScript thì ngược lại:

```ts
const seen = new Map<Uint8Array, boolean>();
seen.set(new Uint8Array([1]), true);
seen.get(new Uint8Array([1])); // undefined: so theo tham chiếu
```

Ở TS bạn phải đổi sang chuỗi hex rồi mới làm khoá. Go không cần.

### Hàm chung nhận một hàm lấy khoá

```go
func keep[T any](items []T, limit int, entity func(T) [32]byte) (kept, dropped []T)
```

Luật `stats` cắt `alert.Firing`, luật từng sự kiện cắt cả `alert.Firing` lẫn `Signal`. `keep` không cần biết chúng là gì, chỉ cần hỏi "phần tử này của thực thể nào". Generics đã học ở giai đoạn 1 bài 04; cái mới ở đây là truyền **hàm** thay cho đòi `T` phải cài một interface, khi chỉ cần đúng một câu hỏi.

## 4. Vì sao không làm cách khác

- **Giữ 2.000 cái mới nhất.** Đơn giản nhất, và máy ồn che máy im.
- **Chia đều mỗi thực thể một phần.** Có 3 máy thì mỗi máy 666, máy ồn mất nhiều hơn cần; công thức chia còn phải chạy lại mỗi khi thêm máy.
- **Lấy mẫu ngẫu nhiên.** Chạy lại ra tập khác, tín hiệu cứ thêm mãi.
- **Đọc hết rồi mới cắt.** Một cửa sổ triệu sự kiện là triệu `Signal` trong RAM. `window` giữ tối đa 2.000 thực thể và 2.000 tín hiệu thêm, rồi cắt tiếp sau mỗi cửa sổ; `TestKeep_InBatches_INV05` chứng minh cắt từng đợt ra cùng kết quả với cắt một lần.
- **Một câu gom riêng ở ClickHouse để tìm mọi thực thể sau trần 1 triệu dòng.** Đúng hơn, nhưng ngoại lệ xét trên từng sự kiện nên câu gom không đủ. Cái mất, nói thẳng: khi một cửa sổ 5 phút có hơn 1 triệu sự kiện khớp (hơn 3.300 mỗi giây), máy chỉ có sự kiện ở phần cũ bị sót; siem-go **báo** chuyện đó chứ không tự tìm ra máy đó (TD-58).

## 5. Thử phá

Đã chạy cả mười, rồi trả mã về như cũ.

| Phá | Test đỏ |
|---|---|
| `keep` bỏ lượt "mỗi thực thể một cái" | `TestRule_NoisyHostKeepsQuietOne_INV10` |
| thực thể rỗng không thay bằng `event_id` | `TestRule_PerEvent_EmptyEntity` |
| quá 2.000 thực thể mà không ghi nhận | `TestRule_TooManyEntities_INV10` |
| việc canh không mở sự cố | cùng test đó |
| tín hiệu không mang giờ sự kiện | `TestRule_PerEvent_EventIDEntity` |
| đảo thứ tự ưu tiên (cũ trước) | `TestRule_Evaluate_Instant_Cap_INV10` |
| đếm lại cảnh báo gộp không đếm | `TestRule_PerEvent_ExceptionAndMerge` |
| một sự kiện ngoài ngoại lệ không gỡ được cờ chặn | cùng test đó |
| không áp ngoại lệ | cùng test đó |
| cắt mà không ghi cửa sổ bị cắt | `TestRule_TooManyResults_T43`, `..._Instant_Cap_INV10` |

## 6. Tự kiểm

1. Trần 3, danh sách mới trước là `a b c d a`. `keep` giữ gì?
2. Vì sao cảnh báo của máy ồn vẫn ghi 100.000 dù chỉ có 1.999 tín hiệu?
3. Máy `10.0.0.1` có 5 sự kiện, ngoại lệ chặn 4. Có cảnh báo không, và đếm mấy?
4. Vì sao `entity: [event_id, src_endpoint.ip]` bị từ chối?

<details>
<summary>Đáp án</summary>

1. `a b c`: lượt 1 chọn a, b, c (d hết chỗ), lượt 2 không còn chỗ. d không có cảnh báo, nên đây là trường hợp "luật không phủ hết".
2. Đếm cộng ở mọi dòng đọc được; trần chỉ giới hạn số **tín hiệu** và số **lần khớp**.
3. Có, đếm 5. Lần khớp chỉ bị chặn khi **mọi** sự kiện của nó bị chặn; 4 tín hiệu mang mã ngoại lệ.
4. `event_id` đã khác nhau ở mỗi sự kiện; thêm trường khác không chia thêm được gì, chỉ làm thực thể khó đọc và cho người viết tưởng là có tác dụng.

</details>
