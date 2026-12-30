# Bài 32: Tải một tệp của người lạ mà không tin nó

## 1. Ticket này làm gì

Ticket 32 cho người vận hành bật một danh sách IP xấu công khai (Spamhaus DROP). Commit này làm **nửa đầu**: khai nguồn (`content/feeds/`), tải và kiểm một tệp (`lookup.Feed.Fetch`). Ghép vào bảng tra, màn hình bật và báo động chờ ADR-0056.

```bash
go test -run 'TestFeed_' -v ./internal/lookup/
# TestFeed_Poisoned_T36/cả_Internet_IPv4 ... PASS: tệp chứa 0.0.0.0/0 bị từ chối cả tệp
```

Chưa có lệnh hay trang nào gọi hàm này.

## 2. Đi theo một đầu vào

Một tệp ba dòng, đúng dạng DROP:

```json
{"cidr":"45.9.1.0/24","sblid":"SBL1","rir":"apnic"}
{"cidr":"1.10.16.0/20","sblid":"SBL2","rir":"apnic"}
{"type":"metadata","timestamp":1798603034,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU"}
```

`Feed.Fetch(ctx, client, previous=0)` trong `internal/lookup/feed.go`:

```go
body, err := download(ctx, client, f.URL)                 // 200 ngay, không chuyển hướng; body là luồng, chưa đọc gì
// …
list, err := parseSpamhaus(&capped{r: body, left: MaxFeedSize}) // bọc trần 100 MB rồi đọc
if err == nil {
	err = list.check(previous)                            // previous = 0: phép "mất quá nửa" không chạm
}
```

Trong `parseSpamhaus`:

```go
for number := 1; lines.Scan(); number++ {
	// dòng 1: meta == nil, không phải "metadata" → parsePrefix("45.9.1.0/24"), rows = 1
	// dòng 2: parsePrefix("1.10.16.0/20"), rows = 2
	// dòng 3: type == "metadata" → meta = &line; continue
}
switch err := lines.Err(); {
// err == nil, meta != nil
case meta.Records != rows: // 2 == 2: không chạy
case rows == 0:            // không chạy
}
slices.SortFunc(list.Ranges, …)          // [1.10.16.0/20, 45.9.1.0/24]
list.Ranges = slices.Compact(list.Ranges) // không có dải trùng
list.Stated = time.Unix(meta.Timestamp, 0).UTC() // 2026-12-30 03:57:14 UTC
```

`list.check(0)`: `45.9.1.0/24` có 24 bit ≥ 8 (`widestFeedIPv4`), không chạm dải nội bộ nào; dải kia cũng vậy; `2*2 < 0` sai. `Fetch` trả danh sách hai dải.

Cùng tệp đó với `previous = 5`: mọi thứ như trên tới dòng cuối của `check`, `len(l.Ranges)*2 < previous` là `4 < 5`, đúng → `*FeedError{Reason: "shrunk"}`, và `Fetch` trả `FeedList{}` rỗng. Người gọi không có gì để dùng nhầm.

Đổi dòng 1 thành `{"cidr":"10.0.0.0/8"}`: đọc qua hết, tới `check` thì `slices.ContainsFunc(internalRanges, p.Overlaps)` đúng → `internal-range`. Một dải xấu bỏ cả tệp: nhận nửa danh sách thì người vận hành tưởng mình đang được che.

## 3. Khái niệm Go mới

### `bufio.Scanner` đưa ra nửa dòng cuối trước khi báo lỗi đọc

Scanner gọi `Read`, gom byte, cắt theo dòng. Khi `Read` trả lỗi, phần byte còn lại **vẫn được đưa ra như một dòng**, rồi `Scan` mới trả `false`, và lỗi nằm ở `lines.Err()`. Nên khi một dòng không phải JSON, phải hỏi trước: có phải vì đọc hỏng không?

```go
if err := json.Unmarshal(text, &line); err != nil {
	if lines.Err() != nil {
		break // lỗi thật là lỗi đọc, switch bên dưới phân loại
	}
	return FeedList{}, refuse(FeedBadLine, "line %d is not a JSON object", number)
}
```

Bản viết đầu thiếu ba dòng đó, và một tệp quá lớn bị báo là "dòng 1706 hỏng". Người vận hành sẽ đi tìm lỗi ở sai chỗ.

So với TypeScript: `readline` trên một stream lỗi phát sự kiện `error` riêng; Go dồn lỗi vào một chỗ mà bạn phải tự hỏi.

### Một `io.Reader` tự viết để chặn trần

`io.LimitReader(body, n)` trả `io.EOF` khi đủ `n` byte: tệp quá lớn trông **y hệt** tệp bị đứt. `capped` khác đúng một điểm, nó trả lỗi riêng:

```go
if int64(len(p)) > c.left+1 {
	p = p[:c.left+1] // xin dư một byte: đọc được nó nghĩa là quá trần, không phải vừa đủ
}
n, err := c.r.Read(p)
c.left -= int64(n)
if c.left < 0 {
	return 0, errOversize
}
```

`io.Reader` chỉ có một hàm `Read`, nên bọc nó là cách thông thường để thêm trần, đếm byte hay giải mã. Giống `Transform` stream của Node, nhưng kéo (bên đọc hỏi) chứ không đẩy.

Trần đặt trên thân **đã giải nén** (client của Go tự giải gzip), nên một bom nén cũng dừng ở 100 MB.

### `netip.Prefix.Overlaps`

`p.Overlaps(q)` đúng khi hai dải có chung một địa chỉ. Cần "chung" chứ không phải "nằm trong": `192.0.0.0/8` không nằm trong `192.168.0.0/16` nhưng trùm lên nó, và nhận nó là mọi máy trong nhà thành IP xấu. `slices.ContainsFunc(internalRanges, p.Overlaps)` truyền thẳng phương thức làm hàm: `p.Overlaps` đã gắn sẵn `p`, không cần viết closure.

Chặn địa chỉ sau khi phân giải tên bằng `net.Dialer.Control` đã dạy ở [bài 29 của giai đoạn 2](../giai-doan-2/29-dialer-control.md); ticket này chỉ dùng lại `platform/egress`, và tự theo chuyển hướng để **mỗi bước** đi qua phép chặn đó.

## 4. Vì sao không làm cách khác

- **Để `http.Client` tự theo chuyển hướng:** `egress` cố ý tắt việc đó cho webhook. Bật lại cho danh sách thì phải nhớ kiểm `https` trong `CheckRedirect` và có hai cấu hình client. Tự theo là 30 dòng, và bài thử đưa được một client giả vào.
- **Bỏ dòng hỏng, giữ dòng tốt:** một kẻ sửa được tệp sẽ làm hỏng đúng những dòng chứa địa chỉ của mình.
- **Ngưỡng `/32` cho IPv6** (thiết kế bản đầu ghi vậy): tệp DROP IPv6 thật có 19 dải `/29` trong 91. Đúng chữ thiết kế thì danh sách không bao giờ được nhận. Bài học: ngưỡng từ chối phải được thử trên dữ liệu thật trước khi viết thành luật.

## 5. Thử phá

Đã thử cả ba.

1. Trong `parseSpamhaus`, đổi `if lines.Err() != nil {` thành `if false {`. Đỏ: `TestFeed_Ceiling_INV10/thân_không_có_đáy` (`bad-line`, muốn `too-large`).
2. Trong `capped.Read`, đổi `return 0, errOversize` cuối thành `return 0, io.EOF`. Đỏ: cùng bài, cùng câu.
3. Trong `download`, đổi `if at.Scheme != "https" {` thành `if false {`. Đỏ: `TestFeed_Redirects_T37/hạ_xuống_http`.

## 6. Tự kiểm

1. Vì sao `Fetch` trả `FeedList{}` khi `check` từ chối, thay vì `return list, list.check(previous)`?
2. Vì sao tệp phải có dòng `metadata` ở cuối?
3. Câu lỗi của một lần tải không được mang URL. Vì sao, khi địa chỉ DROP là công khai?
4. `203.0.113.0/24` bị `egress` chặn nhưng được nhận trong một danh sách. Có mâu thuẫn không?

<details>
<summary>Đáp án</summary>

1. Người gọi quên xét lỗi thì vẫn cầm một danh sách đã bị từ chối. Bài thử bắt được đúng lỗi này ở bản viết đầu.
2. Một lần tải đứt ở ranh giới dòng cho ra một tệp đúng dạng và thiếu dải. Dòng cuối và số `records` là bằng chứng tệp trọn vẹn.
3. Nguồn cần khoá (URLhaus, ThreatFox) đặt khoá **trong đường dẫn**. Đường lỗi viết một lần cho mọi nguồn.
4. Không. Hai phép chặn hỏi hai câu khác nhau: `egress` hỏi "siem-go có được nối tới đó không", danh sách hỏi "cảnh báo trên địa chỉ này có nổ trên mạng của người dùng không". Dải tài liệu không trỏ tới máy nào.

</details>
