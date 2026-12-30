# Bài 32: Danh sách IP xấu, từ tệp của người lạ tới cảnh báo

## 1. Ticket này làm gì

Ticket 32 cho người vận hành bật một danh sách IP xấu công khai (Spamhaus DROP), đi làm hai commit. Nửa đầu (mục 2 và 3): khai nguồn (`content/feeds/`), tải và kiểm một tệp (`lookup.Feed.Fetch`). Nửa sau (mục 4): việc nền `feed-download` ghép danh sách vào bảng `ip_xau`, trang và lệnh bật, báo động, và cảnh báo chép lại dòng đã khớp ([ADR-0056](../../adr/0056-danh-sach-tai-jobs-ghi-bang-qua-ham-hep.md)).

```bash
go test -run 'TestFeed_|TestMergeLists' -v ./internal/lookup/
# TestFeed_Poisoned_T36/cả_Internet_IPv4 ... PASS: tệp chứa 0.0.0.0/0 bị từ chối cả tệp

siemctl feed enable spamhaus_drop                   # in điều khoản rồi dừng, không bật
siemctl feed enable spamhaus_drop -accept-terms     # bật; luật ket-noi-ip-xau chuyển sang alert
siemctl feed list                                   # sau chừng một phút: số dải đã nhận
```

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

## 4. Nửa sau: từ bản đã nhận tới cảnh báo

### 4.1 Một lượt của `feed-download`

Hai danh sách đang bật, mỗi cái đã có một bản được nhận; bảng đang chạy có sẵn một dòng từ ngày 01/12:

```text
spamhaus_drop    : [45.9.1.0/24, 1.10.16.0/20]
spamhaus_dropv6  : [2a01::/29]
ip_xau đang chạy : 45.9.1.0/24 | spamhaus_drop | 2026-12-01
```

`Downloader.merge` gọi `mergeLists` (`internal/lookup/feedtable.go`) với `today = 2026-12-30`:

```go
added := map[string]string{}
for i := range previous.Len() {
	row := previous.Row(i)
	added[row[0]] = row[2] // added["45.9.1.0/24"] = "2026-12-01"
}
sources := map[string][]string{}
// sau vòng lặp: {"45.9.1.0/24": [spamhaus_drop], "1.10.16.0/20": [spamhaus_drop], "2a01::/29": [spamhaus_dropv6]}
keys := make([]string, 0, len(sources))
for key := range sources {
	keys = append(keys, key) // thứ tự NGẪU NHIÊN, mỗi lần chạy một khác
}
slices.Sort(keys) // [1.10.16.0/20, 2a01::/29, 45.9.1.0/24]
for _, key := range keys {
	when, known := added[key]
	if !known {
		when = date // hai khoá mới nhận "2026-12-30"; 45.9.1.0/24 giữ "2026-12-01"
	}
	// ghi "khoá \t nguồn \t ngày \n"
}
return build(def.Name, def.Kind, body.String()) // Table mang sha256 của thân
```

`previous.sum == merged.sum` sai (có hai dòng mới) nên `loadFeedTable` gọi `siem.lookup_load_feed`, ra một bản `loading`; từ đó `lookup-publish` đưa nó chạy như mọi bảng ([bài 31](31-phat-hanh-mot-ban.md)). Một phút sau, không danh sách nào đổi: `merged.sum` y bản trước, hàm trả về ngay, không có bản mới.

Nhánh không chạy đáng để ý: nếu cả hai danh sách đang bật mà **chưa** bản nào được nhận (máy không ra Internet), `merge` trả về trước `mergeLists`. Ghép hai danh sách rỗng ra một bảng 0 dòng, tức là xoá bảng đang dùng.

### 4.2 Map của Go không có thứ tự

`Map` của JavaScript duyệt theo thứ tự chèn. `map` của Go **cố ý** duyệt ngẫu nhiên, để không ai lỡ dựa vào thứ tự. Ở đây thứ tự quyết định byte của thân, byte quyết định băm, băm quyết định có phát hành bản mới không. Gom khoá ra slice rồi sắp là cách làm thường ngày khi cần đầu ra ổn định.

Quên `slices.Sort(keys)` thì ở đây còn bị chặn sớm hơn: `build` đòi các dòng xếp theo khoá và trả `row 3 is out of order`, nên việc nền lỗi mỗi phút. Giả sử dạng bảng không đòi điều đó thì lỗi sẽ lặng hơn và tệ hơn: mỗi phút một băm khác, một bản mới, ClickHouse dựng lại dictionary, mãi như vậy.

### 4.3 Quyền hẹp bằng một hàm trong database

`jobs` phải ghi được `ip_xau` mà không ghi được `dia_chi_mien` (ai thêm được dòng vào đó là tự miễn cho mình). `GRANT INSERT` trên bảng không phân biệt được hai dòng. Nên `siem_app` không có quyền ghi nào, chỉ được gọi một hàm `SECURITY DEFINER`: hàm chạy bằng quyền của **người tạo** nó, không phải người gọi, và tự kiểm tên bảng.

```sql
SELECT kind, key INTO v_kind, v_key FROM siem.feed_tables WHERE name = p_name; -- 'dia_chi_mien': không có dòng nào
IF NOT FOUND THEN RAISE EXCEPTION ... 'insufficient_privilege';                -- chạy, dừng ở đây
```

Hai điều phải đi cùng `SECURITY DEFINER`: `SET search_path = pg_catalog, pg_temp` (không thì người gọi đặt một hàm trùng tên lên trước và chạy bằng quyền chủ), và `REVOKE ALL ... FROM PUBLIC` (PostgreSQL mặc định cho **mọi** vai trò gọi hàm mới). So với NestJS: giống một service nội bộ là đường ghi duy nhất, khác ở chỗ ranh giới nằm trong database, nên tiến trình bị chiếm cũng không đi vòng được.

### 4.4 Dòng đã khớp đi theo tín hiệu

Một dòng sshd `Failed password for root from 45.9.1.2`:

```go
// matcher: luật ket-noi-ip-xau khớp, đã có tín hiệu
for _, h := range rule.Plan.Hits(row, rule.copyNames) { // chạy lại lệnh lookup cho riêng sự kiện này
	// h.Table="ip_xau", h.Cells = ["45.9.1.0/24", "spamhaus_drop", "2026-12-01"]
	out = append(out, &alertv1.FeedHit{Table: h.Table, Key: h.Cells[0], Sources: cell("nguon"), Added: cell("ngay_them")})
}
// jobs: decodeFeedHits kiểm lại dạng từng ô, rồi sự kiện phát hiện mang
// unmapped.feed_hits = "ip_xau 45.9.1.0/24 nguon=spamhaus_drop ngay_them=2026-12-01"
```

Sao chép lúc khớp, không tra lại lúc xem: ngày mai dải đó rời danh sách thì cảnh báo vẫn nói được vì sao nó đã kêu. Và chỉ chép bảng của danh sách tải (`rule.Copy`): chép dòng của một bảng riêng là đưa nội dung bảng tới người không có quyền đọc nó.

`jobs` kiểm lại dù `matcher` là mã của mình: thông điệp đi qua Kafka, và một địa chỉ IPv6 có "vùng" (`fe80::1%…`) dài tuỳ ý vẫn đọc được như địa chỉ, nên phép đọc địa chỉ không thay được trần cỡ.

## 5. Vì sao không làm cách khác

- **Để `http.Client` tự theo chuyển hướng:** `egress` cố ý tắt việc đó cho webhook. Bật lại cho danh sách thì phải nhớ kiểm `https` trong `CheckRedirect` và có hai cấu hình client. Tự theo là 30 dòng, và bài thử đưa được một client giả vào.
- **Bỏ dòng hỏng, giữ dòng tốt:** một kẻ sửa được tệp sẽ làm hỏng đúng những dòng chứa địa chỉ của mình.
- **Cấp cho `siem_app` quyền ghi `lookup_versions`:** ít mã nhất, nhưng chiếm được `jobs` là thêm được địa chỉ của mình vào bảng miễn trừ.
- **Sửa bảng đang có thay vì ghép lại từ đầu:** tắt một danh sách thì phải biết dải nào của ai, kể cả dải hai danh sách cùng có.
- **Ngưỡng `/32` cho IPv6** (thiết kế bản đầu ghi vậy): tệp DROP IPv6 thật có 19 dải `/29` trong 91. Đúng chữ thiết kế thì danh sách không bao giờ được nhận. Bài học: ngưỡng từ chối phải được thử trên dữ liệu thật trước khi viết thành luật.

## 6. Thử phá

Đã chạy từng cái rồi trả mã về.

Nửa đầu:

1. Trong `parseSpamhaus`, đổi `if lines.Err() != nil {` thành `if false {`. Đỏ: `TestFeed_Ceiling_INV10/thân_không_có_đáy` (`bad-line`, muốn `too-large`).
2. Trong `capped.Read`, đổi `return 0, errOversize` cuối thành `return 0, io.EOF`. Đỏ: cùng bài, cùng câu.
3. Trong `download`, đổi `if at.Scheme != "https" {` thành `if false {`. Đỏ: `TestFeed_Redirects_T37/hạ_xuống_http`.

Nửa sau:

4. Trong `mergeLists`, bỏ dòng `slices.Sort(keys)`. Đỏ: `TestMergeLists` (`row 3 is out of order`).
5. Trong `mergeLists`, đổi `if !known {` thành `if !known || true {`. Đỏ: `TestMergeLists` (`không có gì đổi mà băm đổi`, và ngày thêm bị đặt lại).
6. Trong `merge`, đổi `if len(enabled) > 0 && len(lists) == 0 {` thành `if false {`. Lần đầu chạy **vẫn xanh**: không bài nào giữ nhánh này. Thêm `TestFeed_NoCopyKeepsTable_T36`, sau đó đỏ (`bản 2, []`: bảng nạp tay bị thay bằng bảng rỗng).
7. Trong `decodeFeedHits`, bỏ `len(key) > maxFeedHitKey ||`. Lần đầu **vẫn xanh**, vì mọi khoá dài trong bài đều không đọc được như địa chỉ. Thêm ca IPv6 có vùng dài, sau đó đỏ.
8. Trong migration `00055`, bỏ khối `IF NOT FOUND`. Đỏ: `TestFeed_Grants_T13`, nhưng chỉ vì sai mã lỗi: câu `IF p_columns[1] IS DISTINCT FROM v_key` kế tiếp vẫn chặn, do `v_key` là NULL. Đừng dựa vào may mắn đó: cột khoá là NULL thì ghi được.
9. Trong `markEmptyTables`, đổi `WHERE v.rows > 0` thành `WHERE v.rows >= 0`. Đỏ: `TestHealth_LookupEmpty_INV06`.

## 7. Tự kiểm

1. Vì sao `Fetch` trả `FeedList{}` khi `check` từ chối, thay vì `return list, list.check(previous)`?
2. Vì sao tệp phải có dòng `metadata` ở cuối?
3. Câu lỗi của một lần tải không được mang URL. Vì sao, khi địa chỉ DROP là công khai?
4. `203.0.113.0/24` bị `egress` chặn nhưng được nhận trong một danh sách. Có mâu thuẫn không?
5. Vì sao tắt **hết** danh sách thì bảng còn 0 dòng, còn bật mà chưa tải được thì bảng giữ nguyên?
6. Luật tra `ip_xau` đang chạy mà bảng chưa có dòng nào trông giống hệt "không có gì xấu". Người vận hành biết bằng cách nào?

<details>
<summary>Đáp án</summary>

1. Người gọi quên xét lỗi thì vẫn cầm một danh sách đã bị từ chối. Bài thử bắt được đúng lỗi này ở bản viết đầu.
2. Một lần tải đứt ở ranh giới dòng cho ra một tệp đúng dạng và thiếu dải. Dòng cuối và số `records` là bằng chứng tệp trọn vẹn.
3. Nguồn cần khoá (URLhaus, ThreatFox) đặt khoá **trong đường dẫn**. Đường lỗi viết một lần cho mọi nguồn.
4. Không. Hai phép chặn hỏi hai câu khác nhau: `egress` hỏi "siem-go có được nối tới đó không", danh sách hỏi "cảnh báo trên địa chỉ này có nổ trên mạng của người dùng không". Dải tài liệu không trỏ tới máy nào.
5. Tắt là người dùng bảo "đừng dùng nữa". Chưa tải được là sự cố của mạng, không ai bảo bỏ dữ liệu.
6. Trang sức khoẻ ghi luật đó "chưa có dữ liệu" (`detect.markEmptyTables`), và nguồn hỏng ba lần liền thì có sự cố `feed-failed:`.

</details>
