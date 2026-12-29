# Bài 08: Đổi cả tập parser bằng một con trỏ

## 1. Ticket này làm gì

Thêm và sửa parser khi siem-go đang chạy. Không khởi động lại, không mất dòng nào; khoảng 5 giây sau `normalizer` dùng bản mới.

```bash
siemctl parser list
siemctl parser show sshd > cua-toi.yaml   # sửa dòng id:, parser đi kèm không sửa tại chỗ được
siemctl parser add cua-toi.yaml
siemctl source update web-09 -parser cua-toi
siemctl parser update cua-toi.yaml        # sau khi sửa tệp
```

```bash
go test -race -run 'TestDecl_SwapUnderLoad|TestParsers_' -v ./internal/normalize/
go test -race -tags integration -run TestNormalizer_PicksUpUserParser -v ./internal/app/   # cần make lab-up
```

## 2. Đi theo một đầu vào

Người vận hành gõ `siemctl parser add app.yaml`, tệp khai `id: app-login`.

**Ghi** ([internal/content/parsers.go](../../../internal/content/parsers.go)). Biên dịch thử trước, hỏng thì dừng ở đây, chưa đụng database. Rồi một giao dịch:

```text
UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'parsers'   -- 0 → 1, khoá dòng
INSERT INTO siem.parsers (name, revision) VALUES ('app-login', 1)
INSERT INTO siem.parser_versions (...)                                          -- cả tệp
INSERT INTO siem.audit_log (...)                                                -- parser.add app-login, sha256
COMMIT
```

**Đọc.** `snapshot.Holder` trong tiến trình `normalizer`, đúng cơ chế đang dùng cho bảng nguồn ([bài 04 giai đoạn 1](../giai-doan-1/04-con-tro-nguyen-tu-va-generics.md)), hỏi số phiên bản mỗi 5 giây. Thấy 1 ≠ 0 thì đọc cả bảng, đổi con trỏ bản chụp, ghi `state_dir/parsers.snapshot`.

**Dùng** ([internal/normalize/userparsers.go](../../../internal/normalize/userparsers.go)). Đầu mỗi lô Kafka:

```go
set := s.n.current(ctx)          // một lần cho cả lô
for _, r := range recs {
	res, err := s.n.process(ctx, in, set) // mọi bản ghi của lô dùng đúng tập này
```

Bên trong `current`:

```go
files := n.user.Files()                        // con trỏ mới, vì bảng vừa được đọc lại
if s := n.set.Load(); s != nil && s.files == files { // tập cũ dựng từ con trỏ cũ → không vào
	return s
}
n.building.Lock()                              // chỉ một goroutine biên dịch
defer n.building.Unlock()
prev := n.set.Load()
if prev != nil && prev.files == files {        // chưa ai dựng trong lúc ta chờ khoá → không vào
	return prev
}
next := n.compileSet(ctx, files, prev)         // map MỚI: parser đi kèm + app-login
n.set.Store(next)                              // từ đây lô sau thấy app-login
return next
```

Lô đang chạy vẫn cầm tập cũ tới hết. Không ai sửa tập cũ, nên nó đúng cho tới khi không còn ai giữ và bị thu gom.

Trong `compileSet`, mỗi tệp: nội dung không đổi thì dùng lại chương trình đã biên dịch; đổi thì biên dịch; biên dịch hỏng thì **giữ chương trình cũ**, đếm `siem_parser_compile_errors_total` và log. Một tệp hỏng không kéo theo parser khác.

Con trỏ bản chụp cũng đổi mỗi phút dù bảng không đổi (`Holder` đọc trọn định kỳ để bắt được sửa tay bằng psql). Lúc đó tập được dựng lại nhưng không tệp nào phải biên dịch lại.

## 3. Khái niệm Go mới

### Con trỏ làm số phiên bản

`atomic.Pointer` đã gặp ở bài 04 giai đoạn 1. Ở đây thêm một mẹo: `UserParsers.Files()` trả `*[]parsers.File`, và người gọi **so con trỏ**, không so nội dung. Cùng địa chỉ nghĩa là cùng bản chụp. So hai địa chỉ tốn một phép so, chạy ở mỗi lô không đáng gì.

Điều kiện để mẹo này đúng: không ai sửa slice sau khi đã đưa ra. Trong TypeScript cũng vậy khi so `prev === next` kiểu React: sửa tại chỗ thì so sánh nói "không đổi".

### Kiểm, khoá, kiểm lại

```go
if đã đúng { return }     // đường nhanh, không khoá
mu.Lock(); defer mu.Unlock()
if đã đúng { return }     // người trước ta trong hàng có thể vừa làm xong
làm
```

Hai goroutine cùng thấy bảng đổi thì chỉ một biên dịch. Lần kiểm thứ hai là bắt buộc. Với một người gọi `Service` chỉ có một goroutine xử lý lô, nhưng `Process` là API công khai và hứa dùng đồng thời được.

Node chạy một luồng nên không cần: giữa `if` và phép gán không có ai chen vào được, trừ khi có `await` ở giữa.

### `maps.Clone` rồi sửa bản sao

```go
next := &parserSet{byName: maps.Clone(n.base)}  // bản sao nông: map mới, parser dùng chung
next.byName[f.Name] = use.program               // sửa bản sao, chưa ai khác thấy
n.set.Store(next)                               // công bố; từ đây không sửa nữa
```

Map của Go không an toàn khi một goroutine ghi trong lúc goroutine khác đọc: chương trình chết với `fatal error: concurrent map read and map write`, không phải chỉ đọc sai.

### Kiểu hàm làm phụ thuộc

```go
type Check func(src []byte) (name, version string, err error)

content.NewParserStore(tx, normalize.ParserNames(), normalize.CheckParser)
```

Kho parser cần "biên dịch thử" nhưng không được import trình biên dịch: luật `depguard` cho gói `content` chỉ thấy PostgreSQL và `platform`. Nên nó khai đúng thứ nó cần, một hàm, và người gọi đưa vào. NestJS làm việc này bằng interface, token và container; ở Go truyền thẳng hàm là xong. Bài test của `content` đưa một hàm giả ba dòng.

### Bản chụp trên đĩa

`Holder` ghi bảng đã nhận xuống `state_dir`. Khởi động lại lúc PostgreSQL chết thì `normalizer` đọc tệp đó và chạy tiếp. Bảng parser rỗng là chuyện thường, nên `snapshot.Size` có cờ `MayBeEmpty`; với bảng nguồn, rỗng vẫn bị từ chối vì gần như chắc là hỏng. Cái mất: lần khởi động đầu sau khi nâng cấp, tệp này chưa có, PostgreSQL mà chết thì `normalizer` chờ.

## 4. Vì sao không làm cách khác

**`sync.RWMutex` quanh một map sửa tại chỗ.** Mỗi bản ghi phải lấy khoá đọc, một lô có thể thấy hai phiên bản, và biên dịch dưới khoá ghi làm đứng cả đường chuẩn hoá.

**Hỏi bảng ở mỗi bản ghi.** Hai dòng liền nhau của một lô đi hai parser khác nhau, khó giải thích khi đọc lại.

**Khởi động lại để nạp parser mới.** Đúng nhưng người vận hành phải làm, và một tệp hỏng thì tiến trình không lên được.

**Từ chối cả bảng mới khi một tệp hỏng.** Một lỗi gõ làm mọi lần sửa sau đó, ở mọi parser, không có hiệu lực.

**Bỏ dòng khi parser hỏng.** Không bao giờ: không có parser thì ra Base Event `no_parser`, parser panic thì vào `ingest.raw.dlq`. Cả hai đều còn dòng gốc, và `jobs` mở sự cố (`parser:…`, `raw-dlq`).

## 5. Thử phá

Đã chạy cả bốn, rồi trả mã về như cũ.

1. `compileSet`: sửa map của tập trước tại chỗ (`next.byName = prev.byName`). `-race` báo `DATA RACE`; `TestDecl_SwapUnderLoad_INV11` và `TestParsers_BrokenKeepsPrevious` đỏ (parser đã gỡ vẫn chạy: `parser_version "1.0.0"`, muốn `no_parser`).
2. `compileSet`: đổi `use := old` thành `var use compiledFile`. Đỏ: hai ca "giữ bản cũ" của `TestParsers_BrokenKeepsPrevious` (`parse_error "no_parser"`).
3. `current`: bỏ phép so `files` ở cả hai chỗ, nên tập đầu tiên sống mãi. Đỏ: `TestParsers_BrokenKeepsPrevious` (`siem_parser_compile_errors_total = 0, muốn 1`).
4. Đổi `set atomic.Pointer[parserSet]` thành con trỏ thường. Đỏ: `race detected during execution of test`.

## 6. Tự kiểm

1. Vì sao `handle` gọi `current` một lần mỗi lô chứ không phải mỗi bản ghi?
2. Bỏ lần kiểm thứ hai sau `Lock` thì hỏng gì?
3. Lô được đọc lại sau khi sập, lúc parser đã đổi. `event_id` và phép đếm có đổi không?
4. `siemctl parser add` thành công nhưng `normalizer` chưa thấy sau một phút. Xem gì?

<details>
<summary>Đáp án</summary>

1. Để một lô không trộn hai phiên bản. Giá: thay đổi có hiệu lực chậm thêm tối đa một lô.
2. Không sai kết quả, nhưng mỗi goroutine chờ khoá lại biên dịch thêm một lần, và đếm lỗi biên dịch nhiều lần.
3. `event_id` sinh ở cửa nhận nên không đổi; bản trùng có thể khác ở trường do parser, và vẫn đếm một (INV-11).
4. `/readyz` và log của `normalizer`: nó đọc được PostgreSQL không (tuổi bản chụp `parsers`), và có dòng `user parser does not compile` không.

</details>
