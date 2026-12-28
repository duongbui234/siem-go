# Bài 06. Zero value nghĩa là "không biết", map với khoá là mảng, ghi tệp bằng đổi tên

> **Đã đổi ở ticket 57 (giai đoạn 3A):** vòng đọc tách ra thành `readStream` (`conn.go`); câu `if` hỏi lại chứng chỉ ở mỗi bản ghi nay là closure `recheck` mà `serve` đưa cho nó, nội dung không đổi. `sourceDirectory` có thêm `LookupAddr` cho địa chỉ đã khai ([bài 57](../giai-doan-3a/57-netip-dai-hep-nhat.md)).

## 1. Ticket này làm gì

Cửa syslog thôi đọc `registry.yaml`: nó tra chứng chỉ trong bản chụp của [bài 04](04-con-tro-nguyen-tu-va-generics.md), ở lúc bắt tay **và ở mỗi bản ghi**. Thu hồi một chứng chỉ thì kết nối đang mở cũng không gửi thêm được. PostgreSQL chết, `revoke` không ghi được, thì `siemctl source cert block <mã> --local` chặn ngay trên máy đó. Hai bộ đọc YAML bị xoá, nợ TD-01 đã trả.

Chạy thử trên lab: mở một kết nối bằng chứng chỉ `db-01`, gửi một dòng, **dừng PostgreSQL**, chặn, chờ 6 giây, gửi dòng nữa.

```console
$ siemctl source cert revoke 1b53cd899cb6
siemctl: connect postgres localhost:5433: … connect: connection refused
$ siemctl source cert block 1b53cd899cb6 --local -config try.yaml
certificate 1b53cd899cb6 blocked on this machine only (…/blocked); ingest rereads it every 5 seconds. …
$ cat …/blocked
# siem-go blocklist. Edit with `siemctl token|source cert block|unblock <id> --local`.
cert 1b53cd899cb6
```

Phía người gửi: dòng thứ hai ghi vào socket được, nhưng kết nối bị đóng. Log của siem-go:

```json
{"level":"WARN","msg":"identity not accepted, closing connection","target":"ingest","source_id":"db-01","reason":"blocked","identity":"1b53cd899cb6", …}
```

Syslog không có Ack, nên người gửi không biết dòng đó đã bị bỏ. Nó chỉ thấy kết nối đóng.

## 2. Đi theo một đầu vào

Đầu vào: bản ghi thứ hai trên kết nối `db-01` ở trên, sau khi tiến trình đã đọc lại tệp chặn.

`Gateway.serve` (`internal/ingest/conn.go`). Lúc bắt tay đã chạy xong:

```go
sum, err := identity.CertSum(tc.ConnectionState())     // [32]byte, mở đầu 1b 53 cd 89 9c b6
sourceID, verdict := g.dir.Lookup(identity.KindCert, sum) // "db-01", Known → vào vòng đọc
```

Trong vòng đọc, `r.Next()` vừa trả khung thứ hai:

```go
if now, v := g.dir.Lookup(identity.KindCert, sum); v != identity.Known || now != sourceID {
	// now = "", v = Blocked → vào nhánh này
	if v == identity.Known {                  // không vào: chỉ dành cho ca chứng chỉ sang nguồn khác
		v = identity.Revoked
	}
	g.rejectIdentity(ctx, log, sum, v)        // đếm {door="syslog",reason="blocked"}, ghi WARN
	return                                     // defer đóng kết nối
}
rec := envelope.Build(ec, index, f, time.Now()) // không chạy: bản ghi không được nhận
```

`g.dir` là `sourceDirectory` (`internal/app/directory.go`):

```go
kind := sourceKind(k)                 // KindCert → "cert"
if d.blocked.Blocked(kind, sum) {     // true → thoát ở đây
	return "", identity.Blocked
}
table, age, ok := d.sources.Get()     // không chạy trong ví dụ này
```

`Blocklist.Blocked` (`internal/source/blocklist.go`):

```go
set := b.cur.Load()                   // con trỏ tới bộ đang chặn: 1 mã
if len(set.index) == 0 {              // không vào: có 1 mã
	return false
}
var h [2 * len(sum)]byte              // 64 byte trên stack
hex.Encode(h[:], sum[:])              // h = "1b53cd899cb6…"
for _, prefix := range set.index[blockKey{kind: k, short: [shortLen]byte(h[:shortLen])}] {
	// khoá {"cert", "1b53cd899cb6"} → ["1b53cd899cb6"]
	if string(h[:len(prefix)]) == prefix { // 12 byte đầu trùng → true
		return true
	}
}
```

Nếu chứng chỉ không bị chặn, `Lookup` đi tiếp xuống bảng:

```go
id, found := table.Identities[source.Hash(sum)]
switch {
case found && (id.Kind != kind || !id.RevokedAt.IsZero()): // thu hồi hay sai loại
	return "", identity.Revoked
case found:                                                // còn dùng được, kể cả bản chụp rất cũ
	return id.SourceID, identity.Known
case age <= staleForUnknown:                               // không có, bản chụp còn mới
	return "", identity.Unknown
default:                                                   // không có, bản chụp quá 60 s
	return "", identity.Unsure
}
```

## 3. Khái niệm Go mới

### Zero value nên là câu trả lời an toàn nhất

```go
type Verdict uint8

const (
	Unsure Verdict = iota // = 0
	Known                 // = 1
	Unknown
	Revoked
	Blocked
)
```

Biến Go khai mà chưa gán luôn có giá trị zero, không có `undefined`. `var v Verdict` là 0, hàm quên gán cũng trả 0, struct mới tạo cũng chứa 0. Vì vậy chọn **ý nghĩa** của số 0 là chọn chuyện gì xảy ra khi có người quên. Ở đây quên thì "không biết" (đóng kết nối, HTTP sẽ là 503, bên gửi thử lại). Nếu `Known` đứng đầu, quên thì "cho qua".

TypeScript cũng đánh số enum từ 0, nhưng biến chưa gán là `undefined`, khác mọi thành viên, nên bạn không phải nghĩ thành viên nào đứng đầu. Ở Go phải nghĩ.

Cùng ý đó ở `Kind`: `KindToken = iota + 1`, nên zero không phải loại nào và không khớp dòng nào trong bảng.

`String()` của `Verdict` cũng vậy: nhánh `default` trả `"unsure"`, không panic, không trả chuỗi rỗng vào nhãn metric.

### Mảng làm khoá map

```go
type blockKey struct {
	kind  Kind
	short [shortLen]byte // mảng 12 byte
}
index map[blockKey][]string
```

Mảng `[12]byte` là **giá trị**: so được bằng `==`, nên làm khoá map được, và struct chứa nó cũng vậy. Slice `[]byte` thì không (trình biên dịch từ chối). Bảng nguồn cũng dùng khoá mảng: `map[source.Hash]source.Identity` với `Hash` là `[32]byte`.

Trong TypeScript, `new Map()` so khoá object theo **tham chiếu**, nên hai mảng cùng nội dung là hai khoá; thói quen là đổi sang chuỗi hex rồi mới làm khoá. Go không cần, và nhờ vậy `Blocked` không cấp phát gì (`TestBlocklist_BlockedDoesNotAllocate` canh bằng `testing.AllocsPerRun`). Nó chạy ở mỗi bản ghi.

`[shortLen]byte(h[:shortLen])` đổi một slice đủ dài thành mảng (chép 12 byte). Slice ngắn hơn thì panic.

### Ghi tệp bằng đổi tên

Tiến trình đọc `blocked` mỗi 5 giây, đúng lúc `siemctl` có thể đang ghi nó. `os.WriteFile` cắt tệp về 0 byte rồi mới viết, nên người đọc có thể thấy tệp rỗng hay dở dang. `atomicfile.Write` (`internal/platform/atomicfile`):

```go
tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp") // blocked.123456.tmp, cùng thư mục
// …
tmp.Chmod(perm)        // CreateTemp tạo 0600; đặt đúng quyền đã đòi, không qua umask
tmp.Write(data)
tmp.Sync()             // byte đã nằm trên đĩa
tmp.Close()
os.Rename(tmp.Name(), path) // một bước: người đọc thấy tệp cũ hoặc tệp mới
d.Sync()               // cái tên mới cũng nằm trên đĩa
```

Node cũng phải làm đúng như vậy (`fs.writeFile` cũng cắt trước). `defer` dọn tệp tạm khi bước nào đó hỏng, nhờ cờ `renamed`. Bản chụp nguồn của bài 04 giờ cũng ghi qua hàm này.

Đổi tên chỉ giữ người **đọc** an toàn. Hai người **ghi** cùng đọc bản cũ rồi cùng đổi tên thì một dòng chặn mất, nên `editBlocklist` giữ khoá `flock` trên `blocked.lock` suốt cả đọc lẫn ghi.

## 4. Vì sao không làm cách khác

**`Lookup` trả `(sourceID string, ok bool)`.** Gọn hơn, nhưng `false` gộp "token này sai" với "tôi chưa đọc được bảng". PostgreSQL chết lúc khởi động là mọi người gửi nhận 401. 401 nghĩa là "đừng thử lại", nên bên gửi có thể bỏ lô hoặc dừng hẳn, và log mất.

**Chỉ tra lúc bắt tay, rồi đóng kết nối khi bản chụp đổi.** Phải giữ danh sách kết nối và báo tin từ `snapshot` sang `ingest`. Tra ở mỗi bản ghi chỉ tốn một lần tra map, không cần tin báo, và không bản ghi nào lọt giữa lúc đổi bảng và lúc đóng. Cái mất: kết nối đã thu hồi mà đang im thì vẫn mở tới khi nó gửi gì đó.

## 5. Thử phá

1. Trong `identity.go`, đưa `Known` lên đầu khối `const` (đứng trước `Unsure`). `TestVerdict_ZeroIsUnsure_INV09` đỏ.
2. Trong `Gateway.serve`, đổi vế `now != sourceID` thành `now != now`. `TestSyslog_RevokedCertClosesOpenConn_INV09/chứng_chỉ_sang_nguồn_khác` đỏ (cần `-tags integration` và lab).
3. Trong `Blocklist.reload`, xoá dòng `maps.Copy(entries, prev.entries)`. `TestBlocklist_BadFileKeepsBlocks_T31` đỏ: một tệp hỏng tự bỏ chặn.
4. Trong `editBlocklist`, đổi `syscall.LOCK_EX` thành `syscall.LOCK_SH`. `TestBlocklist_ConcurrentBlocks_T31` đỏ: hai mươi lệnh chặn cùng lúc làm mất dòng.

## 6. Tự kiểm

1. PostgreSQL chết 10 phút. Chứng chỉ của `web-01` còn dùng được có gửi được không? Chứng chỉ vừa cấp cho `web-09` thì sao?

<details><summary>Đáp án</summary>

`web-01` gửi được: có trong bảng, chưa thu hồi → `Known`, không kể tuổi bản chụp. Chứng chỉ mới không có trong bảng và bản chụp đã quá 60 giây → `Unsure`: kết nối bị đóng, bên gửi nối lại sau.

</details>

2. Vì sao tệp chặn **rỗng** bị coi là hỏng, còn tệp **không có** thì không chặn ai?

<details><summary>Đáp án</summary>

Xoá tệp là một hành động rõ ràng. Tệp 0 byte thường là ghi dở hay đĩa đầy. `siemctl` không bao giờ tạo tệp rỗng, vì nó luôn giữ dòng chú thích đầu.

</details>

3. Vì sao `block` bắt gõ `--local`?

<details><summary>Đáp án</summary>

Để người gõ lúc 3 giờ sáng biết lệnh chỉ đụng máy đang gõ, không thu hồi gì. Có ba máy `ingest` thì gõ ba lần, rồi `revoke` khi PostgreSQL sống lại.

</details>

4. Đổi `short [shortLen]byte` trong `blockKey` thành `short []byte` thì sao?

<details><summary>Đáp án</summary>

Không biên dịch được: struct chứa slice không so bằng `==` được nên không làm khoá map được.

</details>
