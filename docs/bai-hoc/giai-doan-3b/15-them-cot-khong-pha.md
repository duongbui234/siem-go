# Bài 15: Thêm vị trí và nhà mạng vào sự kiện mà không phá dữ liệu cũ

## 1. Ticket này làm gì

Lúc chuẩn hoá, siem-go tra IP nguồn và IP đích trong hai tệp GeoIP (bộ đọc ở [bài 14](14-cay-nhi-phan-tren-byte.md)), rồi ghi nước, thành phố, toạ độ, số hiệu và tên nhà mạng vào sự kiện. Kho được thêm 12 cột, câu tìm thêm 8 trường, và trang hiện dữ liệu đó ghi công DB-IP. Địa chỉ nội bộ để trống. Tải tệp về và thay tệp khi đang chạy ở [bài 16](16-doi-khi-dang-doc.md); khi đã tắt tải thì chép hai tệp DB-IP vào `<state_dir>/geoip/` hoặc trỏ tới tệp của bạn bằng `SIEM_ENRICH_GEOIP_CITY_FILE` và `SIEM_ENRICH_GEOIP_ASN_FILE`.

```bash
go test ./internal/normalize/ -run TestProcess_GeoIP -v
```

Trên cả đường ống với tệp DB-IP tháng 12/2026, ba dòng sshd đăng nhập sai cho ra:

```text
$ siemctl query 'class_uid=3002 | table src_endpoint.ip, src_endpoint.location.country, src_endpoint.location.city, src_endpoint.autonomous_system.number, src_endpoint.autonomous_system.name | sort src_endpoint.ip'
src_endpoint.ip  …country  …city          …number  …name
8.8.8.8          US        Mountain View  15169    Google LLC
10.0.0.5
113.161.1.1      VN        Qui Nhon       45899    VNPT Corp
```

Cột mặc định của câu tìm không đổi, nên `siemctl query 'src_endpoint.ip=8.8.8.8 | head 1'` không hiện vị trí: phải gọi tên trường bằng `| table`, hoặc mở trang của sự kiện.

## 2. Đi theo một đầu vào

Dòng `Failed password for root from 89.160.20.112 port 51234 ssh2`, với hai tệp thử của MaxMind. Đoạn cuối của `Normalizer.build` (`normalize.go`):

```go
cols := columns(&ev)  // cols.SrcIp = 16 byte [0 0 0 0 0 0 0 0 0 0 255 255 89 160 20 112]
n.locate(&ev, cols)   // ghi thêm vào CẢ ev (OCSF) và cols (cột)
// … marshal(ev) chạy sau đó, nên ocsf_json có vị trí
```

`locate` (`locate.go`) lấy một bản chụp GeoIP cho cả hai đầu, rồi gọi `place`:

```go
e.Location, e.AutonomousSystem = nil, nil // parser khai gì cũng bỏ: vị trí chỉ đến từ GeoIP
if len(ip) != 16 {                        // 16 → không vào (dòng không có IP thì dừng ở đây)
	return enrich.Info{}, false
}
info, ok := snap.Lookup(netip.AddrFrom16([16]byte(ip)).Unmap()) // ::ffff:89.160.20.112 → 89.160.20.112
```

`Snapshot.Lookup` (`enrich.go`):

```go
if s == nil || !Public(addr) { // 89.160.20.112 là địa chỉ công khai → đi tiếp. 10.0.0.5 dừng ở đây
	return Info{}, false
}
// tệp thành phố: cây → bản ghi ở vị trí 4456 → bộ đệm chưa có → decodePlace
//   → place{country: "SE", city: "Linköping", lat: 58.4167, lon: 15.6167, hasPosition: true}
// tệp ASN:       cây → bản ghi ở vị trí 1362 → decodeNetwork
//   → network{number: 29518, org: "Bredband2 AB"}
out.Version = s.version // "geoip2-2026-10-22,geolite2-2026-10-22" (hai tệp khác loại nên tên khác nhau)
```

Dòng thứ hai từ cùng địa chỉ đi qua cây như cũ, nhưng tới `c.get(4456)` thì trúng và không giải mã lại. Địa chỉ khác trong cùng mạng cũng trỏ tới bản ghi 4456, nên cũng trúng.

Về tới `locate`:

```go
c.SrcCountry, c.SrcCity, c.SrcAsn, c.SrcAsOrg = info.Country, info.City, info.ASN, info.ASOrg
if info.HasPosition {                       // true → vào
	c.SrcLat, c.SrcLon = &info.Lat, &info.Lon // con trỏ: nil nghĩa là NULL, khác 0
}
c.GeoVersion = info.Version
```

`ocsf_json` của sự kiện nhận được:

```json
"src_endpoint":{"ip":"89.160.20.112","port":51234,
  "location":{"city":"Linköping","country":"SE","lat":58.4167,"long":15.6167},
  "autonomous_system":{"number":29518,"name":"Bredband2 AB"}}
```

Đầu đích của dòng này chỉ có tên máy (`web01`), không có IP, nên `place` dừng ở `len(ip) != 16`. Cuối đường, `row.Columns` (`sink/row/row.go`) gửi `SrcLat` là `[]*float32`; phần tử `nil` thành `NULL` trong cột `Nullable(Float32)`.

Cái giá, đo bằng `BenchmarkProcess_GeoIP` với tệp thật: khoảng 1 µs thêm cho mỗi địa chỉ công khai, trên chừng 10 µs của `Process`. Tra hai tệp mất khoảng 0,3 µs; phần còn lại là ghi thêm JSON.

## 3. Khái niệm Go mới

### Con trỏ để phân biệt "không có" với 0

`Location.Lat` là `*float32`, và trường protobuf `optional float src_lat` cũng sinh ra `*float32`. Vĩ độ 0 là xích đạo, một giá trị thật; `nil` mới là "không biết". Trong TypeScript đây là `lat?: number` so với `lat: number`. Với chuỗi thì không cần: không nước nào tên `""`.

Lấy `&info.Lat` là lấy địa chỉ một trường của biến cục bộ. Trình biên dịch thấy con trỏ sống lâu hơn hàm nên đặt `info` lên heap (escape analysis); đó là một phần của hai lần cấp phát thêm mà benchmark thấy (45 → 47). Trong TypeScript mọi object đã ở heap, nên không ai phải nghĩ tới.

Thêm cột mà dòng cũ vẫn đọc được nhờ giá trị mặc định: chuỗi rỗng, số 0, `NULL` cho toạ độ. Phần này đã nói ở [giai đoạn 1, bài 11](../giai-doan-1/11-them-truong-khong-vo.md).

### Kiểu generic là một mảng

```go
type cache[T any] [1 << cacheBits]atomic.Pointer[cacheEntry[T]]
```

`cache[place]` là mảng 8.192 con trỏ atomic; `new(cache[place])` cấp một lần 64 KiB và dùng được ngay, vì `atomic.Pointer` có zero value là `nil` (xem [bài 08](08-atomic-pointer.md)). Phương thức `get`, `put` khai trên kiểu mảng đó. TypeScript sẽ viết `class Cache<T> { private slots = new Array<Entry<T> | null>(8192) }`; Go không cần lớp bọc, và không có constructor phải nhớ gọi.

Hàm `lookup[T any]` nhận `decode func(mmdb.Record) (T, error)`, nên một hàm dùng cho cả `place` và `network`. Chỗ gọi không viết `[place]`: Go suy ra `T` từ tham số.

Không khoá mà vẫn đúng vì ba điều: ô chỉ chứa con trỏ tới một giá trị không bao giờ sửa; đọc thì so `offset` trước khi tin; hai goroutine cùng ghi một ô thì cái sau thắng, và cả hai đều là giá trị đúng của offset của nó.

### Interface thoả ngầm làm chỗ cắm

`normalize` chỉ khai cái nó cần:

```go
type GeoIP interface {
	Current() *enrich.Snapshot
}
```

`*enrich.Snapshot` thoả nó vì có `Current()` trả chính mình: một bản cố định cũng là một nguồn. `enrich.Store` của [bài 16](16-doi-khi-dang-doc.md) giữ con trỏ atomic và đổi bản chụp khi tệp đổi; `normalize` không sửa dòng nào. Trong NestJS bạn sẽ khai interface, `implements`, rồi một provider token; Go chỉ cần phương thức đúng chữ ký.

## 4. Vì sao không làm cách khác

**Tra lúc tìm thay vì lúc nhận** (ghép bảng GeoIP trong ClickHouse). Đỡ cột và đỡ 1 µs, nhưng một IP đổi chủ: hỏi lại sự kiện tháng trước sẽ ra nước và nhà mạng của hôm nay, tức kết quả điều tra đổi theo tệp. Ghi lúc nhận thì sự kiện giữ đúng điều đã biết lúc đó. Cái mất: tệp vắng lúc nhận thì sự kiện đó không bao giờ có vị trí (TD-81).

**Nhớ đệm theo IP** (`map` hay LRU). Số địa chỉ IPv6 không có trần, và kẻ quét gửi log từ địa chỉ nào cũng được: map phình, hoặc phải viết bộ đuổi và khoá. Khoá theo vị trí bản ghi thì hàng triệu địa chỉ cùng thành phố dùng một ô, và RAM không quá hai mảng 8.192 ô. Cái mất: vẫn phải đi cây mỗi lần.

## 5. Thử phá

1. Trong `Public` (`enrich.go`), bỏ `|| a.IsPrivate()`. Chạy `go test ./internal/enrich/`: `TestEnrich_PrivateSkipped` đỏ với 10.1.2.3, 192.168.1.1, `fd00::1` và cả `::ffff:10.0.0.1`. Bài thử dùng tệp có bản ghi cho **mọi** địa chỉ, nên chỉ bộ lọc của siem-go mới giữ được chúng trống.
2. Trong `place` (`locate.go`), bỏ dòng `e.Location, e.AutonomousSystem = nil, nil`. `TestProcess_LocationOnlyFromGeoIP_T19/không_GeoIP` đỏ: vị trí "Forged" do parser khai đi vào `ocsf_json`.
3. Trong `cache.get` (`cache.go`), bỏ `&& e.offset == offset`. `TestCache` đỏ. Đáng chú ý là mọi bài khác vẫn xanh: lỗi này chỉ lộ khi hai bản ghi rơi cùng ô, nên phải có bài thử cố ý tạo ra va chạm.

## 6. Tự kiểm

1. DB-IP không có bản ghi cho 10.0.0.0/8. Sao vẫn phải tự lọc địa chỉ nội bộ?
2. Vì sao `SrcCountry` là `string` mà `SrcLat` là `*float32`?
3. `locate` phải chạy sau `columns` và trước `marshal`. Đổi chỗ thì hỏng gì?
4. Vì sao đổi tệp GeoIP không cần xoá bộ nhớ đệm?

<details>
<summary>Đáp án</summary>

1. Tệp là của bên ngoài, và người vận hành được trỏ vào tệp khác. Một bản ghi cho dải nội bộ sẽ gắn "máy trong nhà đang ở nước X", đúng thứ làm người trực tin nhầm.
2. `""` đã đủ nghĩa "không có". Với toạ độ, 0 là giá trị thật, nên cần thêm trạng thái `nil`.
3. Trước `columns` thì chưa có IP đã phân tích và chưa có chỗ ghi cột. Sau `marshal` thì cột có vị trí mà `ocsf_json` không có.
4. Bộ đệm nằm trong `Snapshot`. Đổi tệp là tạo `Snapshot` mới với bộ đệm rỗng; vị trí bản ghi của tệp cũ không bao giờ tra vào bộ đệm của tệp mới.

</details>
