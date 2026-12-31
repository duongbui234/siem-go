# Bài 55: "Chưa biết" khác "chưa từng thấy", và một bản chép đủ sâu

## 1. Ticket này làm gì

Ticket 54 đã gom bảng `siem.first_seen`. Ticket này cho người viết câu đọc nó, bằng bốn tên đặt sau `lookup`:

```text
class_uid=4003 query.hostname=*
  | lookup first_seen_domain query.hostname as fs
  | where fs.age < 86400
  | stats count() by query.hostname
```

Lệnh ra hai cột. `fs.known` là `yes` hay `no`: lịch sử có đủ để trả lời không. `fs.age` là số giây từ lần đầu thấy tên đó tới lúc sự kiện đang xét được nhận, **chỉ có khi** `known = yes`. Kèm theo: ba luật đi kèm (`ten-mien-moi`, `ip-dich-moi`, `dang-nhap-ip-moi`), hai ô trên trang hồ sơ, một ô "tên miền mới" trên hồ sơ máy ([ADR-0061](../../adr/0061-lan-dau-thay-bang-va-lenh-lookup.md), [LLD 14](../../thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.4, 3.5).

```sh
go test -tags integration ./internal/detect/ -run TestFirstSeen
go test -tags integration ./internal/storage/ -run TestSeenLookup
```

Cần lab đang chạy. Muốn thử bằng tay trên lab thì đặt đồng hồ giả theo [README của lab](../../../deploy/lab/README.md).

## 2. Đi theo một đầu vào

Ba sự kiện DNS được gom. Lúc chạy là `2026-12-31 16:43` giờ UTC:

| Giờ nhận | `query.hostname` |
|---|---|
| 30 giờ trước | `quen.example` |
| 1 giờ trước | `moi.example` |
| 1 giờ trước, sau đó 1 giây | `quen.example` |

Lịch sử tên miền lúc này mới có 30 giờ. Câu `… as fs | table time, query.hostname, fs.known, fs.age` trả (số thật từ một lần chạy trên lab):

```text
15:43:15  quen.example  no  (trống)
15:43:14  moi.example   no  (trống)
10:43:14  quen.example  no  (trống)     ← hôm trước
```

Cả ba là "chưa biết", nên `where fs.age < 86400` không giữ dòng nào và luật **không kêu**, dù `moi.example` chưa từng thấy. Đây là điểm chính: một bản cài mới thì mọi thứ đều "chưa từng thấy", và kêu lúc đó là kêu vào tất cả.

Rồi một sự kiện nhận từ 15 ngày trước vào kho (như khi nạp lại bản lưu), và việc gom chạy:

```text
15:43:15  quen.example  yes  104401      ← 29 giờ 1 giây sau lần đầu: không mới
15:43:14  moi.example   yes  0           ← chính nó là lần đầu
10:43:14  quen.example  no   (trống)     ← hôm trước vẫn "chưa biết"
16:43:15  cu.example    no   (trống)     ← 16/12, chính sự kiện mở đầu lịch sử
```

Luật kêu đúng `moi.example`. Dòng thứ ba đáng dừng lại: lịch sử giờ có 15 ngày, sao sự kiện hôm trước vẫn `no`? Vì `known` hỏi theo **giờ nhận của chính sự kiện**: nhận 30 giờ trước thì lúc đó lịch sử mới có khoảng 13,75 ngày. Tính theo giờ chạy thì cùng một sự kiện hôm nay ra `no`, tuần sau ra `yes`, và luật tính lại cửa sổ cũ ra khác (INV-08).

Phần SQL làm việc đó nằm ở `translator.seenJoins` và `addSeen` (`internal/storage/seensql.go`):

```sql
FROM events
LEFT JOIN (SELECT key, toNullable(min(first_seen)) AS first FROM first_seen
           WHERE kind = 'domain' AND key IN (<khoá của đúng các sự kiện đang đọc>)
           GROUP BY key) ON key = <khoá của sự kiện này>
CROSS JOIN (… lịch sử tên miền bắt đầu từ đâu; trống khi chưa gom bù xong) AS since
CROSS JOIN (… quãng bảng từng đầy) AS gap
-- known = 'no'  khi since trống, hay received_at < since + 14 ngày, hay sự kiện rơi vào quãng đầy
-- age   = received_at − min(first, received_at), chỉ khi known = 'yes'
```

`LEFT JOIN` giữ cả sự kiện mà bảng chưa có khoá (`first` trống, `age` thành 0). `CROSS JOIN` với một câu con ra **đúng một dòng** là cách gắn một hằng số tính sẵn vào mọi dòng.

### Luật phải chờ việc gom

Một luật "đăng nhập từ địa chỉ mới" với cửa sổ 5 phút chạy lúc 09:12, mốc của luật 09:01, việc gom mới đi tới 09:05 (`TestScheduler_WaitsForSeenMark`):

| Sự kiện | Giờ của nó | Giờ vào kho | Địa chỉ |
|---|---|---|---|
| A | 09:00:10 | 09:01:10 | `.1` |
| B | 09:00:20 | 09:06:00 | `.1` |
| C | 09:09:30 | 09:09:30 | `.2` |

Trong `windowEvaluator.Evaluate` (`internal/detect/evaluate.go`):

```go
upTo, wait, err := w.seenBound(ctx, mark)  // upTo = 09:05; mark 09:01 không sau nó → wait = false
if upTo.Before(clock) {                    // 09:05 < 09:12: VÀO
	clock = upTo                           // chỉ xét sự kiện vào kho trước 09:05
}
r.Plan = r.Plan.IngestedBefore(clock)      // và câu tính từng cửa sổ cũng chỉ đọc tới đó
```

A chạm các cửa sổ 5 phút quanh 09:00. Câu tính đọc trọn cửa sổ theo **giờ sự kiện**, nên nếu không có dòng cuối thì B cũng được đếm, dù khoá của nó chưa chắc đã gom. Kết quả lượt này: `.1` một sự kiện, mốc luật thành 09:05. Ở lượt sau, khi việc gom đã qua 09:06: B nằm trong khoảng giờ vào kho cần xét, chạm lại cửa sổ đó, và `.1` thành hai sự kiện. Không mất gì, chỉ muộn một nhịp.

## 3. Khái niệm Go mới

### Chép struct rồi chép tiếp đúng slice sẽ sửa

Mẫu của luật không có bảng `first_seen`, nên `Plan.StubSeen` (`internal/query/seen.go`) trả một kế hoạch mà lệnh seen tự điền cột:

```go
out := *p                       // chép struct: mọi trường, nhưng Pre vẫn trỏ CÙNG mảng với p.Pre
out.Pre = slices.Clone(p.Pre)   // mảng mới, giữ cùng các con trỏ
for i, s := range out.Pre {
	if l, ok := s.(*Lookup); ok && l.Seen != 0 {
		stub := *l              // chép lệnh
		stub.stub = true        // sửa BẢN CHÉP
		out.Pre[i] = &stub      // đặt vào mảng MỚI
	}
}
return &out
```

Ba tầng chép, mỗi tầng vì một lý do. Bỏ `slices.Clone` thì `out.Pre[i] = &stub` ghi thẳng vào kế hoạch đang chạy của luật thật, và luật đó từ đấy coi mọi giá trị là mới. Sửa `l.stub = true` cũng vậy, vì `l` là con trỏ dùng chung. TypeScript có cùng bẫy với `{...p}`; khác ở chỗ Go cho chọn chép giá trị (`*p`) hay chép con trỏ (`p`), còn object của JavaScript chỉ có tham chiếu.

`IngestedBefore` chỉ cần tầng đầu: nó đổi một trường `time.Time`, mà `time.Time` là giá trị.

`r.Plan = …` trong `Evaluate` an toàn vì `r Rule` là tham số truyền **theo giá trị**: gán trường của nó không chạm luật của người gọi. Nhưng `r.Plan.ingestBefore = clock` thì chạm, vì `Plan` là con trỏ.

### Một kiểu đi qua hai gói không được import nhau

`storage` đọc lịch sử cho ô hồ sơ, `dashboard` hiện nó, và depguard cấm hai gói này import nhau. Interface khai ở phía dùng ([bài 05 giai đoạn 1](../giai-doan-1/05-interface-o-phia-nguoi-dung.md)):

```go
// internal/dashboard
type SeenReader interface {
	SeenHistory(ctx context.Context, kind query.SeenKind, value string, limit int) (query.SeenHistory, error)
}
```

`storage.Events` thoả nó mà không nhắc tới `dashboard`. Nhưng kiểu **trả về** phải là một tên mà cả hai nhìn thấy, nên `SeenHistory` nằm ở `query`, gói thuần mà cả hai đã import. TypeScript khai hai interface giống hình ở hai nơi cũng được (structural typing); Go thì hai struct khác tên là hai kiểu khác nhau, kể cả khi trường giống hệt.

### Hai hàm công khai thay cho một cờ

Ô `seen:` chỉ được có ở trang hồ sơ đi kèm. `Load(fsys, dir)` và `LoadProfiles(fsys, dir)` cùng gọi `load(fsys, dir, profile)`. Người gọi không phải đoán `true` nghĩa là gì, và `Parse` (trang tự tạo sẽ đi qua) không có cách nào bật ô này.

## 4. Vì sao không làm cách khác

- **Nạp `first_seen` thành dictionary** như bảng tra thường: hàng trăm triệu khoá trong RAM.
- **Đọc sự kiện lên Go rồi mới tra**: luật "tên miền mới" phải kéo mọi sự kiện DNS về chỉ để bỏ gần hết. Nối ở kho thì `where fs.age < 86400` lọc ngay tại chỗ.
- **Cho người bị giới hạn nguồn dùng, khoá thêm `source_id`**: số khoá nhân theo số nguồn. Chọn đòi quyền mọi nguồn (T-89); cái mất là họ không có bốn bảng này.
- **Lọc `ip-dich-moi` bằng `dst_endpoint.location.country=*`** như bản LLD đầu: nước chỉ có khi đã bật GeoIP. Chưa bật thì luật im mà không báo gì.
- **Chỉ chặn lúc tìm cửa sổ bị chạm**: bản đầu của ticket này làm vậy, và câu tính vẫn đếm sự kiện chưa gom. Lộ ra khi viết lại LLD cạnh mã: thiết kế hứa "chỉ xét sự kiện vào kho trước mốc", mã mới giữ được một nửa.

Một giới hạn **còn lại**: cặp người và địa chỉ được gom từ mọi sự kiện, kể cả đăng nhập hỏng. Ai thử sai một lần rồi đợi hơn một ngày thì `dang-nhap-ip-moi` không kêu (T-99).

## 5. Thử phá

1. Trong `Evaluate`, bỏ dòng `r.Plan = r.Plan.IngestedBefore(clock)`. `TestScheduler_WaitsForSeenMark` đỏ: `xét tới 09:05:00, khớp ["203.0.113.1 2"]; muốn 09:05:00, ["203.0.113.1 1"]`.
2. Trong `seenJoins`, làm cổng `_ready` luôn mở (`countIf(…) = 0` thành `< 0`). `TestSeenLookup_KeysAndStates` đỏ ở ca `chưa gom bù xong`: `Moi.Example.` thành `yes`, tuổi `0`, tức một tên "mới" trong khi bảng còn đang gom bù.
3. Trong `addSeen`, tính tuổi theo giờ chạy (`now64(3)`) thay cho `received_at`. Cùng bài đỏ: `cu.example` ra `2508095` thay vì `2505610` giây, và con số này đổi ở mỗi lần chạy.

## 6. Tự kiểm

1. Vì sao `known = no` không gộp được với `age = 0`?
2. `where not fs.age < 86400` và `where fs.age >= 86400` khác nhau ở đâu?
3. Vì sao luật `kind: realtime` bị từ chối lệnh này, kể cả khi chỉ lọc?
4. Trong `StubSeen`, vì sao phải `slices.Clone(p.Pre)` mà không chỉ `out := *p`?
5. Việc gom đứng ba giờ. Luật `ten-mien-moi` làm gì, và người trực biết bằng cách nào?

<details>
<summary>Đáp án</summary>

1. `age = 0` nghĩa là "mới thấy ngay lúc này", thứ luật muốn kêu. `known = no` nghĩa là "không đủ lịch sử để nói", thứ luật phải im. Gộp lại thì bản cài mới kêu vào mọi tên.
2. Khi chưa biết, `fs.age` trống. So sánh trên giá trị trống là sai, nên `>=` bỏ dòng đó, còn `not … <` **giữ** nó. Vì vậy luật đi kèm viết điều kiện khẳng định.
3. Luật tức thời chạy lúc sự kiện vừa tới, trước khi việc gom đi qua nó. Mọi giá trị chưa gom đều trông như mới.
4. `out := *p` chép cả slice header, nhưng header vẫn trỏ cùng mảng. Ghi `out.Pre[i]` là ghi vào kế hoạch của `p`.
5. Luật đứng chờ ở mốc gom, không xét gì mới. Sau 15 phút, việc `rule-check` mở mục báo `first-seen-stalled`. Việc gom chạy lại thì luật đi tiếp từ mốc của nó; trễ quá 72 giờ thì phần cũ thành khoảng hở, như mọi luật.

</details>
