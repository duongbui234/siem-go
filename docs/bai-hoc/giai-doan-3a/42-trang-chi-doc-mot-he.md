# Bài 42: Trang chẩn đoán chỉ đọc một hệ

## 1. Ticket này làm gì

`/health` trả lời một câu: **siem-go có đang mù chỗ nào không?** Sự cố đang mở, kho sự kiện và Kafka còn trả lời không, hàng đợi, đối soát, đĩa, nguồn, luật đang mù, việc nền.

Thứ đáng học: trang người ta mở lúc hệ hỏng thì không được phụ thuộc thứ đang hỏng. `/health` **chỉ đọc PostgreSQL**. ClickHouse chết, Kafka chết, trang vẫn lên. Cái giá: số nào cũng là thứ `jobs` ghi lại ở lượt trước, nên mỗi số phải nói nó cũ từ lúc nào, và chỗ không có số phải ghi "chưa có dữ liệu", không ghi "khoẻ" (INV-06).

```bash
go test -count=1 -run 'TestWeb_Health' ./internal/web/
# Trên lab thật (cần make lab-up); bài thứ hai cắt đường tới ClickHouse rồi mở trang:
go test -count=1 -tags integration -run 'TestHealthReader|TestE2E_HealthWithStoreCut' ./internal/app/ ./internal/e2e/
```

## 2. Đi theo một đầu vào

ClickHouse vừa chết. Không ai gọi gì tới trang cả.

### Bước 1: `jobs` hỏi kho và hỏng (đã có từ giai đoạn 2)

Việc `disk-check` chạy 5 phút một lần:

```go
size, free, err := cfg.Store(ctx)            // ClickHouse chết → err: "network: …"
if err != nil {
    return lease.Outcome{}, fmt.Errorf(…)    // chạy: lượt hỏng
}
```

`lease` ghi `job_state.last_error = 'network'` và **không đụng** `detail` lẫn `last_ok_at`: số đĩa của lượt tốt cuối còn nguyên.

### Bước 2: người trực mở `/health` (`internal/app/healthreader.go`)

```go
jobs, err := lease.ReadAll(ctx, h.db)            // PostgreSQL: mọi dòng job_state
issues, err := monitor.Open(ctx, h.db)           // PostgreSQL
…
Store: healthJob(monitor.DiskJobName, jobs),     // {LastOK: 12:00, LastError: "network", Period: 5m}
```

Không dòng nào mở kết nối ClickHouse hay Kafka: `healthReader` chỉ cầm một `*pgxpool.Pool` và một cờ có bật OIDC hay không.

### Bước 3: rút kết luận (`internal/api/healthdesk.go`)

```go
func dependency(j HealthJob) HealthDependency {
    switch {
    case j.LastError != "":      // "network" → chạy: down, kèm LastOK 12:00
        …
    case j.Stale():              // không xét tới
```

Đo đĩa 5 phút một lần thì chậm. Luật chạy mỗi phút, nên tin mới hơn thường đến từ luật:

```go
for _, h := range s.Rules {
    if h.Error == "store-unavailable" &&        // luật vừa không tới được kho
        h.ErrorSince.After(s.Store.LastOK) {    // 12:03 sau 12:00 → mới hơn lượt đo tốt
        return HealthDependency{State: DependencyDown, …}
```

Trang ghi: `Kho sự kiện: KHÔNG TRẢ LỜI (lỗi: …). Số trên trang là của lượt hỏi tốt cuối, lúc 28/12 12:00.`

### Che tên nguồn

`xem-1` chỉ được xem `web-01`. Ba sự cố đang mở:

```go
{Key: "disk-low",              Summary: "còn 3 GB trên ổ của kho"}
{Key: "source-silent:bastion", Summary: "nguồn bastion im từ 01:00"}
{Key: "source-silent:many",    Summary: "3 nguồn cùng im lặng: bastion, web-01, kho-hang"}
```

```go
hidden := {"bastion": true, "kho-hang": true}          // mọi nguồn ngoài phạm vi
if id, ok := strings.CutPrefix(i.Key, silentIssue); ok && hidden[id] {
    continue                                           // dòng 2: bỏ hẳn, nó chỉ nói về bastion
}
if mentions(i.Key, hidden) || mentions(i.Summary, hidden) {
    i.Key, _, _ = strings.Cut(i.Key, ":")              // dòng 3: "source-silent"
    i.Summary, i.Redacted = "", true                   // dòng 3: không còn tên nào
}
// dòng 1: không nhắc tên nào, giữ nguyên
```

Vì sao so **chữ** chứ không liệt kê loại sự cố nào có tên nguồn: ai thêm một loại sự cố mới nhắc tên nguồn sẽ không nhớ sửa danh sách ở trang này. So chữ thì quên cũng không lộ. Giá phải trả: nguồn tên `events` sẽ làm câu nào có chữ "events" bị che thừa.

## 3. Khái niệm Go mới

**Slice dùng chung mảng.** `snapshot.Sources` và một slice cắt từ nó trỏ vào **cùng** vùng nhớ. `slices.DeleteFunc` sửa tại chỗ:

```go
all := []string{"bastion", "web-01"}
kept := slices.DeleteFunc(all, isHidden)   // kept = ["web-01"], nhưng all giờ là ["web-01", ""]
```

`Array.filter` của TypeScript luôn trả mảng mới; Go thì không. Vì vậy `Read` viết `slices.DeleteFunc(slices.Clone(snapshot.Sources), …)`.

**Đổi kiểu giữa hai struct giống hệt nhau.**

```go
in[i] = monitor.Source(w)     // w là source.Watched: cùng tên trường, cùng kiểu, cùng thứ tự
```

Go cho đổi thẳng, không chép từng trường. Hai gói vẫn không import nhau; `app` import cả hai. Thêm một trường vào một bên thì dòng này **không biên dịch**, tức không quên được. TypeScript không cần đổi vì so kiểu theo hình dạng, và cũng vì thế mà thiếu trường thì không ai báo.

**Con trỏ `nil` bọc trong interface không bằng `nil`.** Bẫy này lọt thật trong lúc làm ticket:

```go
var desk *api.HealthDesk                  // nil
cfg := web.Config{Health: desk}           // Health là interface
cfg.Health == nil                         // false
```

Một giá trị interface là cặp (kiểu, giá trị), chỉ bằng `nil` khi cả hai đều trống. Ở đây kiểu là `*HealthDesk`, giá trị là `nil`. Phép kiểm `cfg.Health == nil` của gói `web` vì thế cho qua, và trang chỉ hỏng khi có người mở `/health`. TypeScript không có chuyện này: `undefined` gán vào đâu vẫn là `undefined`. Nên `api.New` tự kiểm **hàm dựng kho** (`c.Health != nil`) và không khởi động khi thiếu (`TestService_WebNeedsStores`).

**Trường nhúng và trường cùng nghĩa.** `HealthView` nhúng `HealthSnapshot`, nên `view.Issues` là `view.HealthSnapshot.Issues`. Người không được xem luật thì `view.Rules = nil`, và trang đọc `view.RuleHealth`, kiểu của `api`, vì gói `web` không được import `detect` (depguard chặn).

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Trang tự ping ClickHouse và Kafka lúc mở | Kho treo thì trang treo theo; `api` phải giữ thêm kết nối và quyền Kafka. Trang cần nhất lúc hệ hỏng. |
| Giữ số trong bộ nhớ của `api` | Sau bộ cân bằng tải, hai bản trả hai số. Khởi động lại là mất. |
| Trang đọc `/metrics` | Số của một tiến trình, không phải của cả bản cài; không có chữ "cũ từ lúc nào". |
| Che theo danh sách loại sự cố | Loại mới quên thêm vào là lộ tên nguồn. |
| Gọi mục chưa có số là "ổn" | Đúng lúc `jobs` chết thì trang xanh hết. |
| `GET /v1/health` | Máy giám sát ngoài đã có `/metrics` và kênh gửi sự cố. Thêm đường là thêm một chỗ phải che. |

## 5. Thử phá

Mỗi phép sửa đúng một chỗ, chạy lại test, rồi trả tệp về như cũ. Đã chạy thật:

| Sửa | Test đỏ |
|---|---|
| `api`: không che tên nguồn trong sự cố | `TestWeb_Health_Scope` |
| `api`: không lọc bảng nguồn theo phạm vi | `TestWeb_Health_Scope` |
| `api`: sự cố im của nguồn khác vẫn hiện | `TestWeb_Health_Scope` |
| `api`: bỏ tin của luật về kho | `TestWeb_Health_StoreDown` |
| `api`: lượt hỏi hỏng vẫn coi là sống | `TestWeb_Health_StoreDown` |
| `api`: việc canh đã dừng vẫn tin danh sách | `TestWeb_Health_Empty`, `TestWeb_Health_WatchStopped` |
| `api`: viewer thấy từng luật | `TestWeb_Health_Scope` |
| `web`: kiểu `lab` không báo mất máy | `TestWeb_Health_Profile` |
| `web`: hàng đợi không đo được ghi 0% | `TestWeb_Health_Full` |
| `app`: lấy giờ khớp mới nhất thay vì cũ nhất | `TestHealthReader_AsAPIRole` |
| `app`: tính cả topic đã bỏ | `TestHealthReader_AsAPIRole` |
| `app`: nguồn đã cho nghỉ vẫn có ngưỡng im | `TestHealthReader_AsAPIRole` |
| migration: thiếu quyền đọc `reconcile_state` | `TestHealthReader_AsAPIRole`, `TestRoles_APIOnlyTriages_T05` |
| `api`: có trang mà thiếu kho vẫn khởi động | `TestService_WebNeedsStores` |

## 6. Tự kiểm

1. ClickHouse chết được 30 giây, chưa luật nào chạy lại. Trang ghi gì về kho?
2. Vì sao giờ "đã khớp mọi thứ chốt trước" lấy giờ **cũ nhất** trong các partition?
3. `jobs` chết hẳn từ đêm qua. Sáng nay mở `/health` thấy gì?

<details>
<summary>Đáp án</summary>

1. Vẫn "đang trả lời, lượt hỏi cuối lúc …": chưa ai hỏi lại. Vì vậy câu đó kèm giờ. Tối đa một nhịp luật (khoảng một phút) hay một nhịp đo đĩa thì đổi.
2. Câu "mọi log chốt trước giờ T đã ở trong kho" chỉ đúng khi **mọi** partition đã tới T. Lấy giờ mới nhất là nói về partition nhanh nhất và giấu partition đang kẹt.
3. Trang vẫn lên. Danh sách sự cố ghi "CHƯA BIẾT gì từ …: việc canh sự cố đã dừng"; mỗi bảng ghi "số cũ, của lúc …"; bảng việc nền tô "quá lâu chưa chạy xong lượt nào".

</details>
