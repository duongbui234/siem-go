# Bài 15. Xoá mã an toàn: đồ thị import, `unused` và `reserved` của protobuf

## 1. Ticket này làm gì

Chữ tenant biến khỏi mã: xoá gói `internal/tenant`, công thức định danh cũ, các trường protobuf và phần khai tenant của `loggen`. Người đọc mã không còn phải hiểu một khái niệm sản phẩm không dùng nữa. `loggen` giờ sinh một luồng duy nhất, muốn nhiều nguồn thì chạy nhiều bản, mỗi bản một chứng chỉ.

Kiểm chỉ còn các dòng giữ chỗ:

```bash
grep -rniI tenant internal cmd api migrations deploy scripts Makefile .golangci.yml .github \
  | grep -vE '^deploy/lab/certs|\.pb\.go:'
```

```text
api/proto/siem/dlq/v1/dlq.proto:16:  reserved "tenant_id";
api/proto/siem/ingest/v1/ingest.proto:37:  reserved "tenant_id", "ingest_attempt_id", "tenant_hint";
api/proto/siem/ingest/v1/ingest.proto:61:  reserved "tenant_id";
api/proto/siem/alert/v1/alert.proto:36:  reserved "tenant_id";
api/proto/siem/event/v1/event.proto:18:  reserved "tenant_id", "ingest_attempt_id", "cold_at", "ioc_labels";
```

## 2. Đi theo một đầu vào

Đầu vào ở đây là một quyết định: "xoá gói `tenant`". Câu hỏi đầu tiên là còn ai `import` nó. Chạy trên commit trước ticket này:

```bash
go list -tags integration -f '{{$p := .ImportPath}}{{range .Imports}}{{$p}} -> {{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{$p}} (xtest) -> {{.}}{{"\n"}}{{end}}' ./... \
  | grep -- '-> .*internal/tenant'
```

```text
internal/ids -> internal/tenant                      # legacy.go, công thức cũ
internal/ids (xtest) -> internal/tenant/tenanttest   # legacy_test.go
internal/tenant (xtest) -> internal/tenant           # test của chính nó
internal/tenant/tenanttest -> internal/tenant        # trợ giúp test của chính nó
```

(đã rút tiền tố module). Chỉ một gói bên ngoài còn dùng: `internal/ids`, và chỉ qua `legacy.go`. Vậy thứ tự xoá là:

1. `internal/ids/legacy.go` và test của nó. Ai còn gọi `LegacyAlertID` thì trình biên dịch báo ngay.
2. `internal/tenant`, giờ không còn ai import.
3. Các dòng `internal/tenant` trong `.golangci.yml`. Linter không kêu khi một gói được phép mà không tồn tại, nên bước này phải tự nhớ, hoặc `grep`.

Bước 1 làm lộ một chỗ sót: `hash_internal_test.go` gọi `sum16`, hàm nằm trong `legacy.go`. `go build ./...` vẫn xanh vì nó không biên dịch tệp `_test.go`; `make lint` thì đỏ:

```text
internal/ids/hash_internal_test.go:22:22: undefined: sum16 (typecheck)
```

Còn dữ liệu đã nằm trên dây thì sao? Giả sử một `RawRecord` cũ có `tenant_id = "acme"` (trường 3) và `source_id = "web-01"` (trường 4), được mã mới đọc:

```go
err := proto.Unmarshal(b, &r)        // b = 1a 04 61 63 6d 65  22 06 77 65 62 2d 30 31
                                     //     └ trường 3 "acme" ┘ └ trường 4 "web-01"  ┘
// err = nil                         // số trường lạ không phải lỗi
// r.GetSourceId() = "web-01"
// r.ProtoReflect().GetUnknown() = 1a 04 61 63 6d 65   // trường 3 được giữ nguyên, không ai đọc
out, _ := proto.Marshal(&r)          // out = 22 06 … 31  1a 04 61 63 6d 65: trường lạ đi ra lại ở cuối
```

Trên dây chỉ có **số** trường, không có tên. Vì vậy số 3 không bao giờ được cấp cho trường khác: bên đọc mới sẽ hiểu `"acme"` cũ là giá trị của trường mới. `reserved` là cách ghi điều đó vào hợp đồng để trình biên dịch giữ hộ.

## 3. Khái niệm Go mới

### Đồ thị import và vì sao Go cấm vòng

Mỗi gói Go biên dịch riêng và khai rõ nó import gì, nên đồ thị phụ thuộc là thứ hỏi được bằng `go list`. Go cấm import vòng, khác TypeScript, nơi hai tệp import lẫn nhau vẫn chạy (và đôi khi ra `undefined` lúc khởi động). Nhờ không có vòng, "gói này không còn ai import" là đủ để xoá nó.

`go list` phân biệt ba danh sách: `.Imports` (mã sản phẩm), `.TestImports` (test cùng gói), `.XTestImports` (test ở gói `x_test`). Quên hai danh sách sau, hay quên `-tags integration`, là xoá xong mới thấy test vỡ.

### Trình biên dịch và `unused` bắt được gì

| Thứ thừa | Ai bắt |
|---|---|
| `import` hay biến cục bộ không dùng | trình biên dịch, là lỗi: `"strings" imported and not used` |
| hàm, kiểu **không xuất** không ai gọi | `unused` trong golangci-lint |
| hàm, kiểu **xuất** không ai gọi | không ai: có thể một module khác gọi nó |

Đã thử: thêm `func leftoverHelper()` và `func LeftoverExported()` vào `internal/loggen`, `make lint` chỉ kêu một:

```text
internal/loggen/source.go:109:6: func leftoverHelper is unused (unused)
```

Đó là lý do `LegacyAlertID` nằm yên tới ticket này: không công cụ nào trong `make check` kêu. Với hàm xuất phải tự tìm người gọi.

### `reserved` trong protobuf

```protobuf
message RawRecord {
  reserved 3, 7, 15;
  reserved "tenant_id", "ingest_attempt_id", "tenant_hint";
  // …
}
```

Số giữ chỗ để bảo vệ dạng nhị phân. Tên giữ chỗ để bảo vệ dạng JSON (ở đó trường được gọi bằng tên). `buf breaking` mức `WIRE_JSON` bắt buộc cả hai khi xoá trường.

So với TypeScript: kiểu trong TS biến mất lúc chạy, nên đổi nghĩa một trường JSON không ai chặn. Ở đây `.proto` là hợp đồng được kiểm ở CI.

## 4. Vì sao không làm cách khác

**Giữ trường cũ, ghi `[deprecated = true]`.** An toàn cho dữ liệu cũ, nhưng người đọc vẫn gặp `tenant_id` trong mọi message và mã sinh ra. Bản cài chưa phát hành, lab dựng lại từ đầu, nên không có dữ liệu cũ cần đọc.

**Xoá trường mà không `reserved`.** Biên dịch được ngay, và vài tháng sau có người cấp số 3 cho trường mới.

**Giữ `loggen` nhiều luồng, đổi tên "tenant" thành "site".** Giữ được cờ để mô phỏng nhiều khách, nhưng cả lần chạy chỉ có một chứng chỉ, nên cửa nhận coi tất cả là một nguồn. Tên đẹp hơn cho một thứ không đúng.

Cái mất: không còn một lệnh sinh log của nhiều "máy khách" với tên máy khác tiền tố. Kiểm nhiều nguồn thì chạy nhiều `loggen`.

## 5. Thử phá

Làm xong mỗi thử nghiệm thì trả tệp về.

1. **Cấp lại số đã giữ.** Thêm `string org = 3;` vào `RawRecord` trong `api/proto/siem/ingest/v1/ingest.proto`, rồi `make proto`:

   ```text
   api/proto/siem/ingest/v1/ingest.proto:42:16:use of reserved field number `3`
   ```

2. **Dùng lại tên đã giữ với số mới.** Thêm `string tenant_id = 30;`:

   ```text
   api/proto/siem/ingest/v1/ingest.proto:42:10:use of reserved message field name
   ```

3. **Để lại một hàm thừa.** Thêm hai hàm như ở mục 3 rồi `make lint`: chỉ hàm không xuất bị bắt.

## 6. Tự kiểm

1. Vì sao `go build ./...` xanh mà vẫn chưa chắc xoá đúng?
2. Số trường và tên trường bảo vệ hai dạng mã hoá nào?
3. Một hàm xuất không ai gọi thì làm sao phát hiện?
4. Mã mới đọc bản ghi còn trường đã xoá thì lỗi, mất, hay giữ?

<details><summary>Đáp án</summary>

1. Nó không biên dịch tệp `_test.go`, và bỏ qua tệp có build tag như `integration`. Cần `make lint`, `go test`, `go test -tags integration`.
2. Số cho dạng nhị phân, tên cho dạng JSON.
3. `grep` tên hàm, hoặc hỏi đồ thị import xem gói chứa nó còn ai dùng. `unused` không kêu với hàm xuất trong gói thư viện.
4. Giữ: nó thành trường lạ, không lỗi, và đi ra lại khi mã hoá.

</details>
