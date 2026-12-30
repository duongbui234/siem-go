# Bài 57: Một dòng, nhiều sự kiện

## 1. Ticket này làm gì

Thêm ba parser: `docker`, `kubernetes-audit`, `cloudtrail`. Cả ba chỉ là tệp YAML; bộ máy `split_array` đã có từ [bài 39](39-nam-bo-doc.md), đây là lần đầu parser đi kèm dùng nó. Thêm hai loại log đám mây vào bảng nguồn log của bộ dịch Sigma, nên 62 luật của SigmaHQ trước đây bị bỏ nay dịch được.

```console
$ go run ./cmd/siemctl parser test content/parsers/cloudtrail.yaml content/parsers/samples/cloudtrail.ndjson
parser cloudtrail 1.0.0
gate 1  pass  compiles
…
gate 6  pass  samples of the previous revision still give the same fields (no earlier revision with samples)
```

## 2. Đi theo một đầu vào

Một dòng mẫu của CloudTrail, hai bản ghi trong một mảng (rút gọn):

```json
{"Records":[
  {"eventName":"PutBucketPolicy","eventSource":"s3.amazonaws.com","sourceIPAddress":"cloudformation.amazonaws.com",
   "userIdentity":{"type":"AssumedRole", …}, …},
  {"eventName":"ListUsers","eventSource":"iam.amazonaws.com","sourceIPAddress":"2001:db8::7",
   "userIdentity":{"type":"IAMUser","userName":"bob", …}, …}]}
```

`content/parsers/cloudtrail.yaml` khai:

```yaml
read: [syslog, json]     # dòng không có header syslog thì bộ syslog nhường cả dòng cho json
split_array: Records     # → mỗi phần tử của Records là một sự kiện
```

`Program.splitLine` (`internal/normalize/decl/chain.go`) tách ra hai phần tử, rồi `splitOne` chạy các ca trên **từng** phần tử. Ca được xét từ trên xuống, ca đầu tiên đúng thì thắng:

```yaml
- name: console-hong-root   # eventName eq ConsoleLogin  → "PutBucketPolicy": không
# … ba ca console nữa: cũng không
- name: api-loi-ip          # errorCode exists           → cả hai phần tử: không có
- name: api-loi             # errorCode exists           → không
- name: api-ip              # sourceIPAddress khớp địa chỉ
                            #   phần tử 1: "cloudformation.amazonaws.com" → không
                            #   phần tử 2: "2001:db8::7"                  → CÓ
- name: api                 # eventName, eventSource exists
                            #   phần tử 1 → CÓ (phần tử 2 đã thắng ở trên, không tới đây)
```

Kết quả hai sự kiện:

```text
phần tử 1  ca "api"     class 6003  status 1   user.name (không có)   src_endpoint.ip (không có)
           unmapped.sourceIPAddress        = cloudformation.amazonaws.com
           unmapped.userIdentity.type      = AssumedRole
           unmapped.userIdentity.arn       = arn:aws:iam::111122223333:assumed-role/deploy/session
           unmapped.requestParameters.bucketName = example-logs
phần tử 2  ca "api-ip"  class 6003  status 1   user.name = bob        src_endpoint.ip = 2001:db8::7
```

Ba điều đáng để ý:

- **Địa chỉ không phải lúc nào cũng là địa chỉ.** AWS ghi tên dịch vụ vào `sourceIPAddress` khi chính AWS gọi. Đưa nó vào `src_endpoint.ip` thì sai; vì thế mỗi ca API có hai bản, chia theo regex địa chỉ, và bản nào cũng giữ nguyên chữ ở `unmapped.sourceIPAddress`.
- **Đối tượng lồng nhau bị trải phẳng.** `userIdentity.type` là một tên trường có dấu chấm, không phải đối tượng.
- **Phần tử 1 không có người.** Phiên mượn vai không có `userName`. Gán tên vai vào `user.name` là nói sai ai làm (TD-120).

Đo trên 14.198 bản ghi CloudTrail công khai: trung vị 1.118 byte, lớn nhất 4.502. Một dòng bị cắt ở 256 KiB, tức khoảng 230 bản ghi cỡ đó, nên trên dữ liệu này trần dòng chạm trước trần 1.000 phần tử.

## 3. Khái niệm Go mới

### Ghép hai danh sách bằng thứ tự gọi lại

`TestContent_DeclaredFields` (`content/declared_test.go`) cần biết **mỗi sự kiện** rơi vào ca nào. `TraceSplit` không trả tên ca; nó gọi hàm `visit` mỗi khi đi qua một nhánh. Test dùng closure gom tên ca lại:

```go
var hits []string
visit := func(branch string) {
	if name, ok := strings.CutPrefix(branch, "case "); ok && !strings.Contains(name, ": ") {
		hits = append(hits, strings.Trim(name, `"`)) // hits: [] → ["api"] → ["api" "api-ip"]
	}
}
// …
parts, ok := program.TraceSplit(t.Context(), in, nil, visit) // parts có 2 phần tử
if len(hits) != len(parts) {                                 // 2 == 2, không vào
	t.Fatalf(…)
}
```

Closure giống arrow function của TypeScript: nó nhìn thấy và **sửa** được biến `hits` bên ngoài. Cách ghép `hits[i]` với `parts[i]` chỉ đúng vì các phần tử được xử lý lần lượt trong một goroutine. Nếu mai này `splitLine` chạy song song thì thứ tự mất, nên test kiểm độ dài trước và nói rõ trong comment là nó dựa vào điều gì.

Trước ticket này test đó gọi `program.Trace` cho cả dòng, không tách. Không parser đi kèm nào dùng `split_array` nên không ai thấy thiếu; thêm `cloudtrail` là nó đỏ ngay.

### Đệ quy trên `map[string]any`

`encoding/json` giải một đối tượng không biết trước hình dạng thành `map[string]any`, giá trị là `string`, `float64`, `bool`, `[]any`, `map[string]any` hay `nil`. `leaves` (`internal/sigma/logsources_test.go`) đi hết cây bằng type switch ([bài 43](43-kieu-tong-cho-cay.md)):

```go
for key, value := range object {          // key = "userIdentity"
	switch v := value.(type) {
	case map[string]any:                   // đối tượng → vào sâu, tên nối bằng "."
		leaves(prefix+key+".", v, out)     // prefix "" → "userIdentity."
	case string, float64, bool:            // lá: out["userIdentity.type"] = "AssumedRole"
		out[prefix+key] = v
	}                                      // mảng và nil: không làm gì
}
```

Khác TypeScript: mọi số JSON thành `float64`, và thứ tự `range` trên map **đổi mỗi lần chạy**, nên khi test đỏ nhiều chỗ, thứ tự in lỗi không cố định.

### Một test cho "luật câm"

Luật Sigma viết `userIdentity.userName: alice`. Parser đã chuyển giá trị đó vào `user.name`, không để lại trong `unmapped`. Dịch thẳng thành `unmapped.userIdentity.userName="alice"` thì câu hợp lệ, chạy được, và **không bao giờ khớp gì**. Không lỗi nào báo. Đó là kiểu hỏng tệ nhất của một SIEM: người trực tin là có luật canh.

`TestLogsources_CloudFieldsSearchable` chặn nó bằng chính mẫu của parser: với mỗi trường của mỗi bản ghi, dịch một luật gọi trường đó, rồi đòi luật khớp đúng sự kiện ấy. Bộ dịch chỉ được thoát bằng cách **nói ra** là không tìm được (`unsearchable`). Test này đã bắt `eventTime` và `requestReceivedTimestamp` ngay lần chạy đầu: parser dùng chúng làm giờ sự kiện.

Nó chỉ thấy trường có trong mẫu. Trường lạ nằm trong mảng thì vẫn lọt (TD-121).

## 4. Vì sao không làm cách khác

- **Đọc cả `exec_create` lẫn `exec_start` của Docker thành Process Activity.** Docker ghi hai sự kiện cho một lần `docker exec`, nên mỗi lệnh đếm hai lần: luật ngưỡng "5 lệnh trong một phút" kêu ở lệnh thứ ba.
- **Danh sách đóng mọi tên trường CloudTrail trong `logsources.yaml`.** Không có luật câm, nhưng CloudTrail có hàng nghìn tên theo từng dịch vụ; luật dùng trường chưa ai liệt kê bị bỏ. Ở đây nhận mọi tên đúng dạng, và liệt kê chỗ biết chắc là câm.

## 5. Thử phá

1. Trong `source.passes` (`internal/sigma/logsources.go`), đổi `case s.XML:` thành `case true:` (mọi nguồn chỉ nhận tên không dấu chấm). `go test ./internal/sigma/ -run CloudFields` đỏ: `user.uid=u-0001: … unknown_field`.
2. Xoá dòng `userIdentity.userName: {to: [user.name]}` trong `logsources.yaml`. Cùng test đỏ: `a rule on userIdentity.userName=alice does not match its own event`.
3. Trong `readSample` (`content/declared_test.go`), thêm `&& parts == nil` vào điều kiện của `TraceSplit` để không bao giờ tách. `go test ./content/ -run DeclaredFields` đỏ: `ca api khai mà không mẫu nào có: […]`.

## 6. Tự kiểm

1. Một `EventList` của Kubernetes có `apiVersion` ở ngoài mảng `items`. Sự kiện con có thấy nó không?
2. Vì sao `api-ip` đứng trước `api`?
3. Một luật SigmaHQ viết `requestParameters|contains: 'Suspended'`. Bộ dịch làm gì, và vì sao?
4. Gửi nguyên tệp CloudTrail 3 MiB của S3 thành một dòng thì mất gì?

<details>
<summary>Đáp án</summary>

1. Có. Trường ngoài mảng được chép vào từng con (tối đa 4 KiB, vì một dòng nhiều phần tử sẽ nở ra theo tích).
2. Ca đầu tiên đúng thì thắng, và `api` không xét địa chỉ: đứng trước thì nó nuốt hết, `src_endpoint.ip` không bao giờ có.
3. Không dịch, lý do `unsearchable_field`. Parser tách đối tượng thành một trường mỗi khoá, nên không còn trường `requestParameters` để so.
4. `ingest` cắt ở 256 KiB, JSON đứt giữa chừng nên thành một Base Event, và phần sau chỗ cắt mất hẳn. Tách trước bằng `jq -c '.Records[]'`.

</details>
