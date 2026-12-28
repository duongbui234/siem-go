# Bài 56: protojson hiểu sai traceId mà không báo, và băm trên dạng đã xếp lại

## 1. Ticket này làm gì

OpenTelemetry Collector gửi log thẳng vào siem-go: `POST /v1/logs`, protobuf hay JSON, token `Bearer`, gzip được. Cửa này dùng chung lõi của ticket 54; phần riêng là giải thân, dựng bản ghi từ `LogRecord`, và trả lời theo đặc tả OTLP. Nguồn vẫn chỉ từ token.

```bash
curl https://…:8444/v1/logs -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"xin chào"}}]}]}]}'
# {}

# Trên Kafka thật (cần make lab-up): cắt đường tới Kafka giữa lô, đếm đủ mọi bản ghi đã được 200.
go test -count=1 -tags integration -run TestOTLP_200OnlyAfterDurable_INV01 ./internal/ingest/
```

Collector cấu hình bằng exporter `otlphttp`, `endpoint: https://…:8444`, header `Authorization`. Nhớ đặt `send_batch_max_size` ở bộ xử lý `batch`: thân quá 4 MiB sau giải nén là 413, và Collector **bỏ** lô 413 chứ không gửi lại.

## 2. Đi theo một đầu vào

Thân JSON (một bản ghi):

```json
{"resourceLogs":[{
  "resource":{"attributes":[{"key":"host.name","value":{"stringValue":"bastion"}}]},
  "scopeLogs":[{"logRecords":[
    {"body":{"stringValue":"Failed password for root"},
     "traceId":"5b8efff798038103d269b633813fc60c"}]}]}]}
```

`decodeOTLP` (tệp `otlpdecode.go`):

```go
values, err = countJSON(body)      // 8 đối tượng {…}; không cấp phát gì, ngoặc trong chuỗi không tính
values *= 2                        // 16: bản giải trung gian cộng cấu trúc protobuf
transient = int64(values) * valueBytes // 16 × 96 = 1.536 byte
hold.Grow(transient)               // giữ chỗ TRƯỚC khi giải (ADR-0029)
req, err = decodeOTLPJSON(body)    // ra *collogspb.ExportLogsServiceRequest, như đường protobuf
```

`logRecord` (tệp `otlpjson.go`) đổi mã vết bằng hex:

```go
out.TraceId, err = hex.DecodeString(in.TraceID) // 32 ký tự → 16 byte 5b 8e … 0c
```

`buildOTLP` (tệp `otlprecords.go`), một vòng cho bản ghi này:

```go
resource, _ := enc.Marshal(rl.GetResource())   // protobuf tất định của resource
resourceSum := sha256.Sum256(resource)         // tính MỘT lần cho mọi bản ghi của resource
scopeSum := sha256.Sum256(scope)               // scope vắng: băm của chuỗi rỗng
id, _ := enc.MarshalAppend(prefix, rec)        // 32 + 32 + 46 byte = 110
it := envelope.Item{Line: 0, Payload: otlpPayload(rec), ID: id} // payload = "Failed password for root"
attrs := otlpAttributes(rec, raw, &it, shared) // trace_id = 5b8e…c60c, resource.host.name = bastion
retained += attrs.cost() + payload + id        // 161 + 24 + 110 = 295
hold.Grow(retained)
hold.Shrink(transient)                         // cấu trúc protobuf sắp thành rác: trả 1.536
```

`event_id` là `ids.HTTPEventID(bản cài, nguồn, mã lô, 0, id)`. Gửi cùng bản ghi này bằng protobuf thì `resource`, `scope` và bản ghi viết lại ra đúng các byte đó, nên cùng `event_id`: kho không đếm hai lần.

Trả lời: `200` với thân `{}` (JSON) hay rỗng (protobuf). Không đặt `partial_success`: siem-go nhận cả lô hoặc không nhận gì.

## 3. Khái niệm Go mới

### `protojson` không phải là OTLP/JSON

`protojson` là cách đổi protobuf sang JSON của Google: trường `bytes` là **base64**. OTLP/JSON làm khác ở đúng hai trường: `traceId` và `spanId` là **hex**. Ký tự hex đều nằm trong bảng chữ base64, nên `protojson` đọc được mà không báo lỗi:

```go
var r logspb.LogRecord
err := protojson.Unmarshal([]byte(`{"traceId":"5b8efff798038103d269b633813fc60c"}`), &r)
// err = nil
// r.TraceId = 24 byte e5bf1e7df7fbf7cd37f35d37776ebd6fadf7f35ddf73ad1c   ← rác, không phải 16 byte
```

Chạy thử ngày 29/12/2026 với `go.opentelemetry.io/proto/slim/otlp` 1.12.0. Không lỗi, không cảnh báo; chỉ là mã vết trong kho không khớp với mã vết ở hệ tracing, và bạn chỉ biết khi đi tìm mà không thấy. Vì vậy siem-go tự giải: struct `json*` hứng JSON, rồi đổi sang struct protobuf.

So với TypeScript: giống việc `Buffer.from(hex, 'base64')` trả ra byte mà không ném lỗi.

### `UnmarshalJSON` trên kiểu riêng

OTLP/JSON cho số 64 bit viết là số hay chuỗi (vì `JSON.parse` của JavaScript làm tròn số lớn). Go cho một kiểu tự quyết cách đọc mình:

```go
type jsonUint64 uint64

func (v *jsonUint64) UnmarshalJSON(b []byte) error {
	s, ok, err := numberText(b) // `"179…"` → 179…; 179… giữ nguyên; null → bỏ qua
	if !ok { return err }
	n, err := strconv.ParseUint(s, 10, 64)
	*v = jsonUint64(n)
	return err
}
```

`encoding/json` thấy kiểu có phương thức `UnmarshalJSON` thì gọi nó. Trong NestJS, việc này là `@Transform()` của `class-transformer`; ở Go nó gắn vào kiểu, không vào trường.

### Đọc protobuf mà không giải: `protowire` và lược đồ

Một `KeyValue` rỗng tốn 2 byte trên dây (`32 00`) nhưng gần 100 byte khi giải thành struct. 4 MiB toàn thứ đó thành 2 triệu struct. Trần thân không chặn được, nên `countProtobuf` đi qua byte mà không cấp phát gì:

```go
num, typ, n := protowire.ConsumeTag(b)      // số trường và kiểu dây
field := md.Fields().ByNumber(num)          // lược đồ lúc chạy (protoreflect): trường này là message?
inner, n := protowire.ConsumeBytes(b)       // phải thì lấy đoạn con, đếm, đệ quy vào
```

Protobuf trên dây không tự nói đoạn byte nào là message, đoạn nào là chuỗi; phải hỏi lược đồ (`md`). Đếm quá 1.000.000 giá trị, quá 10.000 bản ghi hay quá 100 tầng `AnyValue` thì dừng, **trước** `proto.Unmarshal`.

### Băm trên dạng đã xếp lại

Cùng một message protobuf có nhiều cách viết thành byte hợp lệ (thứ tự trường, map), và đặc tả không hứa byte nào. Băm thẳng byte nhận được thì JSON và protobuf ra hai mã. Nên siem-go giải ra struct rồi viết lại bằng `proto.MarshalOptions{Deterministic: true}`. `DiscardUnknown: true` lúc giải để trường lạ (chỉ protobuf mang được) không làm hai cách mã hoá lệch nhau.

"Tất định" chỉ đúng trong một bản binary: nâng thư viện có thể đổi byte, và một lô gửi lại đúng lúc nâng cấp thành trùng. Chấp nhận, vì nó hiếm và không mất gì.

### Chi phí nhân lên theo số bản ghi

`resource` viết một lần trên dây nhưng gắn vào **mọi** bản ghi. Một resource 1 MiB với 500 scope thành 500 lần viết lại nếu viết ở vòng trong: đo được **2.734 MiB** cấp phát cho một thân 2 MiB. Viết chữ một lần cho mỗi resource, cắt sẵn tới trần 64 KiB, thì còn dưới 250 MiB. Luật chung: thứ gì dùng chung cho N bản ghi thì làm một lần ngoài vòng, và chặn cỡ **trước** khi vào vòng.

## 4. Vì sao không làm cách khác

**Dùng gRPC (OTLP/gRPC) thay vì HTTP.** Kéo theo cả một stack mới vào binary cho cùng dữ liệu; Collector nói HTTP sẵn. Bản `slim` của kiểu OTLP không kéo gRPC, và `TestOTLP_NoGRPCInBinary` giữ điều đó.

**Sửa `traceId` rồi vẫn dùng `protojson`** (đọc JSON, đổi hex sang base64, đưa lại cho `protojson`). Phải giải và viết lại cả thân, và phải biết mọi chỗ có `traceId`. Bộ giải riêng thẳng hơn.

**Bỏ bản ghi có mã vết sai.** Mã vết là chi tiết phụ; dòng log mới là thứ cần giữ. Giữ, giữ cả chữ đã gửi, gắn `parse_error` (INV-04).

**Trả 429 khi nguồn gửi quá nhanh.** Đặc tả cho phép cả 429 lẫn 503, Collector gửi lại cả hai. Chọn 503 để mọi cửa sau ticket 54 nói cùng một câu: phía siem-go chưa nhận được, giữ lại.

## 5. Thử phá

Đã thử, mỗi lần một chỗ, rồi trả lại:

1. Đọc `traceId` bằng base64 như `protojson`. `TestOTLP_JSONEqualsProtobuf` và `TestOTLP_BadIDs_INV04` đỏ.
2. Bỏ bước đếm trước khi giải. `TestOTLP_ValueBomb_T23` đỏ (không còn 413), hai ca trong `TestOTLP_ResponseCodes` đỏ: 101 tầng và quá trần giá trị đều được 200.
3. Bỏ `resource` khỏi phần băm. `TestOTLP_JSONEqualsProtobuf` đỏ: `đổi resource mà event_id không đổi`.
4. Trả 429 cho nguồn quá nhanh. `TestOTLP_OursIs503_Nano4` đỏ.
5. Viết lại `resource` cho từng scope. `TestOTLP_SharedValuesRenderedOnce_T23` đỏ: `cấp phát 2867 MiB cho một thân 2 MiB, muốn dưới 250`.

Một lỗi có thật nữa, tìm ra khi đối chiếu với bên gửi thật: bản đầu trả 408 khi thân tới quá chậm. Đặc tả OTLP nói 408 được gửi lại, nhưng exporter `otlphttp` của Collector chỉ gửi lại 429, 502, 503, 504, nên mạng nghẽn là mất lô. Giờ là 503, và `TestIngest_SlowBody_T22` giữ điều đó. Bài học: đặc tả nói bên gửi **nên** làm gì; muốn biết họ **làm** gì thì phải đọc mã của họ.

Lỗi số 5 là lỗi có thật trong bản đầu của tôi, tìm ra khi đọc lại mã, không phải khi test: mọi test đúng-sai đều xanh, chỉ tốn gấp nghìn lần công. Test giờ đo số byte cấp phát.

`FuzzOTLPJSON` chạy 90 giây (656 nghìn lần), `FuzzOTLPProtobuf` 120 giây (2,4 triệu lần), không hỏng. Đo tốc độ trên máy đang bận, lô 1.000 bản ghi: khoảng 140 nghìn bản ghi mỗi giây bằng protobuf, 108 nghìn bằng JSON; NFR-24 đòi đỉnh 3.000.

## 6. Tự kiểm

1. Vì sao `protojson` đọc `traceId` hex mà không báo lỗi?
2. Vì sao phải đếm giá trị trước `proto.Unmarshal`, khi thân đã bị chặn ở 4 MiB?
3. Cùng một lô gửi bằng JSON rồi bằng protobuf, cùng `Idempotency-Key`: kho đếm mấy lần?
4. Vì sao thuộc tính của `resource` được viết thành chữ ngoài vòng lặp theo scope?

<details>
<summary>Đáp án</summary>

1. Mọi ký tự hex đều là ký tự base64 hợp lệ, và 32 ký tự chia hết cho 4.
2. Một giá trị rỗng tốn 2 byte trên dây mà gần 100 byte trong bộ nhớ.
3. Một: `event_id` băm trên bản đã viết lại, không trên byte nhận được.
4. Nó dùng chung cho mọi scope và bản ghi của resource; viết lại mỗi lần thì công việc nhân với số scope.

</details>
