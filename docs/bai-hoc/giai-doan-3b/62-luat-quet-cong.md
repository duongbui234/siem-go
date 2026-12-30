# Bài 62: Luật quét cổng

## 1. Ticket này làm gì

Đợt `port-scan` của `loggen` đã được parser `cef` đọc từ ticket 39, nhưng không luật nào xét kết nối mạng nên không cảnh báo nào ra. Ticket này thêm [`quet-cong`](../../../content/rules/quet-cong.yaml): một địa chỉ mở kết nối tới từ 20 cổng khác nhau của cùng một máy trong 5 phút thì ghi nhận. Không có mã sản phẩm mới, chỉ một tệp YAML, một dòng đáp án và một bài thử ngưỡng.

```bash
make rules-check
# quet-cong                          20/20     0/20     0         6802
```

## 2. Đi theo một đầu vào

Đợt `port-scan` với hạt giống 0 có 33 dòng. Dòng đầu:

```text
CEF:0|SiemGo|vFW|1.0|200|traffic denied|3|rt=1798621200058 src=171.244.253.88 spt=45772 dst=10.0.0.9 dpt=11211 proto=TCP act=deny
```

Parser `cef` cho ra `class_uid=4001`, `src_endpoint.ip=171.244.253.88`, `dst_endpoint.ip=10.0.0.9`, `dst_endpoint.port=11211`. Câu của luật:

```text
class_uid=4001 src_endpoint.ip=* dst_endpoint.ip=* dst_endpoint.port=*
  # giữ 33/33 dòng: đều lớp 4001 và đủ ba trường. Một dòng ICMP không có dpt bị loại ở đây
| stats dc(dst_endpoint.port) as cong by src_endpoint.ip, dst_endpoint.ip
  # một nhóm (171.244.253.88, 10.0.0.9); dc đếm số cổng KHÁC NHAU: cong = 33
| where cong >= 20
  # 33 >= 20 → giữ nhóm ⇒ một lần khớp, thực thể (171.244.253.88, 10.0.0.9)
```

Luật chạy mỗi phút trên cửa sổ 5 phút, bước 1 phút (`window: 5m`, `step: 1m`), nên một đợt rơi vào năm cửa sổ gối nhau. Năm lần khớp cùng thực thể được gộp thành một cảnh báo ở PostgreSQL ([bài 34](34-dap-an-cua-loggen.md) nói vì sao phải có bài `jobs` thật cho việc này).

Đáp án của đợt đọc máy đích từ chính dòng log, ở `portScanAnswer` ([`scenario.go`](../../../internal/loggen/scenario.go)):

```go
_, rest, _ := strings.Cut(recs[0].Message, " dst=") // rest = "10.0.0.9 dpt=11211 proto=TCP act=deny"
target, _, _ := strings.Cut(rest, " ")              // target = "10.0.0.9"
return []Detection{{Rule: "quet-cong", Entity: []string{recs[0].SrcIP, target}}}
// [{quet-cong [171.244.253.88 10.0.0.9]}]
```

### Ranh giới của luật

Mẫu `match`, `no_match` trong tệp luật chỉ thử **bộ lọc**: mỗi mẫu là một dòng, không dòng đơn lẻ nào nói được "đủ 20 cổng chưa" (TD-93). Ranh giới nằm ở `TestScenarios_PortScanThreshold` ([`scenarios_test.go`](../../../internal/rulesample/scenarios_test.go)):

| Ca | Kêu? | Điều kiện bị bỏ |
|---|---|---|
| 20 cổng khác nhau | Có | |
| 20 cổng bắt đầu trước mốc 5 phút 10 giây | Có | |
| 19 cổng | Không | ngưỡng |
| 100 kết nối tới cổng 443 | Không | cổng phải **khác nhau** |
| 10 cổng máy này, 10 cổng máy kia | Không | cùng một đích |
| 10 cổng từ địa chỉ này, 10 từ địa chỉ kia | Không | cùng một nguồn |
| 20 cổng, mỗi phút một cổng | Không | cùng một cửa sổ (đây là chỗ luật **mù**) |

## 3. Khái niệm Go: bài con song song dùng chung một thứ chỉ đọc

```go
p := newReplay(t, shippedRules(t)) // dựng MỘT lần: đọc 32 tệp luật, xếp bộ khớp
for _, tt := range tests {
	t.Run(tt.name, func(t *testing.T) {
		t.Parallel()                       // bảy bài con chạy cùng lúc, mỗi bài một goroutine
		var next uint64                    // bộ đếm mã sự kiện của riêng bài con: 20 dòng ⇒ 1 … 20
		got := p.alerts(t, parseRecords(t, blocked(tt.from, tt.gap, tt.conns), &next))
		// p chỉ được đọc; dòng (rows) và got là của riêng bài con
	})
}
```

Dùng chung `p` được vì sau khi dựng không ai ghi vào nó: `match.Set.Match` ghi rõ trong comment là an toàn khi nhiều goroutine gọi, **mỗi goroutine một dòng**. Dùng chung `*query.Row` thì không được: nó nhớ tạm `unmapped` đã giải, tức là có ghi.

`next` thì ngược lại: nó bị tăng ở mỗi dòng, nên khai **trong** bài con. Khai ở ngoài vòng lặp là data race, và `go test -race` báo đỏ.

Trong TypeScript không gặp chuyện này vì `it.concurrent` vẫn chạy trên một luồng: hai bài chỉ xen nhau ở chỗ `await`. Goroutine thì chạy thật sự cùng lúc trên nhiều nhân.

`cmpopts.EquateEmpty()` làm slice `nil` và slice rỗng bằng nhau: ca "không kêu" khai `want` là `nil`, còn `slices.Sorted` của một map rỗng cũng trả `nil` hôm nay, nhưng bài không nên đỏ vì khác biệt đó.

## 4. Vì sao không làm cách khác

- **Đếm số kết nối bị chặn (`count() >= 20`):** một máy khách bị chặn khi thử lại cổng 443 hai mươi lần sẽ thành "quét cổng". `dc(dst_endpoint.port)` chỉ tăng khi có cổng mới.
- **Chỉ đọc kết nối bị chặn (`act=deny`):** quét một máy mở nhiều cổng thì phần trúng là phần được cho qua. Và Sysmon mã 3 hay Suricata flow không có khái niệm "bị chặn".
- **Luật tức thời:** một dòng không đủ để kết luận; phải nhớ các cổng đã thấy, tức là phải gom. Luật tức thời của siem-go không giữ trạng thái.
- **Cửa sổ không gối (`step: 5m`):** đợt quét bắt đầu lúc 09:04:50 bị cắt làm hai nửa 10 cổng, nửa nào cũng dưới ngưỡng.

## 5. Thử phá

Đã chạy cả ba, rồi trả tệp luật về như cũ.

1. Đổi `cong >= 20` thành `>= 19`: ca `19 cổng` đỏ.
2. Đổi `dc(dst_endpoint.port)` thành `count()`: ca `100 kết nối tới một cổng` đỏ.
3. Đổi `step: 1m` thành `step: 5m`: ca `đợt vắt qua mốc năm phút` đỏ.

Lệnh: `go test -run 'TestScenarios_PortScanThreshold' ./internal/rulesample/`.

## 6. Tự kiểm

1. Máy quét đi qua 1.000 máy, mỗi máy đúng cổng 22. Luật này có kêu không?
2. Sao `entity` gồm cả địa chỉ đích?
3. Tường lửa ghi cả gói trả lời bị chặn của một web server, nguồn là server, đích là máy khách. Khi nào luật kêu nhầm, và ai phải biết chuyện đó?

<details>
<summary>Đáp án</summary>

1. Không: mỗi nhóm (nguồn, đích) có một cổng. Đó là quét ngang, cần luật gom theo nguồn và đếm `dc(dst_endpoint.ip)`.
2. Để hai máy bị quét là hai cảnh báo, người trực thấy ngay máy nào. Đổi lại, một địa chỉ quét 50 máy ra 50 cảnh báo.
3. Khi một máy khách mở hơn 20 kết nối trong 5 phút và các gói trả lời đến muộn: cổng đích là cổng tạm, khác nhau từng kết nối. Người trực đọc được ở câu `ignore_when` trên trang cảnh báo.

</details>
