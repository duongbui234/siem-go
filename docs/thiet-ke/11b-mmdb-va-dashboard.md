# LLD 11b. Bộ đọc MMDB và trang dashboard (đợt A)

**Trạng thái:** Đang viết theo từng khối, theo uỷ quyền ngày 27/12/2026. Mục 1 (bộ đọc MMDB, ticket 14) đủ tiêu chí.

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, mục 3B.3 và 3B.8. **Spec:** [.scratch/giai-doan-3b/spec.md](../../.scratch/giai-doan-3b/spec.md).

Đây là phần thứ hai của [LLD 11](11-noi-dung-va-cai-dat.md), tách ra tệp riêng vì không chạm phần parser.

## Tiêu chí đủ thiết kế (mục 1)

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1.1)
- [x] 2. Phương án đã loại (mục 1.8)
- [x] 3. Hợp đồng đã chạy thử: định dạng tệp là của đặc tả, đã đọc thử bằng tệp DB-IP thật (mục 1.3)
- [x] 4. Trình tự có nhánh lỗi (mục 1.4)
- [x] 5. Danh tính lấy từ đâu: không có. Bộ đọc nhận byte và địa chỉ, không biết nguồn hay người
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 1.5)
- [x] 7. Metric và log: không thêm; gói không ghi log
- [x] 8. Kế hoạch test (mục 1.6)
- [x] 9. Chuyển đổi từ mã hiện có: gói mới, không đổi gì
- [x] 10. Việc còn mở không chặn mã (mục 1.9)

## 1. Bộ đọc MMDB (ticket 14)

### 1.1 Phạm vi

**Mục tiêu:** `internal/enrich/mmdb` đọc tệp MMDB bản 24, 28 và 32 bit, tra một địa chỉ và lấy vài trường của bản ghi, mà một tệp hỏng hay cố ý xoắn không làm panic, treo hay ngốn RAM (T-09). Đây là phần dưới của INV-15: tệp hỏng thì mở lỗi, người gọi giữ tệp cũ.

**Không làm ở đây:** ghi trường vào sự kiện (ticket 15), tải và thay tệp khi đang chạy (ticket 16). Không kiểm cả tệp (mọi nút, mọi bản ghi) lúc mở.

### 1.2 Giao diện

```go
r, err := mmdb.Open("dbip-city-lite-2026-12.mmdb") // đọc cả tệp vào RAM, tối đa 512 MiB
r.Metadata()                                        // loại, ip_version, record_size, node_count, ngày dựng
rec, found, err := r.Lookup(netip.MustParseAddr("8.8.8.8"))
country, ok, err := rec.String("country", "iso_code") // đi tới đúng một giá trị, không giải mã phần còn lại
lat, ok, err := rec.Float("location", "latitude")
asn, ok, err := rec.Uint("autonomous_system_number")
all, err := rec.Decode()                              // cả bản ghi: map[string]any, []any, …
rec.Offset()                                          // vị trí bản ghi, dùng làm khoá bộ nhớ đệm (ticket 15)
```

`Reader` bất biến sau khi mở, nhiều goroutine dùng chung; đổi tệp là đổi cả con trỏ `*Reader` (ticket 16). Mọi chuỗi và byte trả ra đều được **chép**, để một chuỗi nằm trong sự kiện không giữ cả 120 MB của tệp cũ sau khi đổi.

### 1.3 Tệp, đã đọc thử

```text
[ cây tìm: node_count nút, mỗi nút hai bản ghi record_size bit ]
[ 16 byte 0 ]
[ phần dữ liệu ]
[ "\xab\xcd\xefMaxMind.com" ][ metadata: một map ]     ← dấu cuối cùng trong 128 KiB cuối
```

Đọc DB-IP Lite tháng 12/2026 ngày 30/12/2026: thành phố 125.263.009 byte, 14.026.094 nút, 28 bit; nhà mạng 9.732.632 byte, 1.174.225 nút, 24 bit. Cả hai `ip_version` 6, địa chỉ IPv4 nằm ở `::/96`.

### 1.4 Tra một địa chỉ

```text
Lookup(::ffff:8.8.8.8)
  Unmap                  → 8.8.8.8 (địa chỉ IPv4 viết dạng IPv6 tra như IPv4)
  nút bắt đầu            → ipv4Start: đi sẵn 96 lần bản ghi trái từ gốc lúc mở
  32 bit, mỗi bit một nút: bit 0 lấy bản ghi trái, bit 1 lấy bản ghi phải
    giá trị < node_count  → nút kế
    giá trị = node_count  → không có trong cơ sở dữ liệu
    giá trị > node_count  → vị trí dữ liệu = giá trị − node_count − 16
```

| Nhánh | Kết quả |
|---|---|
| Địa chỉ không hợp lệ (`netip.Addr{}`) | Lỗi |
| IPv6 thật trong tệp `ip_version` 4 | Không tìm thấy, không lỗi |
| Hết bit mà vẫn ở một nút | `ErrCorrupt` |
| Vị trí dữ liệu ngoài phần dữ liệu, kể cả 15 giá trị ngay sau `node_count` | `ErrCorrupt` |
| Khoá không có, hay đường đi qua thứ không phải map | `ok=false`, không lỗi |
| Giá trị cuối sai kiểu với hàm gọi | Lỗi |
| Chuỗi không phải UTF-8 | Lỗi: protobuf từ chối chuỗi như vậy, nên chặn ở đây |

Mở tệp kiểm: có dấu metadata; metadata giải mã được, không lặp khoá; `binary_format_major_version` là 2; `record_size` là 24, 28 hay 32; `ip_version` là 4 hay 6; cây cộng 16 byte nằm trước dấu metadata; 16 byte đó toàn 0. Metadata nằm cuối, nên **tệp bị cắt ở bất kỳ đâu đều mở lỗi**: đó là thứ ticket 16 dựa vào.

### 1.5 Trần

Đặc tả MMDB nhắc con trỏ lồng nhau có thể nở rất to, nên mỗi lần gọi (mở tệp, `Decode`, hay một lần lấy trường, gồm cả đường đi tới nó) có chung một bộ trần:

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Cỡ tệp | 512 MiB | `Open` lỗi, không đọc |
| Metadata | 128 KiB (dấu phải nằm trong đoạn này) | Lỗi mở |
| Độ sâu (map, mảng, con trỏ lồng nhau) | 512 | `ErrCorrupt` |
| Số giá trị giải mã hay nhảy qua | 65.536 | `ErrCorrupt` |
| Tổng số chỗ cấp trước cho mọi map và mảng | 65.536 | `ErrCorrupt` |
| Byte chữ và byte thô được chép | 2 MiB | `ErrCorrupt` |
| Con trỏ trỏ tới con trỏ | Không cho | `ErrCorrupt` |

Số giá trị và byte chép là số đặc tả gợi ý; bản ghi lớn nhất của DB-IP City chỉ vài trăm giá trị. Số phần tử khai trong map và mảng được kiểm với số byte còn lại, rồi trừ khỏi ngân sách chỗ cấp trước, **trước** khi cấp bộ nhớ. Phép kiểm đầu không đủ: giá trị chỉ bị trừ khi đọc tới, còn bộ nhớ cấp ngay theo lời khai. Đo ngày 30/12/2026 khi chưa có ngân sách: 400 map lồng nhau, mỗi map khai 60.000 phần tử, tệp 122 KB làm cấp 2.002 MiB. Độ sâu kiểm ở map và mảng là đủ, vì không được trỏ tới con trỏ nên mọi đường đệ quy đều đi qua chúng.

### 1.6 Test

| Kiểm | Tên |
|---|---|
| 30 địa chỉ, cả ba cỡ bản ghi, IPv4 và IPv6, so với kết quả do một bộ đọc khác ghi sẵn | `TestMMDB_Known` |
| Đọc hai bản ghi của một nút ở cả ba cỡ, gồm nửa byte giữa của bản 28 bit | `TestRecord_Layouts` |
| Con trỏ lồng nhau, vòng, con trỏ tới con trỏ, độ sâu đúng biên 512 | `TestMMDB_PointerDepth` |
| Trần số giá trị và byte, ở đúng biên | `TestMMDB_Limits` |
| Lời khai số phần tử lớn không kéo theo cấp phát lớn | `TestMMDB_DeclaredSizes`, `TestMMDB_Preallocation_T09` |
| Toàn bộ tệp hỏng của MaxMind: mỗi tệp đúng kết quả mong đợi | `TestMMDB_BadData` |
| Tệp cố ý nở to của MaxMind: dừng ở trần | `TestMMDB_Hostile` |
| Cắt tệp ở mọi vị trí: mở lỗi | `TestMMDB_Truncated` |
| Nhiều goroutine dùng chung | `TestReader_Concurrent` (`-race`) |
| Tệp bất kỳ không panic, không lặp vô hạn | `FuzzMMDB_T09` |

Tệp thử trong `testdata/maxmind/` lấy từ [MaxMind-DB](https://github.com/maxmind/MaxMind-DB) (Apache-2.0 hay MIT), kèm cả hai tệp giấy phép và ghi nguồn ở `testdata/maxmind/README.md`.

### 1.7 Đã đối chiếu

Ngày 30/12/2026, trên máy của ddevtk (i7-12700H, máy đang có việc khác):

- **Đối chiếu với một bộ đọc độc lập** (`maxminddb` 3.3.0 của Python, chỉ chạy ở máy này, không nằm trong repo): 200.000 địa chỉ IPv4 và IPv6 sinh ngẫu nhiên trên mỗi tệp DB-IP Lite tháng 12/2026. Nhà mạng tìm thấy 77.365, thành phố 186.150; không địa chỉ nào lệch.
- `BenchmarkLookup` (tra rồi lấy nước, tên thành phố, vĩ độ, kinh độ): 740 tới 810 ns trên tệp thành phố thật, 1,4 µs trên tệp thử của MaxMind; 224 B và 12 lần cấp phát. `Lookup` một mình không cấp phát.
- `FuzzMMDB_T09` chạy 120 giây rồi 90 giây, khoảng 8 triệu đầu vào, không lỗi.
- Cố ý làm hỏng mã ở 13 chỗ: 12 chỗ làm bài đỏ. Chỗ còn lại là phép kiểm độ sâu trong `follow`, hoá ra thừa nên đã bỏ.

### 1.8 Phương án đã loại

- **Thư viện có sẵn** (`oschwald/maxminddb-golang`): chín chắn hơn, nhưng ADR-0032 đã chốt tự viết. Không đọc mã của nó.
- **`mmap`:** tiết kiệm RAM giữa các tiến trình, nhưng tệp bị cắt khi đang đọc thì tiến trình nhận SIGBUS và chết. Cái mất: khoảng 130 MB mỗi `normalizer`, gấp đôi trong vài giây lúc đổi tệp.
- **Giải mã cả bản ghi mỗi lần tra:** đơn giản hơn, nhưng bản ghi thành phố của DB-IP mang tên quốc gia bằng mười ngôn ngữ, chỉ cần một.

### 1.9 Việc còn mở

- Số đo trên `Process` và bộ nhớ đệm theo `Offset` (phép thử 7) thuộc ticket 15.
- Kiểm "số dải giảm quá nửa" dùng `Metadata().NodeCount`, thuộc ticket 16.
