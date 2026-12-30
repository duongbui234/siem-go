# Bài 29: Bảng tra, và cách tìm dải địa chỉ hẹp nhất

## 1. Ticket này làm gì

Người vận hành có những danh sách mà log không tự nói được: máy nào quan trọng, tài khoản nào là quản trị, địa chỉ nào được miễn. Ticket này cho nạp chúng từ tệp CSV:

```bash
siemctl lookup load dia_chi_mien mien.csv      # bảng đi kèm
siemctl lookup load ip_xau ds.csv -kind ip     # bảng của bạn
siemctl lookup list
```

Mỗi lần nạp là một **bản** mới trong PostgreSQL, cả bảng nén thành một cột `bytea`, không bao giờ sửa tại chỗ. Gói mới `internal/lookup` đọc tệp, đưa khoá về một dạng, và tra. Chưa câu truy vấn nào dùng bảng: đó là ticket 30.

## 2. Đi theo một đầu vào

Tệp `mien.csv`:

```text
dia_chi,ghi_chu
10.1.2.3,máy lạ
10.0.0.0/8,mạng trong
10.1.0.0/16,phòng kế toán
```

```go
table, _ := lookup.ReadCSV(file, "dia_chi_mien", lookup.KindIP)
// normalizeKey: "10.1.2.3" giữ nguyên (một máy, không viết /32), hai dải giữ nguyên
// xếp theo chữ của khoá, rồi ghép thành MỘT chuỗi:
//   "dia_chi\tghi_chu\n10.0.0.0/8\tmạng trong\n10.1.0.0/16\tphòng kế toán\n10.1.2.3\tmáy lạ\n"
// table.rows = vị trí đầu của ba dòng trong chuỗi đó
```

Ba dải lồng nhau. Câu hỏi "địa chỉ `10.1.9.9` thuộc dòng nào" phải trả dòng của dải **hẹp nhất** chứa nó (`/16`, không phải `/8`). `buildRanges` trải ba dải thành các đoạn rời nhau, giữ một ngăn xếp những dải còn đang mở:

```go
for _, s := range spans {          // xếp theo điểm đầu: /8, /16, máy 10.1.2.3
    closeBefore(&s.start)          // không dải nào đã hết, không làm gì
    r.begin(s.start, s.owner)      // mở đoạn: 10.0.0.0→1, rồi 10.1.0.0→2, rồi 10.1.2.3→3
    open = append(open, s)         // ngăn xếp: [/8] → [/8 /16] → [/8 /16 máy]
}
closeBefore(nil)                   // đóng từ hẹp ra rộng:
// máy hết  → begin(10.1.2.4, 2)   trả lại cho /16
// /16 hết  → begin(10.2.0.0, 1)   trả lại cho /8
// /8 hết   → begin(11.0.0.0, 0)   khoảng trống
```

Kết quả (`owners` là số dòng cộng 1; 0 là không ai):

| starts | 10.0.0.0 | 10.1.0.0 | 10.1.2.3 | 10.1.2.4 | 10.2.0.0 | 11.0.0.0 |
|---|---|---|---|---|---|---|
| owners | 1 | 2 | 3 | 2 | 1 | 0 |

Tra một địa chỉ bây giờ chỉ là tìm nhị phân "điểm đầu lớn nhất không quá địa chỉ này":

```go
table.Find("10.1.9.9")    // đoạn mở ở 10.1.2.4 → 2 → dòng "phòng kế toán"
table.Find("10.1.2.3")    // đoạn mở ở 10.1.2.3 → 3 → dòng "máy lạ"
table.Find("192.0.2.1")   // đoạn mở ở 11.0.0.0 → 0 → không khớp
table.Find("::")          // "::" là địa chỉ thiếu trong kho: trả không khớp ngay, không tra
```

Cách này đúng nhờ một tính chất của CIDR: hai dải **không bao giờ chồng nhau một phần**. Hoặc rời nhau, hoặc dải này nằm trọn trong dải kia. Vì vậy ngăn xếp là đủ.

IPv4 và IPv6 đi cùng một đường: mọi địa chỉ đổi thành số 128 bit (`u128`), IPv4 nằm ở dạng bọc `::ffff:a.b.c.d`. Cũng vì vậy mà tệp ghi `::/0` bị từ chối: trong không gian đó nó chứa mọi địa chỉ IPv4.

Với bảng khoá chữ (tên miền, băm, tài khoản) thì không cần gì thêm: các dòng đã xếp theo khoá, `Find` tìm nhị phân ngay trên chuỗi.

## 3. Khái niệm Go mới

- **`netip.Addr` là một giá trị, không phải con trỏ.** So bằng `==`, làm khoá map được, không cấp bộ nhớ. `net.IP` cũ là `[]byte` nên không so được bằng `==`. Ở TypeScript bạn phải đổi địa chỉ ra chuỗi để so; ở đây kiểu đã làm việc đó, kèm `Is4In6()`, `Unmap()`, `Masked()`.
- **Method expression.** `slices.BinarySearchFunc(r.starts, a, u128.compare)` đưa vào "phương thức `compare`" như một hàm thường: `u128.compare` có kiểu `func(a, b u128) int`, người nhận thành tham số đầu. Không phải viết hàm bọc `func(x, y u128) int { return x.compare(y) }`.
- **Struct so được bằng `==`.** `u128{hi, lo}` gồm hai `uint64`, nên `r.starts[n-1] == start` hợp lệ. Struct chứa slice hay map thì không so được.
- **Dịch bit quá cỡ cho 0.** `math.MaxUint64 >> 64` là 0 trong Go (C và JavaScript thì khác: JS lấy số bit chia dư 32). Nhờ vậy dải `/64` và `/128` không cần nhánh riêng.
- **`encoding/csv`** đọc từng dòng, đặt `FieldsPerRecord` theo dòng đầu, nên dòng thiếu ô tự báo lỗi kèm số dòng; `FieldPos(0)` cho số dòng trong tệp của bản ghi vừa đọc.
- **Một chuỗi và các vị trí**, thay vì `[][]string`. Chuỗi con trong Go không chép dữ liệu: `body[at:end]` trỏ vào chính `body`. Một triệu dòng cắt sẵn thành slice là vài triệu con trỏ để bộ dọn rác đi theo; một chuỗi và một mảng `uint32` thì gần như không có gì.

## 4. Vì sao không làm cách khác

- **Cây tiền tố** (kế hoạch ước 91 MB, 50 ns). Đã chọn đoạn trải phẳng: đo được 67 MB cho một triệu địa chỉ, 389 ns mỗi lần tra, mã ngắn hơn và đối chiếu được với cách thử mọi dải. Chậm hơn, nhưng khớp một sự kiện tốn cỡ hàng chục µs, nên 0,4 µs không đáng kể. Đây là đổi ý so với kế hoạch, ghi ở LLD 12 mục 3.10.2.
- **Một `map` cho mỗi độ dài dải:** phải thử lần lượt tới 128 độ dài.
- **Che bit thừa hộ người dùng** (`10.0.0.1/8` thành `10.0.0.0/8`): một dòng gõ nhầm thành miễn cả một mạng lớn. Từ chối và nói cách viết đúng.
- **Thoát tab và xuống dòng trong ô:** thêm một lớp mã hoá mà danh sách bảo mật không cần. Ô có ký tự điều khiển bị từ chối.
- **Mỗi dòng của bảng là một dòng PostgreSQL:** nạp một triệu dòng là một triệu INSERT, và "bản đang dùng" không còn là một thứ có băm.
- **Cho `api` nạp bảng:** `api` bị chiếm sẽ thêm được địa chỉ của kẻ tấn công vào danh sách miễn. Hôm nay chỉ `siemctl` ghi.

## 5. Thử làm hỏng

Đã thử ngày 30/12/2026, mỗi lần sửa một chỗ trong `ranges.go` rồi trả lại:

| Sửa | Bài đỏ |
|---|---|
| Cùng điểm đầu thì xếp dải hẹp trước dải rộng | `TestFind_AgainstBruteForce`: `Find(10.0.3.200) = 10.0.3.192/26, want 10.0.3.192/27` |
| Không đóng dải đã hết trước khi mở dải mới | `TestFind_IP`: `Find("10.2.0.0") = mep, want rong` |
| Không đóng các dải còn mở ở cuối | `TestFind_AgainstBruteForce`: một địa chỉ trả dải hẹp đã hết |
| Tìm nhị phân không lùi một đoạn | `TestFind_IP`: `Find("10.1.2.2") = mot, want giua` |

Fuzz cũng tìm ra hai chỗ sai thật trong lần viết đầu. Đầu vào `a\n/` làm bài fuzz đỏ (lỗi của bài: cắt khoá ở `/` cả với bảng chữ). Sửa nó thì lộ ra bài đang né bảng tên miền: khoá `evil..` được cất thành `evil.` và không bao giờ khớp lại được. Giờ `evil..`, `.evil.com` và `*.evil.com` bị từ chối ngay lúc nạp.

Bạn thử: nạp một tệp có hai dòng `10.0.0.1` và `10.0.0.1/32`, đọc lời báo; rồi nạp một tệp chỉ có dòng tên cột.

## 6. Tự kiểm

<details><summary>Vì sao hai dải CIDR không chồng nhau một phần được?</summary>

Một dải là "mọi địa chỉ có cùng n bit đầu". Hai dải độ dài n ≤ m: hoặc n bit đầu giống nhau (dải m nằm trọn trong dải n), hoặc khác (không địa chỉ nào chung).
</details>

<details><summary>Một triệu dải cho nhiều nhất bao nhiêu đoạn? Vì sao?</summary>

2n + 1. Mỗi dải thêm tối đa hai điểm cắt: điểm đầu của nó và điểm liền sau điểm cuối.
</details>

<details><summary>Vì sao <code>sha256</code> tính trên bản chưa nén?</summary>

Để hai nơi có cùng nội dung có cùng băm, dù thư viện gzip đổi cách nén. Băm cũng là thứ nói "nạp lại đúng tệp này thì không có gì đổi".
</details>

<details><summary>Vì sao tệp rỗng cần <code>-allow-empty</code>?</summary>

Nạp nhầm một tệp rỗng đè lên danh sách đang dùng thì phòng thủ mất mà không có lỗi nào. Một cờ bắt người nạp nói ra ý định.
</details>

<details><summary>Lệnh nạp thứ hai chạy cùng lúc với lệnh thứ nhất thì sao?</summary>

Câu đầu tiên của giao dịch là `UPDATE siem.config_versions`, nên nó khoá dòng đó. Lệnh thứ hai chờ, rồi đọc thấy bản của lệnh thứ nhất và lấy số bản kế.
</details>
