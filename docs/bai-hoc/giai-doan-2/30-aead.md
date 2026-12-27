# Bài 30. Khoá một bí mật vào đúng chỗ của nó

## 1. Ticket này làm gì

Kênh gửi thông báo cần bí mật: mật khẩu hộp thư, token của bot Telegram, địa chỉ webhook Slack. Chúng phải nằm trong PostgreSQL để mọi bản `jobs` dùng được, mà PostgreSQL thì được sao lưu ra ngoài, và có người đọc được nó mà không nên đọc được bí mật.

Ticket thêm khoá của bản cài, `SIEM_INSTALL_KEY`, và gói `secretbox` dùng khoá đó để cất bí mật. Khoá chỉ nằm trên máy và trên phiếu khôi phục, mục 6.

## 2. Đi theo một đầu vào

Đầu vào: kênh `7f3a…`, đích `ban@vi-du.vn`, mật khẩu `mat-khau`.

```go
k.Seal([]byte("mat-khau"), "7f3a…", "ban@vi-du.vn")
```

```text
01                      cách mã hoá, để sau này đổi được
9c 41 e0 7b             dấu của khoá: 4 byte đầu của SHA-256(khoá)
<12 byte ngẫu nhiên>    nonce, do NewGCMWithRandomNonce tự sinh
<8 byte>                "mat-khau" đã mã hoá
<16 byte>               thẻ xác thực, tính trên cả phần trên lẫn hai chuỗi "7f3a…", "ban@vi-du.vn"
```

Kẻ sửa được bảng đổi đích thành `ke-xau@vi-du.vn` và chờ siem-go gửi mật khẩu tới máy chủ của hắn:

```go
k.Open(sealed, "7f3a…", "ke-xau@vi-du.vn") // thẻ không khớp → ErrTampered, không ra byte nào
```

## 3. Khái niệm Go mới

**AEAD: mã hoá kèm xác thực.** `cipher.AEAD` có hai phương thức, và `Open` hoặc trả đúng thứ đã khoá, hoặc trả lỗi; không có chuyện "giải ra rác". Tham số cuối là **dữ liệu đi kèm**: không được mã hoá, không nằm trong kết quả, nhưng sai một byte là không mở được. Đó là chỗ để buộc bí mật vào kênh và đích.

**Nonce không bao giờ được lặp.** Hai hộp cùng khoá cùng nonce thì XOR hai bản mã ra XOR hai bản gốc, và khoá xác thực cũng lộ. `cipher.NewGCMWithRandomNonce` (từ Go 1.24) tự sinh nonce và đặt nó ở đầu kết quả, nên không còn chỗ để quên.

**Nối chuỗi trần là một lỗi bảo mật.** `("kenh-1", "ban@…")` và `("kenh-1b", "an@…")` nối lại ra cùng một chuỗi. Mỗi phần phải có độ dài đứng trước:

```go
out = binary.BigEndian.AppendUint64(out, uint64(len(s)))
out = append(out, s...)
```

**Kiểu tự che mình.** `Key` có `String` và `GoString` trả `[redacted]`. `fmt` gọi hai phương thức đó thay vì in ruột của struct, nên `log.Info("…", "k", key)` lỡ tay cũng không lộ gì. TypeScript không có cách tương đương cho `console.log` một object.

## 4. Vì sao không làm cách khác

- **Để bí mật trong tệp cấu hình.** Mỗi kênh là một lần sửa tệp trên mọi máy và khởi động lại. Mật khẩu hộp thư ở tệp thì cũng không ai gõ `siemctl notify add` được.
- **`install.key_file`, một đường dẫn,** như LLD viết lúc đầu. Mọi bí mật khác của bản cài đã đi từ `secrets.env` thành tệp trong `/run/secrets`; khoá này đi cùng đường, không phải thêm cơ chế.
- **Để PostgreSQL mã hoá** bằng `pgcrypto`. Khoá phải đi qua câu SQL, tức là nằm trong log của PostgreSQL.
- **Không giữ dấu của khoá.** Dựng lại máy mà gõ nhầm khoá thì mọi thứ vẫn chạy, cho tới lần đầu cần gửi thông báo. `siemctl migrate up` so dấu ngay lúc cài, và không bao giờ thay dấu cũ.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ dữ liệu đi kèm | `TestSeal_BoundToItsPlace`: đổi đích mà vẫn mở ra mật khẩu |
| Nối trần các chuỗi | Cùng bài, ca "cùng chữ, chia khác chỗ" |
| Bỏ dấu của khoá | `TestOpen_WrongKey`: gõ nhầm khoá mà lỗi nói "đã bị sửa" |
| Khoá mới được đè dấu cũ | `TestMigrate_InstallKey` |
| Phiếu cũ vẫn coi là đủ | `TestKitNotice`: phiếu thiếu khoá bản cài mà không ai nhắc |

## 6. Tự kiểm

1. Ai chép được cả PostgreSQL thì biết được gì về các kênh?
   <details><summary>Đáp</summary>Tên kênh, loại, và đích. Không biết mật khẩu hay token nào: khoá không nằm trong đó.</details>
2. Bốn byte dấu của khoá có giúp kẻ tấn công dò khoá không?
   <details><summary>Đáp</summary>Không. Khoá là 256 bit ngẫu nhiên; biết 32 bit của băm chỉ loại được các khoá sai mà hắn đã phải thử từng cái.</details>
3. Vì sao <code>missing-secrets.sh</code> (trước đây là <code>install-key.sh</code>) không có cách nào để đổi khoá?
   <details><summary>Đáp</summary>Đổi khoá là phải mở và khoá lại mọi bí mật đang có, bằng cả hai khoá. Chưa có lệnh đó, nên một script đổi được khoá chỉ có thể làm hỏng.</details>
