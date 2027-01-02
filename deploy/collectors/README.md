# Mẫu cấu hình bốn collector

Chép một tệp vào collector đang dùng là gửi log vào siem-go được. Mẫu nào cũng đệm trên đĩa, gửi lại tới khi siem-go nhận, và đọc token từ tệp riêng. Trang nguồn của siem-go hiện đúng những tệp này. `make collectors-test` chạy chúng với collector thật ([LLD 10](../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.12).

| Tệp | Đã thử với | Đọc | Gửi tới |
|---|---|---|---|
| [`rsyslog.conf`](rsyslog.conf) | rsyslog 8.2610.0 có module `omhttp` | tệp log | `/ingest` |
| [`vector.yaml`](vector.yaml) | Vector 0.64.0 | tệp log | `/ingest` |
| [`fluent-bit.yaml`](fluent-bit.yaml) | Fluent Bit 5.2.2 | tệp log | `/v1/logs` |
| [`otelcol.yaml`](otelcol.yaml) | OpenTelemetry Collector contrib 0.167.0 | tệp log | `/v1/logs` |

Image đã thử, có digest, ghi ở đầu mỗi tệp. Phiên bản khác chưa thử. Bốn bản đều chạy từ image chính thức, chưa thử gói cài của bản phân phối nào.

## Cài

1. Tạo nguồn và token: `siemctl source create web-01 -parser linux-auth`, rồi `siemctl token create web-01`. Parser theo tệp gửi đi: `linux-auth` cho `auth.log` (các tệp mẫu đọc tệp này), `nginx` hay `apache` cho access log; một nguồn một parser.
2. Trên máy gửi, đặt `ca.crt` (CA đã ký cho cửa nhận) và token vào `/etc/siem-go/`. Tệp token quyền 0600, thuộc tài khoản chạy collector.

   | Collector | Tệp token | Nội dung |
   |---|---|---|
   | Vector, Fluent Bit, OTel Collector | `/etc/siem-go/token` | chỉ token |
   | rsyslog | `/etc/siem-go/rsyslog.env` | `SIEM_GO_AUTHORIZATION=Bearer <token>` |

3. Chép tệp mẫu, sửa `MAY-SIEM-GO`, cổng nếu khác 8444, và đường dẫn tệp log. Đầu mỗi tệp nói sửa ở đâu.
4. Chạy:
   - rsyslog: chép thành `/etc/rsyslog.d/50-siem-go.conf`; thêm `EnvironmentFile=/etc/siem-go/rsyslog.env` vào `[Service]` bằng `systemctl edit rsyslog`; rồi `systemctl restart rsyslog`.
   - Vector: `vector --config vector.yaml`.
   - Fluent Bit: `fluent-bit -c fluent-bit.yaml`.
   - OTel: `otelcol-contrib --config=otelcol.yaml` (cần bản contrib).

Thư mục giữ bộ đệm và chỗ đọc dở (`/var/spool/rsyslog`, `/var/lib/vector`, `/var/lib/fluent-bit`, `/var/lib/otelcol`) phải ghi được và còn sau khi khởi động lại.

## Đổi token

Thứ tự này đã thử với cả bốn, không mất dòng nào:

1. `siemctl token create <nguồn>`: cấp token mới, token cũ vẫn dùng được.
2. Đợi 10 giây (bản chụp nguồn đọc lại mỗi 5 giây).
3. Ghi token mới vào tệp ở máy gửi.
4. Cho collector dùng nó:

   | Collector | Việc phải làm |
   |---|---|
   | OTel Collector | không gì cả, tự đọc lại tệp |
   | Vector | `systemctl kill -s HUP vector`, hay khởi động lại; không tự đọc lại |
   | Fluent Bit | khởi động lại; không đọc lại dù `env` có `refresh_interval` |
   | rsyslog | `systemctl restart rsyslog`; HUP không đủ |

5. Thấy log vào (trang nguồn, "Log cuối vào kho") rồi mới `siemctl token revoke <mã cũ>`.

Làm ngược (thu hồi trước) thì Fluent Bit và OTel Collector gặp 401 và **bỏ** lô đang gửi. Vector và rsyslog gửi lại tới khi token đúng.

## Proxy đứng trước

Proxy phải cho thân yêu cầu ít nhất **4 MiB** (nginx: `client_max_body_size 4m;`, mặc định của nginx là 1 MiB). Trần nhỏ hơn thì proxy trả 413, và cả bốn coi 413 là hỏng hẳn: mất lô. Chưa thử qua proxy thật.

## Khi nào mất dòng

| Tình huống | rsyslog | Vector | Fluent Bit | OTel Collector |
|---|---|---|---|---|
| siem-go hay Kafka dừng, trả 503 | giữ, gửi lại | giữ, gửi lại | giữ, gửi lại | giữ, gửi lại |
| 429 (nguồn gửi quá hạn mức) | giữ, gửi lại | giữ, gửi lại | giữ, gửi lại | giữ, gửi lại |
| 401, 403 (token sai) | giữ, gửi lại | giữ, gửi lại | **bỏ lô**, giữ bản ở `rejected/` | **bỏ lô** |
| 413 (lô quá lớn) | lô vào `errorfile` | **bỏ lô** | **bỏ lô**, giữ bản ở `rejected/` | **bỏ lô** |
| Khởi động lại lúc đang bị 503 | **vài dòng sang `errorfile`**, không tự gửi lại | giữ | giữ | giữ |
| `kill -9` khi đang bị 503 | giữ (xem mục rsyslog dưới) | giữ | giữ | giữ |
| Mất điện, treo cả máy | **mất được** phần hệ điều hành chưa ghi xuống đĩa | mất tới nửa giây dòng cuối | chưa thử | chưa thử |
| Bộ đệm đĩa đầy | ngừng đọc tệp (2 GB) | ngừng đọc tệp (1 GiB) | **bỏ phần cũ nhất** (2 GB, theo tài liệu của Fluent Bit) | ngừng đọc tệp; không có trần theo byte |

Hàng 429 đọc từ mã nguồn của bốn bên gửi ngày 02/01/2027, **chưa thử bằng bên gửi thật**; hạn mức mặc định là 2 MB mỗi giây cho mỗi nguồn, nâng bằng `siemctl source limit`. Ba hàng 503, 401, 413 đo ngày 29/12/2026 (401, 403, 413 bằng máy chủ giả, [LLD 10](../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.0; `errorfile` khi gặp 413 của rsyslog chưa thử). Hai hàng khởi động lại và `kill -9`: ba cột phải cũng từ mục 3.0, cột rsyslog đo lại với mẫu như trong repo (SIGTERM sáu lượt, mỗi lượt 20.000 dòng, còn 2 tới 3 dòng không tới; `kill -9` mất 0). Hàng mất điện và hàng bộ đệm đầy chưa thử. Collector ngừng đọc tệp lâu mà log bị xoay vòng và xoá thì phần chưa đọc mất.

**Gửi HEC bằng Fluent Bit (đầu ra `splunk`) thì cần bản 3.2 trở lên:** 3.0 và 3.1 coi mọi mã 4xx là hỏng hẳn, nên gặp 429 là bỏ lô. Mẫu ở đây gửi OTLP (đầu ra `opentelemetry`) nên không dính.

### rsyslog: vì sao mẫu đặt `maxSubmitAtOnce="1"` và tắt `fsync`

Đo ngày 29/12/2026 trên máy thử (20 nhân, dòng 150 byte, máy chủ giả cùng máy):

| `maxSubmitAtOnce` ở `input()` | `queue.syncQueueFiles` | Dòng mỗi giây | `kill -9` giữa lúc đang đọc | Mất điện (chưa thử) |
|---|---|---|---|---|
| **1** | **off** (mẫu) | khoảng 9.000 | mất 0 tới 3 | mất được phần chưa ghi xuống đĩa |
| 1024 (mặc định) | off | khoảng 34.000 | mất khoảng 1.000 | như trên |
| 1 | on | khoảng 280 | mất 0 tới 2 | giữ phần đã vào hàng |
| 1024 (mặc định) | on | 140 tới 650 | mất khoảng 1.000 | giữ phần đã vào hàng |

- Với mặc định, imfile gom tới 1.024 dòng trong RAM và ghi chỗ đang đọc trước khi đẩy chúng vào hàng trên đĩa. Giết đúng lúc thì mất lô đó, kể cả khi siem-go đang nhận bình thường, và không lỗi nào hiện ra.
- Đặt 1 vẫn **không đưa được số mất về 0**: hàng đợi trên đĩa của rsyslog không chịu được bị giết giữa lúc ghi. Trên máy thử mọi lượt với mẫu mất 0, nhưng máy CI (GitHub) ngày 29/12/2026 mất 3 trên 100.500; rsyslog tự báo `lost 1 messages from diskqueue (invalid .qi file)`, còn siem-go không thấy gì. Cần không mất dòng nào khi bên gửi bị giết thì đừng dựa vào rsyslog (`TD-70`).
- `fsync` từng dòng làm rsyslog chậm hơn mười lần trở lên. Nguồn ghi nhanh hơn thế sẽ tụt lại mãi, rồi mất dòng khi tệp log xoay. Máy ghi dưới vài trăm dòng mỗi giây và sợ mất điện hơn thì đổi `syncQueueFiles` thành `"on"`.

## Dòng dài và byte lạ

| Dòng | rsyslog | Vector | Fluent Bit | OTel Collector |
|---|---|---|---|---|
| Dài quá 256 KiB (trần một bản ghi của siem-go) | siem-go giữ 256 KiB đầu | tới 1 MiB thì như rsyslog; dài hơn **bị bỏ** | tới 1 MiB thì như rsyslog; dài hơn **bị bỏ** | cắt thành nhiều dòng 32 KiB, không mất chữ |
| Một dòng 5 MB | còn 256 KiB đầu | bị bỏ | bị bỏ | thành 161 dòng |
| Byte không phải UTF-8 | giữ nguyên | giữ nguyên | mỗi byte hỏng thành `?` | mỗi byte hỏng thành ký tự thay thế `U+FFFD` |

Dòng khác không mất trong cả ba trường hợp.

**Đừng bỏ bộ lọc `lua` của Fluent Bit và đừng tăng số của OTel Collector mà không tính lại.** Cửa OTLP trả 400 cho chuỗi không phải UTF-8 (đúng đặc tả), và collector bỏ cả lô: trong bài thử, 13 dòng như vậy làm mất cả 500 dòng.

## Dòng trùng

siem-go nhận ít nhất một lần. Không collector nào trong bốn đặt được `Idempotency-Key`, nên khi câu trả lời lạc và bên gửi gửi lại, dòng vào kho hai lần. Fluent Bit gửi lại cả chunk (nhiều lô) khi một lô hỏng, nên trùng nhiều hơn hẳn ba bên kia.

## Windows (chưa thử trên máy thật)

[`fluent-bit-windows.yaml`](fluent-bit-windows.yaml) đọc kênh `Security`, Sysmon (nếu máy có cài), hai kênh PowerShell và `System`, rồi gửi XML của từng sự kiện tới parser `windows`. **Log PowerShell có thể chứa mật khẩu** trong nội dung script; siem-go chỉ che được những dạng quen. Nó **không** nằm trong trang nguồn vì chưa chạy trên Windows: ngày 30/12/2026 mới thử phần đầu ra với Fluent Bit 5.2.2 trên Linux và một đầu vào giả. Cách cài ghi ở đầu tệp.

```sh
siemctl source create may-ke-toan -parser windows
siemctl token create may-ke-toan
```

## Đã đo

Lượt ngày 29/12/2026 trên máy này (20 nhân), mẫu như trong repo, `-race`, Kafka bị cắt 5 phút; mọi dòng tới kho sau 2 phút 7 giây kể từ lúc bật lại:

| Collector | Dòng ghi | Mất | Trùng | Dòng 5 MB để lại trong kho (kể cả bản gửi trùng) |
|---|---|---|---|---|
| rsyslog 8.2610.0 | 6.500 | 0 | 0 | 4 dòng 256 KiB |
| Vector 0.64.0 | 6.500 | 0 | 120 | không (bị bỏ) |
| Fluent Bit 5.2.2 | 106.500 | 0 | 14.069 | không (bị bỏ) |
| OTel Collector contrib 0.167.0 | 6.500 | 0 | 0 | 407 mảnh 32 KiB |

Cùng lượt, rsyslog bị `kill -9` giữa lúc đọc 100.000 dòng rồi chạy lại: ghi 100.500, mất 0, trùng 558.

Số trùng đổi nhiều giữa các lượt: hai lượt 5 phút trước đó trên máy này được 0, 280, 41.900, 261 và 0, 200, 20.840, 0.

Chưa thử: mạng thật, proxy, chạy nhiều giờ, mất điện (kể cả hàng đĩa của rsyslog có nạp lại được không), `kill -9` giữa lúc đang đọc với ba collector ngoài rsyslog, đĩa đầy, chứng chỉ do CA công khai ký, syslog và HEC đi qua collector.
