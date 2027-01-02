# ADR-0068. Hạn mức tính bằng byte và có sẵn cho mọi nguồn; syslog được trọn số ở mỗi `ingest`; UDP có địa chỉ ảo riêng

- **Trạng thái:** Chấp nhận (ddevtk, 02/01/2027)
- **Ngày:** 02/01/2027
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung [ADR-0029](0029-can-bang-tai-va-san-sang.md); đổi hai dòng của nó (cách chia hạn mức, và nơi lấy số máy). Phần còn lại giữ nguyên

## Bối cảnh và vấn đề

ADR-0029 chốt: mỗi `ingest` giữ `hạn mức / số máy đang sống`, số máy lấy từ bản chụp; UDP được "chuyển gói giữ nguyên địa chỉ nguồn". Khi soát lại để làm [giai đoạn 3C](../ke-hoach/giai-doan-3c.md), có bốn chỗ chưa đủ hoặc sai:

- **Đơn vị và số mặc định** chưa có. Tường lửa bật nhầm mức debug gửi gấp 50 lần thì không gì chặn nó trước khi hàng đợi chung đầy.
- **Chia đều sai với syslog.** HTTP đi qua HAProxy được chia từng yêu cầu. Một kết nối syslog thì ở mãi một máy: tường lửa có hạn mức 3 MB/giây mở một kết nối sẽ chỉ được 1 MB/giây.
- **Số máy không hợp với bản chụp.** Nó đổi liên tục, và từ 3 còn 1 là chuyện thật, không phải bảng hỏng.
- **Không có cách chia UDP.** HAProxy bản cộng đồng không chia UDP thường. IPVS làm được nhưng phải nạp module nhân; ddevtk chọn không nạp.

## Yếu tố quyết định

- T-03: một nguồn ồn không làm nguồn khác nghẽn.
- INV-15: đường nhận log không phụ thuộc PostgreSQL.
- INV-10: chạm trần thì báo, không im lặng bỏ.
- Chặn oan một nguồn đúng luật tệ hơn cho một nguồn gửi dư.
- Địa chỉ nguồn của gói UDP là danh tính (yếu) của nó, nên không được mất.

## Phương án đã cân nhắc

Hạn mức của syslog:

1. Mỗi `ingest` áp trọn hạn mức.
2. Chia đều như HTTP; người khai tự nhân ba.
3. Ghi số kết nối của từng nguồn vào PostgreSQL rồi chia theo đó.

Đường của UDP:

1. Một địa chỉ ảo thứ hai chỉ cho UDP, nằm ở một `ingest` đang dùng được.
2. IPVS.
3. Vào thẳng một `ingest` cố định.

## Quyết định

Chọn **phương án 1** ở cả hai câu.

### Hạn mức

- Đơn vị là **byte mỗi giây, sau giải nén**. Web hiện thêm số sự kiện mỗi giây ước chừng.
- Mọi nguồn có sẵn **2 MB/giây**, kể cả nguồn đã khai trước khi có tính năng này. Đổi theo từng nguồn; có hiệu lực ở mọi `ingest` trong 10 giây.
- Lần đầu một nguồn chạm hạn mức thì mở sự cố nêu tên nguồn, không đợi ai đọc số đo.

| Cửa | Mỗi `ingest` cho nguồn | Vượt thì |
|---|---|---|
| HTTP (`/ingest`, HEC, OTLP) | `hạn mức / N` | 429 kèm `Retry-After`, chưa đọc thân |
| Syslog TCP, TLS | Trọn hạn mức | Ngừng đọc; người gửi tự chậm lại |
| Syslog UDP | Trọn hạn mức | Bỏ gói, đếm theo nguồn |

`N` là số `ingest` đang sống. HTTP và syslog của cùng một nguồn đếm riêng.

```text
nguồn "fw-1", hạn mức 3 MB/giây, ba ingest đang sống
  gửi HTTP, HAProxy rải đều       → mỗi máy cho 1 MB/giây, cộng lại đúng 3
  một kết nối syslog vào ingest-1 → ingest-1 cho 3, đúng số đã khai
  ba kết nối syslog vào ba máy    → mỗi máy cho 3, cộng lại tới 9: gửi dư được
  vừa ba kết nối syslog vừa HTTP  → tới 12, là ca xấu nhất
```

### Số bản đang sống

Mỗi tiến trình ghi một dòng nhịp sống vào PostgreSQL mỗi 5 giây, hết hạn sau 15 giây, giờ của PostgreSQL. Gói `ingest` vẫn không biết PostgreSQL: nó chỉ nhận con số. PostgreSQL chết thì giữ số cũ; vừa sống lại thì chỉ cho **giảm** sau 15 giây đọc được liên tục, vì lúc đó mọi nhịp sống đều cũ. Cùng con số này thay cho số bên ghi cố định khi mất số đo hàng đợi ([ADR-0042](0042-kafka-khong-xoa-theo-gio.md), TD-37).

### Địa chỉ của UDP

- keepalived chạy cạnh mỗi `ingest`, trong cùng không gian mạng với nó nhưng là tiến trình riêng. Ba bản giữ chung một địa chỉ ảo chỉ dùng cho syslog UDP.
- Một `ingest` không dùng được thì keepalived của nó **hạ ưu tiên**, không báo hỏng. Báo hỏng thì nhả địa chỉ trước khi máy khác nhận.
- "Không dùng được" là `/readyz` không phải 200, **hoặc** thân của `/readyz` nói Kafka `down`. `/readyz` vẫn 200 khi Kafka nghẽn (ADR-0029), nên chỉ nhìn mã thì một `ingest` mất riêng đường tới Kafka sẽ giữ địa chỉ và bỏ hết gói. Cả ba cùng mất Kafka thì cùng hạ như nhau, và vẫn có một máy giữ địa chỉ.

Đã đo với `ingest` giả, 1.000 gói/giây ([số đo](../nghien-cuu/2027-01-02-do-truoc-giai-doan-3c.md)): tắt có chủ ý mất 0 gói trong hai lượt 15.000; bị giết mất khoảng 2.900 gói, tức 3 giây. Nhánh "Kafka `down`" **chưa thử**.

### Hệ quả

- Tốt: một nguồn hỏng bị chặn ở chính nó, và có người biết ngay.
- Tốt: thiết bị chỉ mở một kết nối được đúng số đã khai.
- Tốt: nâng cấp `ingest` không làm mất UDP, mà không cần module nhân nào.
- **Xấu: trần thật của nguồn syslog là tới N lần số khai**; nguồn dùng cả syslog lẫn HTTP là N + 1 lần.
- **Xấu: nguồn UDP chạm hạn mức là mất log thật**, tới khi có người nâng số.
- **Xấu: một `ingest` gánh hết UDP.** Thêm `ingest` không thêm sức cho UDP.
- Xấu: thiết bị UDP phải khai địa chỉ khác với HTTP và syslog TCP.
- Xấu: một `ingest` mất riêng Kafka thì UDP chỉ chuyển đi sau khoảng 30 giây, lúc nó tự nhận ra; gói tới trong lúc đó mất khi hàng đợi đầy.
- Xấu: **2 MB/giây không bảo vệ được Kafka của bản cài khai tải nhỏ khi bên đọc đang dừng.** Khai 8 EPS, dòng 310 byte thì `ingest.raw` giữ khoảng 1 GB; một nguồn gửi đủ 2 MB/giây làm nó đầy 90% sau khoảng 5 phút. Khai 1.000 EPS, dòng 500 byte thì khoảng 16 giờ. Bên đọc còn chạy kịp thì hàng đợi không đầy. Lúc đầy, người ghi dừng ở 90% như trước, không mất phần đã nhận.

### Xác nhận

- `TestQuota_RedistributesWhenInstanceDies`, `TestQuota_SyslogGetsWholeQuota`: hai cách chia ở bảng trên.
- `TestLiveCount_PostgresOutageKeepsLast`, `TestLiveCount_NoDropRightAfterRecovery`.
- `TestIngest_NoisySourceThreeIngest_T03`: một nguồn gửi gấp 20 lần; nguồn khác không nhận 429 hay 503 nào.
- `drill-udp-move`: thay bản `ingest` đang giữ địa chỉ UDP, mất 0; giết nó, ghi số gói mất; cắt riêng Kafka của nó, địa chỉ chuyển đi.
- F-20: `internal/ingest` không import `pgx`.

## Ưu nhược của từng phương án

### Trọn hạn mức cho syslog

- Ưu: số trên web đúng nghĩa với ca thường gặp nhất, một thiết bị một kết nối.
- Nhược: trần lỏng với nguồn mở nhiều kết nối.

### Chia đều cho mọi cửa

- Ưu: không đổi ADR-0029; trần chặt.
- Nhược: thiết bị đúng luật bị chặn còn một phần ba, và người khai phải nhớ tự nhân.

### Chia theo số kết nối

- Ưu: đúng nhất.
- Nhược: ghi PostgreSQL liên tục cho một ca hẹp.

### Địa chỉ ảo riêng cho UDP

- Ưu: giữ địa chỉ nguồn; không cần gì ở nhân; chuyển máy có chủ ý không mất gói.
- Nhược: không chia tải.

### IPVS

- Ưu: rải UDP ra ba máy.
- Nhược: phải nạp module nhân trên máy cài; nhiều đám mây không cho.

### Một `ingest` cố định

- Ưu: không phải làm gì.
- Nhược: máy đó chết là mất UDP tới khi nó sống lại.

## Thông tin thêm

Chốt ở câu G3C-3, 5, 6, 7 và 9 của [kế hoạch 3C](../ke-hoach/giai-doan-3c.md#9-câu-cần-chốt-khi-grill).

**Phương án đã bỏ cho số mặc định:** tính theo tải thiết kế, ví dụ 20 lần. Nó bảo vệ được Kafka của bản cài nhỏ, nhưng `design_eps` hay được khai thấp, nên một thiết bị khởi động lại và xả log sẽ bị chặn oan, và với UDP là mất log.

**Xét lại khi:** một bản cài có lượng UDP quá sức một `ingest`.
