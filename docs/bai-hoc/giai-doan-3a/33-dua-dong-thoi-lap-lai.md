# Bài 33: Điều kiện nằm trong câu UPDATE, và test đua 1.000 lần

## 1. Ticket này làm gì

Sau bài 32, lần khớp trong thời gian nguội nhập vào cảnh báo cũ. Nếu cảnh báo cũ đó đã có người nhận hay đã đóng thì chuyện mới không ai thấy. Giờ có ba quy tắc (ADR-0047):

| Cảnh báo đang | Chuyện tới | Kết quả |
|---|---|---|
| Đã nhận | thêm nguồn | về "mới", một tin ra kênh |
| Đóng "đúng là tấn công" | cửa sổ bắt đầu từ lúc đóng | cảnh báo mới |
| Đóng "báo nhầm" hay "vô hại" | nguồn chưa có lúc đóng | cảnh báo mới; nguồn cũ vẫn im |

Chạy thử (cần lab đang bật):

```bash
go test -count=1 -tags integration -run 'CloseRaces|Closed' -v ./internal/alert/
go test -count=1 -tags integration -run NewSourceReturns -v ./internal/app/
# handled_integration_test.go: câu đóng thua 72/1000 lần, thắng 928 lần
```

## 2. Đi theo một đầu vào

`truc-1` chỉ xem được `bastion`, mở cảnh báo của `45.9.1.2` và bấm đóng "báo nhầm". Đúng lúc đó `jobs` ghi một cửa sổ của địa chỉ này từ `web`. Form đóng mang theo `sources=bastion`, thứ `truc-1` đã thấy.

**`jobs` tới trước:**

```go
s.db.Query(ctx, candidates+" FOR UPDATE", …)  // khoá dòng cảnh báo
                                              // api: UPDATE … đứng chờ khoá
s.db.QueryRow(ctx, upsert, …)                 // source_ids = {bastion, web}; COMMIT
// api: chạy tiếp, xét LẠI WHERE trên dòng mới
//   source_ids <@ {bastion}  →  sai  →  0 dòng
a, err = s.Get(ctx, scope, id)                // truc-1 không còn thấy: ErrNotFound
```

Người xem được cả `web` thì `Get` ra cảnh báo còn mở, và `CloseAlert` trả `ErrNewSources` (409: đọc lại rồi đóng).

**`api` tới trước:**

```go
// closeAlert: status = 'closed', closed_at = now(), closed_sources = source_ids  → {bastion}
// jobs: FOR UPDATE chờ, rồi đọc dòng đã đóng
c.releases(f)  // cửa sổ bắt đầu sau closed_at, "web" không có trong ClosedSources → true
// Decide trả -1 → cảnh báo MỚI, source_ids = {web}
```

Hai thứ tự, hai kết cục, cả hai đều đúng. Không có thứ tự nào `web` chui vào một cảnh báo đã đóng.

Còn một đường vòng nữa: số đếm lại (bài 32) đếm cả quãng của cảnh báo cũ, mà quãng đó trùm luôn đợt `web`. Nên cảnh báo đã đóng chỉ được đếm trên nguồn của nó (`Span.Only`).

## 3. Khái niệm Go mới

### Điều kiện trong câu ghi, không đọc rồi mới ghi

```go
// SAI: giữa hai câu, jobs chen vào được.
a := s.Get(id)
if subset(a.SourceIDs, seen) { s.db.Exec("UPDATE … SET status = 'closed' WHERE alert_id = $1", id) }

// ĐÚNG: một câu.
UPDATE … WHERE alert_id = $1 AND status <> 'closed' AND ($6::text[] IS NULL OR source_ids <@ $6)
```

PostgreSQL ở mức `READ COMMITTED` gặp dòng đang bị khoá thì chờ, rồi **tính lại `WHERE` trên bản mới nhất**. Đọc trong Go rồi mới ghi thì không được hưởng điều đó. Lỗi loại này gọi là TOCTOU (kiểm lúc này, dùng lúc khác).

### `nil` slice và slice rỗng khác nhau khi vào SQL

```go
var seen []string      // nil   → NULL  → "$6 IS NULL" đúng: không so
seen = []string{}      // rỗng  → '{}'  → cảnh báo nào cũng có nguồn ngoài đó: từ chối
```

Trong Go cả hai có `len` bằng 0; pgx thì phân biệt. So với TypeScript: giống khác nhau giữa `undefined` và `[]`.

### Đua 1.000 lần có giới hạn

```go
slots := make(chan struct{}, 4)     // nhiều nhất 4 lần đua cùng lúc
for i := range 1000 {
    slots <- struct{}{}             // hết chỗ thì dòng này chặn
    wg.Go(func() {                  // = wg.Add(1) + go + wg.Done
        defer func() { <-slots }()
        …
    })
}
wg.Wait()
```

Kênh có đệm làm semaphore, như `p-limit` bên TypeScript. Trong mỗi lần đua lại có `WaitGroup` riêng thả hai goroutine cùng lúc. Một lần chạy chỉ thử được một thứ tự; 1.000 lần thì cả hai thứ tự đều xảy ra, và test chấp nhận **đúng hai** kết cục.

Trong goroutine chỉ dùng `t.Error`, không dùng `t.Fatal`: `Fatal` phải gọi từ goroutine của test.

## 4. Vì sao không làm cách khác

- **So bằng `updated_at` (khoá lạc quan).** Đang bị tấn công thì số đếm đổi mỗi phút, nên câu đóng thua hoài. Chỉ nguồn mới là chuyện người đóng cần thấy, nên chỉ so nguồn.
- **Giao dịch `SERIALIZABLE`.** Đúng, nhưng mọi bên ghi phải biết thử lại. Một điều kiện trong `WHERE` đủ rồi.
- **Luôn im tới hết nguội.** Ít cảnh báo nhất, nhưng người chỉ xem `bastion` làm im được cả phần `web` mà họ không thấy.
- **Mở lại cảnh báo đã đóng.** Kết luận vừa ghi mất nghĩa.
- **Thêm trường vào JSON.** Đổi hợp đồng thì cần ADR; câu `reason` đã đủ để trang và REST cùng nói "thêm nguồn web, trước đó truc-1 đã nhận".

## 5. Thử phá

Đã chạy cả năm, rồi trả mã về như cũ.

1. `alert.go`: bỏ điều kiện nguồn trong `closeAlert`. Đỏ: `TestAlert_CloseRacesNewSource_INV05`, nhiều lần "đóng được: cũ closed [bastion web]". Đây là cái mà một lần chạy đơn lẻ hầu như không bắt được.
2. `cooldown.go`: `releases` xét cả cửa sổ trước lúc đóng. Đỏ: `TestCooldown_ClosedTruePositive_NewAlert`.
3. `cooldown.go`: chỉ nhả khi đóng là tấn công. Đỏ: `TestCooldown_ClosedFalsePositive_NewSourceAlerts`.
4. `cooldown.go`: quên đặt `Span.Only`. Đỏ: `TestRule_Cooldown_ClosedKeepsSources`.
5. `notify/tell.go`: tin "quay về" dùng cùng khoá với tin lúc tạo. Đỏ: `TestAlert_NewSourceReturnsToNew_Nano16` (tin thứ hai bị `ON CONFLICT DO NOTHING` nuốt).

## 6. Tự kiểm

1. Đóng "đúng là tấn công" lúc 09:12. Cửa sổ 09:10–09:15 tới sau đó vào đâu?
2. Cảnh báo "đã nhận" nhận thêm 500 sự kiện cùng nguồn. Nó có về "mới" không?
3. `jobs` bị chiếm có làm im được cảnh báo `web` bằng cách ghi `closed_sources = {bastion, web}` không?
4. Một script gọi `POST /v1/alerts/{id}/close` không gửi `sources`. Đua thua thì sao?

<details>
<summary>Đáp án</summary>

1. Vào cảnh báo cũ: cửa sổ **bắt đầu** trước lúc đóng.
2. Không. Chỉ danh sách nguồn dài ra mới đưa về.
3. Không: `siem_app` không có quyền ghi cột đó (`TestRoles_AppCannotCloseAlert_T05`).
4. Câu đóng không so gì, nên đóng cả phần vừa thêm và `closed_sources` gồm nguồn script chưa thấy. Muốn an toàn thì gửi `sources`.

</details>
