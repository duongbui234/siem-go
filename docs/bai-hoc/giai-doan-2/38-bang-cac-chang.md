# Bài 38. Các bước là dữ liệu

## 1. Ticket này làm gì

Vừa lên bản mới, hay vừa khai một kênh. Câu hỏi là: từ lúc một dòng log tới cửa cho tới lúc điện thoại kêu, đường có thông không? `siemctl smoke` gửi một dòng log thật rồi đi theo nó qua bảy chặng:

```text
1 nhận        đạt    cửa nhận trả 200 trong 46ms, sau 100ms
2 Kafka       đạt    ingest.raw[10] offset 4, sau 100ms
3 chuẩn hoá   đạt    events.norm[10] offset 4, sau 100ms
4 ghi kho     đạt    kho có sự kiện 73ffee850e28, sau 2.1s
5 tìm thấy    đạt    truy vấn ra thu-516dedb6, sau 2.1s
6 luật        đạt    có cảnh báo 3bc5c5c98d77, sau 35.2s
7 báo tin     đạt    đã gửi qua chi-chuyen-lon, moi-thu, sau 40.2s
```

Hỏng ở đâu thì dừng ở đó, in việc nên xem tiếp, và thoát mã 1.

## 2. Đi theo một đầu vào

`event-sink` đang chết. Lệnh gửi dòng `<14>1 2026-12-26T02:00:00.123Z thu-516dedb6 siemctl …`.

```go
r.event = ids.HTTPEventID(…)   // 73ffee85…, tính được trước khi gửi
r.alert = ids.NewAlertID(…)    // 3bc5c5c9…, cũng vậy: luật, tên máy, đầu cửa sổ 5 phút

stages[0].run → 200                                  → "đạt"
stages[1].run → đọc ingest.raw từ offset lúc chưa gửi → thấy mã 73ffee85 → "đạt"
stages[2].run → events.norm cũng có                   → "đạt"
stages[3].run → Arrived trả map rỗng → chưa ok, hỏi lại mỗi nửa giây
              → hết 60 giây → "quá 1m0s: sự kiện chưa vào kho"
```

```text
4 ghi kho     HỎNG   quá 1m0s: sự kiện chưa vào kho
  Xem tiếp: log của target event-sink; ClickHouse có sống không
```

Chặng 5 tới 7 không được hỏi. Chúng chắc chắn cũng hỏng, và ba dòng đỏ nữa chỉ làm người đọc phân vân.

## 3. Khái niệm mới

**Bảng các bước là dữ liệu.** Bảy chặng là một `[]stage`, mỗi phần tử có tên, hạn, câu chỉ đường và một hàm:

```go
{"ghi kho", time.Minute, "log của target event-sink; …", r.stored},
```

Vòng lặp chạy chúng chỉ viết một lần: hỏi lại tới khi đạt, đếm giờ, in, dừng. Thêm chặng thứ tám là thêm một dòng. Viết bảy khối `if` nối nhau thì phần hỏi lại và phần in bị chép bảy lần, và lần thứ năm sẽ khác lần thứ nhất.

**Giá trị phương thức.** `r.stored` không có dấu ngoặc là một hàm đã gắn sẵn `r`. Trong JavaScript, `obj.method` đánh rơi `this` và phải `.bind(obj)`; Go gắn ngay lúc viết.

**Ba kết quả chứ không phải hai.** Hàm của mỗi chặng trả `(answer, error)`, và `answer.state` là một trong ba: `passed`; `waiting`, hỏi lại; `broken`, hỏng hẳn. Gộp hai cái sau thì "chưa khai kênh nào" cũng phải đợi đủ một phút mới được báo.

Bản đầu trả `(detail string, ok bool, err error)`, và chữ tiếng Việt cho người đọc nằm trong `err`. Lỗi là thứ mã khác hỏi bằng `errors.Is`, còn câu cho người đọc thì không: tách ra thì mỗi thứ nói một thứ tiếng, và chặng 7 in được lý do thật của kênh thay vì "quá một phút".

**`testing/synctest` cho một vòng lặp có giờ.** `TestSmoke_StopsAtTheBrokenStage` phá đủ bảy chặng theo ba kiểu, 21 ca, mỗi ca chờ tới vài giây. Trong một bong bóng `synctest`, đồng hồ nhảy tới lúc có việc kế tiếp khi mọi goroutine đều đang chờ, nên cả 21 ca xong trong vài mili giây.

**Mã tính trước.** Mã sự kiện và mã cảnh báo là hàm của nội dung, không phải số ngẫu nhiên do máy chủ cấp. Nên lệnh biết phải tìm gì trước khi gửi, và không bao giờ nhầm với dòng của lần thử trước.

## 4. Vì sao không làm cách khác

- **Chỉ xem `/readyz` của từng target.** Cả năm tiến trình đều sẵn sàng mà cấu hình của chúng trỏ vào hai Kafka khác nhau.
- **Chạy cả bảy chặng rồi in một bảng.** Sáu dòng đỏ, và người đọc phải tự tìm dòng đỏ đầu tiên.
- **Dùng nguồn thật.** Dòng thử lẫn vào log của máy thật. Nguồn `smoke` có token riêng, và luật thử chỉ nhận nó.
- **Bỏ qua chặng 7 khi chưa khai kênh.** Đường thông tới nơi mà không ai được báo thì chưa phải là thông.
- **Chỉ thử kênh nhận mức thấp.** Điện thoại chỉ nhận cảnh báo mức cao, nên nó sẽ không bao giờ được thử. Kênh đó nhận một tin thử riêng.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Lệnh tính cửa sổ một phút, còn tệp luật khai năm | `TestSmoke_EachStageCanFail`: dừng ở chặng 6, vì tìm một mã cảnh báo không bao giờ có |
| Bỏ qua kênh chỉ nhận mức cao | Cùng bài: chặng 7 "đạt" mà điện thoại chưa được thử |
| Vòng lặp đi tiếp sau chặng hỏng | `TestSmoke_StopsAtTheBrokenStage`: chặng sau vẫn được hỏi |

## 6. Tự kiểm

1. Lần thử hỏng ở chặng 6 vì `jobs` đang tắt. Bật `jobs` lên thì cảnh báo thử của lần đó ra sao?
   <details><summary>Đáp</summary>Nó vẫn hiện ra: dòng log đã nằm trong kho. Lần chạy <code>siemctl smoke</code> kế tiếp đóng mọi cảnh báo còn mở của luật thử, không chỉ của mình.</details>
2. Vì sao chặng 1 nhớ offset cuối của hai topic <em>trước</em> khi gửi?
   <details><summary>Đáp</summary>Dòng log chỉ có thể nằm sau đó, nên hai chặng kế chỉ đọc phần vừa dài thêm. Nhớ sau khi gửi thì có thể đã đi qua nó.</details>
3. Sự kiện thử mỗi mười giây của ticket 34 có làm luật thử kêu không?
   <details><summary>Đáp</summary>Không: nó mang tên máy <code>siem-go</code>, và luật loại đúng tên đó. Không có điều kiện này thì cứ năm phút có một cảnh báo thử.</details>
