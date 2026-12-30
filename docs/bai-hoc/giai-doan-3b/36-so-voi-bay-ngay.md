# Bài 36: So một giờ với bảy ngày, và ngưỡng có trễ

## 1. Ticket này làm gì

Kiểu hỏng tệ nhất của một SIEM là kiểu không kêu: máy gửi được nâng cấp, sshd viết câu khác, parser vẫn chạy, log vẫn vào kho, chỉ có `user.name` lặng lẽ biến mất và luật dò mật khẩu không bao giờ kêu nữa. Giờ `jobs` có việc `format-check`: mỗi 5 phút đếm theo nguồn, so giờ vừa qua với bảy ngày trước, và mở sự cố `format-drift:<nguồn>`. Cùng lượt đó nó canh giờ lệch (`source-clock:<nguồn>`, việc chuyển từ ticket 10). Người xem thấy ở cột "Định dạng" của trang Nguồn và `siemctl source health`; định dạng mới là đúng thì chạy `siemctl source accept-format <nguồn>`.

Chạy thử (cần lab, mất chừng 15 phút vì việc đếm chạy 5 phút một lần):

```bash
SIEM_DRILL=lab go test -tags integration -timeout 50m -v \
  -run 'TestDrill_EveryAlarmSendsAMessage_INV06/doi-dinh-dang' ./internal/e2e/
```

Kết quả thật:

```text
ĐÃ GỬI format-drift:web-01, 5m5s sau khi bắt đầu chờ
ĐÃ GỬI source-clock:web-01, 5m5s sau khi bắt đầu chờ
cả hai sự cố đã đóng sau khi log đúng dạng trở lại
--- PASS: TestDrill_EveryAlarmSendsAMessage_INV06/doi-dinh-dang (615.99s)
```

## 2. Đi theo một đầu vào

Nguồn `web-01` dùng parser `sshd`, vốn gửi dòng đăng nhập đọc được. Rồi 300 dòng như sau tới, giờ trong dòng chậm một tiếng:

```text
Dec 30 03:42:10 bastion sshd[811]: Authentication failure for root from 203.0.113.9 port 1024
```

**Bước 1: `normalizer` đọc.** Không ca nào của `content/parsers/sshd.yaml` nhận câu này: `class_uid = 0`, `parse_error` khác rỗng, không có `user.name` hay `src_endpoint.ip`.

**Bước 2: kho đếm** (`storage.Events.FormatCounts`), một khoảng 5 phút của `ingest_time`:

```text
events 300   unparsed 300   expected 300   classified 0
core [user.name: 0, src_endpoint.ip: 0]
skewed 300   skew_seconds -3600        ← giờ trong log − giờ nhận
```

`expected` là `class_uid != 0 OR parse_error != ''`: những dòng mà trường cốt lõi **được đòi**. Dòng `Connection closed` của sshd (đọc được, chưa có lớp, ADR-0050) không nằm trong đó, nên một đợt máy quét không làm thành "mất trường".

**Bước 3: ghi và cộng** (`applyFormats`, trong một giao dịch). Khoảng này vào `siem.source_format_stats`, rồi hai cửa sổ được cộng:

```text
giờ vừa qua: events 300,  unparsed 300, user.name 0/300
mốc 7 ngày:  events 1000, unparsed 0,   user.name 1000/1000
```

**Bước 4: xét** (`judge`, hàm thuần trong `formatjudge.go`).

```go
next := old                                   // chưa đổi gì: old là trạng thái của lượt trước
next.judgeSkew(hour, latest)                  // 300/300 = 100% ≥ 80%, khoảng mới nhất cũng vậy → lệch, -3600 s
ref := base                                   // chưa đang đổi → so với mốc trượt
if old.Drifting && old.Baseline != nil {      // false ở lượt này
	ref = *old.Baseline
}
if next.Thin = hour.Events < minSample || ref.Events < minSample; next.Thin {
	return next                               // 300 và 1000 đều ≥ 200 → đi tiếp
}
next.Findings.Unparsed = rise(old.Findings.Unparsed, 1.0, 0.0)   // tăng 100 điểm ≥ 30 → báo
next.Findings.Strange = rise(old.Findings.Strange, 0.0, 0.0)     // nil
next.Findings.Fields = drops(old.Findings.Fields, hour, ref, core)
// user.name: mốc 100% > 90% và giờ 0% < 50% → mất; src_endpoint.ip, class_uid cũng vậy
next.Drifting = …                             // true
next.Baseline = &ref                          // vừa vào: đóng băng mốc
```

Vừa vào trạng thái đổi, `applyFormats` còn làm một việc: đánh dấu `suspect` các khoảng của giờ vừa qua. Chúng là lúc đã hỏng, không được thành mốc của tuần sau.

**Bước 5: sự cố.** Hai câu thật (rút phần danh sách luật):

```text
nguồn web-01 (parser sshd) đã đổi định dạng trong một giờ qua: trường user.name còn 0% (trước 100%); trường
src_endpoint.ip còn 0% (trước 100%); dòng có lớp OCSF (class_uid) còn 0% (trước 100%); dòng không hiểu 100%
(trước 0%). Đang đọc user.name, src_endpoint.ip: luật dang-nhap-duoc-sau-nhieu-lan-hong, do-mat-khau, …;
trang dang-nhap, may-chu-web, tong-quan. Sửa parser; nếu định dạng mới là đúng thì chạy siemctl source
accept-format web-01

nguồn web-01: giờ ghi trong log lệch từ 30m trở lên ở 100% dòng trong một giờ qua, chừng 1h sau giờ nhận, …
```

**Ngưỡng có trễ.** Trường vào trạng thái mất khi xuống **dưới 50%**, nhưng chỉ ra khi về **từ 80%**. Một nguồn lượn quanh 50% mà dùng một ngưỡng thì mở, đóng, mở, đóng: mỗi lần một tin, và sau tin thứ ba không ai đọc nữa.

```go
i := slices.IndexFunc(old, …)                 // trường này đang báo chưa?
// …
if i >= 0 && now < coreBack ||                // đang báo: ở lại tới khi ≥ 0.80
	i < 0 && was > coreUsual && now < coreLost { // chưa báo: cần mốc > 0.90 và giờ < 0.50
	out = append(out, …)
}
```

```text
giờ:  99%   51%   49%   51%   49%   70%   79%   85%
một ngưỡng 50%:  ổn  ổn  MỞ  đóng  MỞ  đóng  …
có trễ:          ổn  ổn  MỞ  mở    mở  mở    mở   đóng
```

## 3. Khái niệm Go mới

**Sao chép struct là sao chép nông.** `next := old` chép mọi trường, như `{...old}` của TypeScript. Trường là số, bool thì độc lập; con trỏ và slice (`Baseline`, `Findings.Fields`) thì hai bản **cùng trỏ một chỗ**. `judge` vẫn an toàn vì nó chỉ **thay** con trỏ và slice bằng cái mới, không bao giờ ghi xuyên qua chúng. Viết `next.Findings.Fields[0].Now = …` là sửa luôn `old`, và điều kiện `old.Drifting` sau đó đọc phải số đã đổi.

Vì `judge` nhận trạng thái cũ và trả trạng thái mới, không đụng kho, không đọc đồng hồ, mọi ngưỡng thử được bằng bảng ca trong vài mili giây. Bên NestJS đây là tách logic khỏi service có repository.

**Dùng lại biến khi quét nhiều dòng thì phải đặt lại.** `readStates` quét mọi dòng vào cùng một biến `st`:

```go
scan := []any{&id, &st.Parser, …, &st.Baseline, &st.Findings, &st.Entered}
pgx.ForEachRow(rows, scan, func() error {
	out[id] = st          // chép vào map
	st = formatState{}    // thiếu dòng này thì dòng sau kế thừa dữ liệu dòng trước
	return nil
})
```

`Findings` là cột JSON. `json.Unmarshal` vào một struct đang có dữ liệu **không** xoá trường vắng mặt trong JSON. Nguồn A đang đổi, nguồn B ổn với `{}`: không đặt lại thì B mang luôn lỗi của A. TypeScript không gặp vì `JSON.parse` luôn trả đối tượng mới.

**Phương thức con trỏ gọi trên biến thường.** `judgeSkew` có receiver `*formatState`, gọi bằng `next.judgeSkew(…)`. Go tự lấy `&next` vì `next` là biến (có địa chỉ). Nó sửa đúng `next`, không sửa `old`.

## 4. Vì sao không làm cách khác

- **`normalizer` đếm và xuất số đo Prometheus.** Số mất khi khởi động lại, mỗi bản chỉ thấy partition của nó, và muốn biết "bảy ngày trước" thì phải giữ Prometheus lâu hơn. Kho đã có đủ.
- **Ngưỡng vào bằng ngưỡng ra.** Thấy ở mục 5: 3 lần mở, 3 lần đóng cho một nguồn lượn quanh.
- **Luôn so với bảy ngày gần nhất.** Parser hỏng tám ngày thì "hỏng" thành mốc và sự cố tự đóng. Vì vậy mốc được đóng băng lúc vào.
- **Trả tên khoá lạ về để in ra cho dễ sửa.** Tên khoá là chữ lấy từ log, do người ngoài đặt được, và sự cố đi thẳng vào thư (T-17). Kho chỉ trả `cityHash64` của khoá.

**Cái mất.** Nguồn mới chỉ được xét sau khi mốc có 200 dòng ngoài giờ vừa qua (sớm nhất hơn một giờ, TD-98). Người cố ý trộn dòng cũ với dòng mới lách được (T-83): đây là phép canh lỗi vận hành, không phải phát hiện tấn công.

## 5. Thử làm hỏng

Đã làm thật, mỗi lần sửa một chỗ trong `internal/monitor` rồi chạy bài:

| Sửa | Bài đỏ, thấy gì |
|---|---|
| `drops`: đổi `now < coreBack` thành `now < coreLost` (ra ở cùng ngưỡng với vào) | `TestFormatDrift_NoFlap`: "vào 3 lần, ra 3 lần; muốn 1 và 1" |
| `judgeSkew`: bỏ điều kiện khoảng mới nhất | `TestSourceClock_Hysteresis/một_đợt_gửi_bù_đã_hết` |
| `strangeLines`: `learning := false` | `TestStrangeLines`: "sau 0s: 150 dòng lạ, muốn 0" |
| `judge`: chưa đủ mẫu thì coi là đã sửa | `TestFormatDrift_NoFlap/nguồn_thưa_đi_thì_không_đóng` |
| `judge`: bỏ mốc đóng băng (`if false {`) | `TestFormatDrift_FrozenBaseline` |
| `format.go`: không đánh dấu `suspect` | `TestFormatJob_OneIssue_INV06` (integration): "mới đánh dấu 0 khoảng" |

Dòng "bỏ mốc đóng băng" ban đầu **không** đỏ. Bài cũ chỉ cho trường `user.name` mất, mà trường đã mất thì ở lại cho tới khi về 80%, mốc là gì cũng vậy. Mốc đóng băng chỉ quyết định ở tỉ lệ "tăng so với mốc" (dòng không hiểu, khoá lạ), nên bài phải đi qua đường đó.

Kịch bản diễn tập cũng hỏng một lần. Mốc bảy ngày được ghi thẳng nhưng quên khoá đã biết, nên khi gửi lại dòng đúng, `unmapped.ssh_version` bị coi là khoá mới: `source-clock:` đóng, còn `format-drift:` chuyển sang "dòng có khoá lạ 91% (trước 0%)" và đứng đó. Nguồn thật đã học khoá ấy từ trước. Nhân đó `siemctl source accept-format web-01` được thử trên bản cài tạm và sự cố đóng.

Bạn thử: đổi `coreUsual` từ `0.90` thành `0.50` rồi chạy `go test -run TestFormatDrift_CoreGone ./internal/monitor/`. Ca "mốc đúng 90% thì không coi là vốn có" sẽ đỏ.

## 6. Tự kiểm

<details>
<summary>Một nguồn đang đổi định dạng rồi tắt hẳn. Sự cố <code>format-drift:</code> có đóng không?</summary>

Không. Giờ vừa qua dưới 200 dòng nên `judge` trả sớm, giữ nguyên `Drifting`. Nguồn im không phải nguồn đã sửa; việc im đã có `source-silent:` nói. Bỏ hẳn nguồn (thu hồi mọi danh tính) thì dòng trạng thái bị xoá và sự cố đóng.

</details>

<details>
<summary>Vì sao <code>winevent</code> đổi định dạng vẫn bị phát hiện dù mọi dòng thành lớp 0 không lỗi?</summary>

Lúc đó `expected = 0` nên không trường khai nào được xét. Trường ngầm `class_uid` lấy mẫu số là mọi dòng: nguồn vốn xếp lớp trên 90% mà xuống dưới 50% thì báo.

</details>

<details>
<summary>ClickHouse chết 20 phút đúng lúc một nguồn đang đổi. Chuyện gì xảy ra với sự cố và số đếm?</summary>

Lượt `format-check` trả lỗi, không ghi gì: sự cố giữ nguyên (INV-06), mốc đã đếm không dời. Kho sống lại thì đếm bù các khoảng đã lỡ, tối đa một giờ.

</details>

<details>
<summary>Sửa parser xong, vì sao sự cố không đóng ngay?</summary>

Số đã đếm của giờ vừa qua vẫn là số của parser cũ. Dấu parser đổi nên khoá được học lại, mốc đóng băng ở lại, và sự cố đóng khi giờ vừa qua đạt ngưỡng ra, tức là khi đủ dòng mới được đọc đúng.

</details>
