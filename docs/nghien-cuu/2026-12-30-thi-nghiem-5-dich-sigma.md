# Phép thử 5: dịch nháp luật Sigma nhóm tạo tiến trình

Ngày 30/12/2026, cho [ticket 38](../../.scratch/giai-doan-3b/issues/38-lld-13-dot-c.md) và [LLD 13](../thiet-ke/13-kho-noi-dung-va-van-hanh.md). Đây là số đo tại một thời điểm, không sửa lại cho khớp mã về sau.

## Câu hỏi

[Kế hoạch 3B mục 8](../ke-hoach/giai-doan-3b.md), việc 5: trong các bộ mẫu của SigmaHQ, bao nhiêu làm luật đã dịch kêu đúng, và giấy phép của mẫu là gì? Dưới 90% thì ánh xạ trường sai, sửa trước khi dịch cả kho.

## Kết quả ngắn

- **Qua ngưỡng 90%.** Luật của bản phát hành đã ghim, chạy trên mẫu của chính bản đó: **133 trên 133** bộ mẫu của luật dịch được làm luật kêu (100%). Trên bộ mẫu mới hơn: **272 trên 275** (98,9%).
- **Ánh xạ trường quyết định tất cả.** Ánh xạ thẳng tên Sigma thành `unmapped.<tên>` chỉ được **22 trên 133** (16,5%).
- **Giấy phép của mẫu không rõ**, nên không chép mẫu vào repo.

## Cách đo

| Thứ | Giá trị |
|---|---|
| Luật | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) thẻ `r2026-07-01`, zip của GitHub, SHA-256 `eea217c0b05ee1571cca2efaf25cb13512520e2f5e6cab87478b4bf5e001bd81` |
| Luật đọc | `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/`: 3.749 tệp `.yml`, không tệp nào hỏng YAML |
| Nhóm đo | `product: windows`, `category: process_creation`: 1.414 luật |
| Mẫu 1 | `regression_data` ở chính thẻ đó: 197 bộ chạy được, 233 sự kiện |
| Mẫu 2 | `regression_data` ở commit `3b29ab93e43211d97a901401408be1cbb7be4576` (master ngày 18/11/2026): 475 tệp `info.yml`, 474 bộ chạy được, 510 sự kiện; 3 mục kiểu `json` bỏ qua |

Bộ dịch nháp viết riêng để đo, **không nằm trong repo**. Mỗi sự kiện mẫu (JSON của `evtx_dump` đi kèm tệp EVTX) được dựng lại thành XML một dòng như Fluent Bit gửi, rồi đi đúng đường sản phẩm: `rulesample.Run` với parser `windows` (normalizer, che bí mật, dạng dòng của kho), sau đó `query.Compile` và `Plan.MatchRow`. Một bộ mẫu "kêu" khi luật khớp ít nhất một sự kiện của bộ.

Ánh xạ đã đo:

| Trường Sigma | Trong siem-go |
|---|---|
| `CommandLine` | `process.cmd_line` |
| `Image` | `unmapped.Image` (Sysmon 1) **hoặc** `unmapped.NewProcessName` (4688) |
| `ParentImage` | `unmapped.ParentImage` **hoặc** `unmapped.ParentProcessName` |
| `Computer` | `device.hostname` |
| `ParentCommandLine`, `OriginalFileName`, `User`, `IntegrityLevel`, `CurrentDirectory`, `Hashes`, `Description`, `Product`, `Company`, `ParentUser`, `LogonId`, … | `unmapped.<tên Windows>` |
| `ProcessId`, `ParentProcessId` | không dịch: parser nuốt vào trường câu tìm không đọc được |

Mỗi câu bắt đầu bằng `class_uid=1007 AND unmapped.EventID IN (1, 4688)`.

## Số đo

| Phép đo | Mẫu 1 (thẻ) | Mẫu 2 (mới hơn) |
|---|---|---|
| Bộ mẫu của luật `process_creation` | 134 | 277 |
| Trong đó luật dịch được | 133 | 275 |
| Luật kêu, có ánh xạ | **133 (100%)** | **272 (98,9%)** |
| Luật kêu, tính trên mọi bộ (kể cả luật không dịch) | 99,3% | 98,2% |
| Khớp đúng bằng `match_count` của bộ | 108 | 247 |
| Luật kêu, ánh xạ thẳng tên trường | 22 (16,5%) | 44 (16,0%) |
| Luật kêu khi đổi mẫu thành máy **không có Sysmon** (4688) | 124 (93,2%) | 254 (92,4%) |

Luật và mẫu cùng ở commit `3b29ab93`: 279 trên 280 (99,6%). Kế hoạch ghi "475 bộ mẫu, 284 cho process creation": đó là số của commit này, không phải của thẻ `r2026-07-01`.

**Dịch được:** 1.402 trên 1.414 (99,2%). Không dịch: 9 câu dài hơn 8 KiB, 2 luật dùng `GrandParentImage` (không parser nào ghi ra), 1 luật `|fieldref`.

**Cỡ câu (byte):** trung vị 427, p90 1.499, p99 5.913, lớn nhất 65.221.

**Chốt chống dịch hỏng thành "khớp mọi thứ":** luật khớp nhiều nhất chỉ khớp 11 trên 233 sự kiện (48 trên 510); không luật nào khớp quá 20%.

**Ba bộ không kêu của mẫu 2:** hai do luật ở thẻ đã ghim bị SigmaHQ sửa sau đó (`2704ab9e`, hàm băm ghi nhầm `MD5=` thay vì `IMPHASH=`; `5cdb711b`, thiếu dạng có dấu nháy); một do **phần che bí mật của siem-go**: dòng lệnh `$password = ConvertTo-SecureString …` bị che đúng chữ `ConvertTo-SecureString` mà luật `74403157` tìm.

**Thời gian:** dịch và biên dịch 1.402 luật hết 0,49 giây, giữ thêm khoảng 5 MB heap (một lần chạy, i7-12700H, máy đang bận). Zip chỉ gồm luật và `LICENSE`: 3,9 MB.

## Giấy phép của mẫu

- [`LICENSE`](https://github.com/SigmaHQ/sigma/blob/r2026-07-01/LICENSE) của repo nói **luật** phát hành theo [DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License), không nói gì về `regression_data`.
- README nói "nội dung của repo này" theo DRL 1.1.
- Chữ của DRL 1.1 cấp quyền cho "bộ luật này và tài liệu đi kèm". Tệp EVTX có phải "tài liệu đi kèm" không thì không rõ.
- Mẫu còn mang tên máy và tên người dùng của người thu.

Kết luận: **không rõ**, nên giữ đúng kế hoạch: CI tải theo commit đã ghim, chạy, chỉ ghi lại mã luật đã kêu; không chép mẫu vào repo.

Với luật, DRL 1.1 đòi giữ tác giả và liên kết khi phát lại, và **tin báo sinh từ việc khớp luật cũng phải giữ tác giả**.

## Những điều làm đổi thiết kế

1. **Chuỗi regex trích khác chuỗi thường.** Trong `=~ "…"`, bộ đọc chỉ gỡ `\"`; `\\` giữ nguyên hai ký tự. Bộ dịch trích regex bằng cách của chuỗi thường thì mẫu sai nghĩa mà vẫn biên dịch được: bản nháp đầu vì vậy bỏ sót 4 bộ.
2. **Ngôn ngữ truy vấn gập A–Z ở mọi phép so**, kể cả `=~` với `(?-i:…)`. Không dịch đúng được `|cased` và `|re` không `|i` (84 lần dùng trong nhóm này; 118 luật trong cả kho). Ở vị trí khẳng định thì luật dịch khớp **rộng hơn** bản gốc; nằm trong `not` thì ngược lại, bộ lọc trừ ăn rộng và luật **bỏ sót**: 5 luật của nhóm này.
3. **`ProcessId`, `ParentProcessId` không tìm được** dù sự kiện mang chúng.
4. **Máy chỉ có 4688 vẫn dùng được phần lớn:** 92 đến 93%.
5. **Che bí mật làm mù luật** khi từ cần tìm đứng ngay sau `password =`. Người gõ lệnh lợi dụng được (T-84 ở [mô hình đe doạ](../mo-hinh-de-doa.md)).
6. **Lỗi có sẵn trong phần che XML:** đoạn chữ bị che được viết lại mà tham chiếu số như `&#34;` không được giải trước, nên thành `&amp;#34;` và dòng lệnh trong kho mang nguyên chữ `&#34;` (TD-100 ở [sổ nợ](../no-ky-thuat.md)). Tái hiện được bằng dòng `&#34;tool.exe&#34; password=x` qua `rulesample.Run`.

## Giới hạn của phép đo

- Mọi mẫu đều là mẫu **phải khớp**. Không đo được tỉ lệ kêu nhầm; chốt "khớp quá 20%" chỉ bắt lỗi dịch thô.
- Mẫu nhóm này đều là Sysmon mã 1. Số cho 4688 là đổi mẫu Sysmon thành dạng 4688, chưa phải log thật (TD-79).
- Không có bộ dịch tham chiếu để so từng luật.
- Chỉ đo nhóm `process_creation`. Tỉ lệ 80% trên cả kho là việc của ticket 44.
