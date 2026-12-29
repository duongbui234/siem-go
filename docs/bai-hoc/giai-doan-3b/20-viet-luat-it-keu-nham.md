# Bài 20: Viết luật ít kêu nhầm: ngưỡng, thực thể, khi nào bỏ qua

## 1. Ticket này làm gì

Thêm 12 luật theo lịch cho đăng nhập, Linux, web và Windows, tất cả ở chế độ **ghi nhận** (`mode: record`): luật chạy, đếm tín hiệu, nhưng không tạo cảnh báo cho tới khi người cài xem số liệu rồi bật (ADR-0032). Luật nào cũng có mã ATT&CK và hai câu mới cho người trực:

```yaml
ignore_when: 'Người dùng gõ sai mật khẩu nhiều lần rồi nhớ ra, từ địa chỉ quen của họ.'
suspicious_when: 'Địa chỉ ở ngoài tổ chức, tài khoản đăng nhập được khác tài khoản bị thử, hay ngay sau đó có lệnh sudo.'
```

Trang cảnh báo hiện hai câu đó ngay dưới "Vì sao".

```bash
make rules-check
# RULE                               MATCH  NO_MATCH
# dang-nhap-duoc-sau-nhieu-lan-hong  2/2    2/2
# …
# windows-xoa-nhat-ky                2/2    2/2
# samples: 67 passed, 0 failed
```

## 2. Đi theo một đầu vào

Luật `dang-nhap-duoc-sau-nhieu-lan-hong`: dò mật khẩu đã **thành công**.

```text
class_uid=3002 src_endpoint.ip=*
| stats count(eval(status_id=2)) as hong, count(eval(status_id=1)) as duoc by src_endpoint.ip
| where hong >= 5 AND duoc >= 1
```

Đầu vào: trong 10 phút, địa chỉ 45.9.1.2 sai mật khẩu 5 lần rồi vào được 1 lần.

```text
class_uid=3002 src_endpoint.ip=*      // cả 6 sự kiện qua: đều là đăng nhập, đều có địa chỉ
stats … by src_endpoint.ip            // một nhóm: 45.9.1.2
  count(eval(status_id=2)) as hong    // hong = 5: chỉ đếm dòng hỏng
  count(eval(status_id=1)) as duoc    // duoc = 1: chỉ đếm dòng được
where hong >= 5 AND duoc >= 1         // đúng → tín hiệu, thực thể src_endpoint.ip=45.9.1.2
```

Đổi đầu vào để thấy từng phần làm gì:

| Đầu vào | `hong`, `duoc` | Kết quả |
|---|---|---|
| 5 sai, 0 được | 5, 0 | Không: đó là việc của `do-mat-khau` |
| 4 sai, 1 được | 4, 1 | Không: người gõ sai vài lần |
| 1 được **rồi** 5 sai | 5, 1 | Có. `stats` không biết thứ tự; luật cần thứ tự là việc khác |

**Ba quyết định của một luật đếm:**

- **Đếm cái gì.** `do-nhieu-tai-khoan` dùng `dc(user.name)`, đếm số tên khác nhau. Dò rải thử mỗi tài khoản một lần nên đếm số lần theo tài khoản không thấy. 40 lần hỏng vào 5 tên cho `dc = 5`, dưới ngưỡng 6. `loggen` chỉ dùng 5 tên, nên kịch bản SSH của nó không làm luật này kêu.
- **Ngưỡng.** `web-quet-duong-dan` đếm số **đường dẫn khác nhau** trả 404 (`dc(http_request.url.url_string) >= 30`), nên một ảnh thiếu bị tải 1000 lần vẫn là 1.
- **Thực thể.** `entity` quyết định một cảnh báo là về ai, và hai tín hiệu nào gộp lại. `sudo-khong-duoc-phep` dùng `[source_id, user.name]`: cùng tên `an` trên hai máy là hai việc.

**Đường đi của hai câu tới trang** (`internal/web/alert.go`):

```go
data := detail(a, closedBy, who, tried)
data.Guide = s.guide(ctx, who, a)
```

```go
if !who.Allows(auth.RulesRead) { return ruleGuide{} }   // vai trò chỉ xem: dừng ở đây, không đọc luật
rule, err := s.rules.Get(ctx, a.RuleID)                 // bản đang lưu, ví dụ bản 2
g := ruleGuide{IgnoreWhen: rule.IgnoreWhen, …}
if rule.Version != a.RuleVersion && … {                 // cảnh báo dựng bằng bản 1
	g.Version = rule.Version                            // trang nói "lấy từ bản 2 đang lưu"
}
```

Lỗi đọc luật không làm hỏng trang cảnh báo: hai câu chỉ để giúp đọc, còn cảnh báo thì người trực cần ngay.

## 3. Khái niệm Go mới

**Giá trị zero làm "không có gì".** `guide` trả `ruleGuide{}` (mọi trường rỗng) khi không được xem. Không cần `null`, `undefined` hay `*ruleGuide`. Mẫu HTML viết `{{if or .IgnoreWhen .SuspiciousWhen}}`, chuỗi rỗng là sai. TypeScript thường trả `Guide | undefined` rồi phải `?.` ở mọi chỗ dùng.

**Thẻ `json:"-"`.**

```go
IgnoreWhen, SuspiciousWhen string `json:"-"`
```

Trường có trong struct, trang web đọc được, nhưng `encoding/json` bỏ qua nên REST không đổi. Gần với `@Exclude()` của class-transformer, khác là nó nằm ngay trên trường và không cần interceptor nào.

**`len` đếm byte, `utf8.RuneCountInString` đếm ký tự.**

```go
if utf8.RuneCountInString(s) > maxNoteRunes || strings.ContainsFunc(s, unicode.IsControl) {
```

`len("ngờ")` là 5 (byte UTF-8), `utf8.RuneCountInString("ngờ")` là 3. Đặt trần bằng `len` thì câu tiếng Việt chỉ được khoảng hai phần ba số chữ. JavaScript `.length` đếm đơn vị UTF-16, lại là một số khác.

## 4. Vì sao không làm cách khác

- **Bật `alert` ngay khi cài.** Chưa luật nào được đo trên log thật của người cài. Một luật kêu 200 lần đêm đầu làm người ta tắt cả bộ.
- **Đếm mọi lượt hỏi `/.env`.** Internet hỏi tệp đó suốt ngày. `web-lo-tep-bi-mat` chỉ kêu khi máy chủ trả **200**, tức tệp đã ra ngoài.
- **Nhận nhóm quản trị Windows theo tên.** `Administrators` đổi theo ngôn ngữ Windows. SID `S-1-5-32-544` thì không.
- **Đưa hai câu vào JSON của REST.** Đó là đổi hợp đồng API. Người dùng API đã nhận `source` của luật, trong đó có hai câu.
- **Cho vai trò chỉ xem thấy hai câu.** Vai trò đó không có `rules.read`; lời dặn là một phần của luật.

## 5. Thử làm hỏng

Đã chạy thật bằng `siemctl rule test` trên **bản chép** của `content/rules`, mỗi lần đổi đúng một chỗ:

| Đổi | Kết quả | Đọc ra điều gì |
|---|---|---|
| `web-lo-tep-bi-mat`: bỏ `http_response.code=200` | Đỏ: mẫu 404 lại khớp | Mẫu gần giống đang canh đúng điều kiện này |
| `windows-them-quan-tri`: bỏ `unmapped.EventID IN (…)` | Đỏ 2 mẫu gỡ khỏi nhóm | |
| `web-chen-ma`: bỏ nhánh `<script\|` của regex | Lần đầu **xanh**, thêm mẫu rồi mới đỏ | Nhánh regex không có mẫu là nhánh không ai kiểm |
| `windows-them-quan-tri`: bỏ cặp ngoặc quanh ba điều kiện SID | Xanh | Đúng: ngôn ngữ truy vấn này cho `OR` buộc chặt hơn AND viết bằng dấu cách (ADR-0017), nên ngoặc chỉ để người đọc dễ thấy |
| `sudo-khong-duoc-phep`: bỏ `status_id=2` | Xanh | Điều kiện thừa: `sudo_reason` chỉ có ở dòng bị từ chối |
| `do-nhieu-tai-khoan`: `>= 6` thành `>= 600` | Xanh | **Giới hạn**: mẫu chỉ thử bộ lọc, không thử ngưỡng (TD-93) |

Phá xong mà vẫn xanh thì chưa chắc mẫu yếu: trước hết hỏi phép đổi có đổi **nghĩa** không.

Tự thử: đổi `entity` của `sudo-khong-duoc-phep` thành `[user.name]`. Bài nào đỏ, và trên hai máy chuyện gì xảy ra với cảnh báo?

## 6. Tự kiểm

<details><summary>Vì sao <code>dang-nhap-duoc-sau-nhieu-lan-hong</code> không lọc <code>status_id=2</code> ở bộ lọc đầu?</summary>

Lọc ở đó thì dòng đăng nhập được bị loại trước khi tới `stats`, `duoc` luôn là 0 và luật không bao giờ kêu. Vì vậy điều kiện nằm trong từng `count(eval(…))`.
</details>

<details><summary>Một người có vai trò chỉ xem mở cảnh báo. Có lần đọc bảng luật nào không?</summary>

Không. `guide` trả ngay khi thiếu `rules.read`, trước `s.rules.Get`.
</details>

<details><summary>Trong bài tự thử ở mục 5, điều gì đổi?</summary>

Không mẫu nào đỏ, vì mẫu chỉ thử bộ lọc. Trên hai máy, cùng tên tài khoản sẽ gộp vào một cảnh báo, và người trực đóng nó có thể bỏ sót máy kia.
</details>
