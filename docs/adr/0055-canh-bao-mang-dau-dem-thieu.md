# ADR-0055. Cảnh báo của luật chạm trần tín hiệu mang dấu "đếm thiếu"

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0022, ADR-0053

## Bối cảnh và vấn đề

[ADR-0022](0022-luat-tuc-thoi-doc-kafka.md) đòi: luật tức thời chạm trần tín hiệu thì ghi "bị cắt" lên cảnh báo, không bỏ im lặng. Mã hiện chỉ ghi khoảng hở của luật và sự cố `rule-uncovered:` (TD-91). Người đang xử lý một cảnh báo không biết số sự kiện của nó thiếu. ddevtk chọn làm trước khi bật luật tức thời trên bản cài hằng ngày (30/12/2026).

Ba điều làm việc này không hiển nhiên:

- Cảnh báo gộp theo cửa sổ **giờ sự kiện**; trần tín hiệu và khoảng hở tính theo **giờ nhận**.
- Matcher bỏ tín hiệu để tiết kiệm, nên không giữ lại thực thể của những sự kiện đã bỏ.
- Bản tin "bị cắt" và tín hiệu đi ở partition khác nhau của topic `alert`, nên `jobs` có thể thấy cái nào trước cũng được.

## Yếu tố quyết định

- INV-06, INV-10: cắt bớt thì phải thấy được, ở chỗ người trực đang nhìn.
- Đánh dấu thừa thì chấp nhận được, sót dấu thì không.
- Không thêm việc đáng kể cho matcher đúng lúc nó đang quá tải.

## Phương án đã cân nhắc

1. Bản tin "bị cắt" mang thêm quãng **giờ sự kiện** của những sự kiện đã bỏ; cảnh báo của luật đó có cửa sổ giao với quãng thì mang dấu.
2. Cảnh báo cất quãng giờ nhận của các tín hiệu của nó, rồi so với khoảng hở đang có. Không đổi topic.
3. Matcher giữ danh sách thực thể có sự kiện bị bỏ và gửi cho `jobs`.
4. Giữ như hiện nay: chỉ khoảng hở và sự cố.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| Topic `alert` | `RuleHealth` thêm `event_from`, `event_to`, có ở trạng thái `truncated` |
| PostgreSQL | `rule_gaps` thêm `event_from`, `event_to` (được rỗng); `alerts` thêm `count_incomplete boolean NOT NULL DEFAULT false` |
| REST | Cảnh báo thêm `count_incomplete` |

`jobs` đánh dấu ở **cả hai phía**: khi nhận bản tin (cảnh báo đã có) và khi mở hay gộp một cảnh báo (khoảng hở đã cất), nên thứ tự tới không quan trọng. Dấu chỉ bật, không tắt. Trang cảnh báo và tin báo thêm một dòng "số sự kiện có thể thiếu: luật chạm trần tín hiệu".

- **Cái mất:** không biết thực thể nào bị bỏ, nên mọi cảnh báo của luật đó trong quãng ấy đều mang dấu, kể cả cảnh báo không thiếu gì. Một lô log cũ lẫn log mới làm quãng giờ sự kiện rộng ra và đánh dấu nhiều hơn. Sự kiện thuộc một thực thể **chưa** có cảnh báo nào và bị bỏ hết thì không có cảnh báo để mang dấu; chỗ đó vẫn chỉ thấy ở khoảng hở và sự cố, như hôm nay.

### Xác nhận

`TestRealtime_CountIncomplete_INV10`: bản tin tới trước tín hiệu và tới sau tín hiệu đều ra cảnh báo có dấu; cảnh báo ngoài quãng không có. Tệp golden của API có trường mới.

## Ưu nhược của từng phương án

### Quãng giờ sự kiện trong bản tin

- Ưu: so đúng cùng loại giờ với cửa sổ cảnh báo; matcher chỉ giữ thêm hai mốc giờ mỗi phút mỗi luật.
- Nhược: đổi topic `alert`; đánh dấu thừa.

### So bằng giờ nhận của tín hiệu

- Ưu: không đổi topic.
- Nhược: sót đúng ca hay gặp nhất. 1.000 tín hiệu đầu đi hết rồi mới bỏ, nên quãng giờ nhận của cảnh báo kết thúc **trước** khi khoảng hở bắt đầu và hai quãng không giao nhau. Loại.

### Danh sách thực thể bị bỏ

- Ưu: đánh dấu đúng cảnh báo.
- Nhược: bộ nhớ và cỡ bản tin lớn theo số thực thể, đúng lúc bị dội; thực thể là dữ liệu của log đi thêm một đường.

### Giữ như hiện nay

- Ưu: không phải làm gì.
- Nhược: trái ADR-0022.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 3.6, 3.7.
