# ADR-0034. Luật: bốn chế độ, tín hiệu, gộp, thời gian nguội, ngoại lệ, trần, và tệp luật trong Git

- **Trạng thái:** Đề xuất. Suy ra từ yêu cầu của ddevtk ngày 23/12/2026; văn bản chờ duyệt
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. ADR-0022 và ADR-0027 nói luật **chạy** thế nào; ADR này nói luật **là gì** và người dùng thấy gì

## Bối cảnh và vấn đề

Một luật mới thường báo sai nhiều. Không có chỗ cho nó "tập chạy" thì người trực bị ngập, rồi tắt luật, rồi bỏ sót. Mỗi SIEM giải việc này một kiểu, và tài liệu nano ([ghi chú](../nghien-cuu/nano-tai-lieu/4-phat-hien.md)) để hở hai chỗ: không có đối tượng ngoại lệ, và cách gộp cảnh báo được tả theo hai nghĩa trái nhau. siem-go phải định nghĩa rõ, vì đây là hợp đồng của tệp luật.

## Yếu tố quyết định

- INV-05: chạy lại không ra cảnh báo thứ hai.
- INV-06, INV-10: cắt bớt hay mất độ phủ thì phải thấy được.
- T-16: một luật hỏng không kéo theo luật khác.
- Luật để được trong Git, sửa bằng trình soạn thảo, kiểm trong CI.

## Phương án đã cân nhắc

1. Mọi lần khớp thành tín hiệu; cảnh báo là tín hiệu đã gộp và qua ngoại lệ.
2. Luật tạo cảnh báo thẳng; muốn bớt thì sửa truy vấn.
3. Mọi thứ thành điểm rủi ro, chỉ cảnh báo khi đủ điểm.

## Quyết định

Chọn **phương án 1**, có điểm rủi ro ở giai đoạn 6 như một luật thường.

### Bốn chế độ

```text
nháp ──▶ chỉ ghi nhận ──▶ cảnh báo ◀──▶ tạm dừng
không    chạy, ghi          chạy, ghi      không chạy,
chạy     tín hiệu           và báo         giữ cấu hình
```

Nút "bật cảnh báo" mở một bảng: luật đã ghi nhận bao nhiêu ngày, mỗi ngày bao nhiêu tín hiệu, bao nhiêu thực thể khác nhau, sẽ ra khoảng bao nhiêu cảnh báo mỗi ngày. Dưới 7 ngày thì nhắc, không chặn: có lúc cần bật ngay.

### Từ lần khớp tới cảnh báo

Luật "10 lần đăng nhập hỏng trong 5 phút", thực thể là `src_endpoint.ip`, nguội 60 phút:

```text
09:00–09:05  45.9.1.2 hỏng 12 lần
   → tín hiệu T1                        → ghi vào kho sự kiện, lớp OCSF 2004, tìm được như log
   → ngoại lệ nào khớp không?           → không
   → đang nguội (luật, 45.9.1.2) không? → không
   → cảnh báo C1, khoá = băm(luật, thực thể, 09:00)

09:05–09:10  45.9.1.2 hỏng 40 lần
   → tín hiệu T2
   → đang nguội tới 10:05               → không có cảnh báo mới; C1 ghi thêm 40 lần và T2

09:05–09:10  10.0.0.7 (máy quét nội bộ) hỏng 300 lần
   → tín hiệu T3
   → ngoại lệ "máy quét", hết hạn 31/03 → T3 mang cờ "bị ngoại lệ chặn"; không cảnh báo
```

- **Tín hiệu** luôn được ghi, kể cả khi bị chặn. Nhờ vậy ngoại lệ viết quá rộng vẫn lộ ra khi xem lại. Định danh tất định, nên chạy lại không nhân đôi.
- Luật không đọc tín hiệu của luật khác, trừ khi khai rõ `dataset: signals`. Nếu không, một luật có thể tự nuôi chính nó.
- **Thực thể** do luật khai, một hoặc hai trường. Muốn mỗi sự kiện một cảnh báo thì khai thực thể là `event_id`.
- Khoá là băm, nên giá trị dài bao nhiêu cũng được.

### Ngoại lệ

Một đối tượng riêng: điều kiện (cùng ngôn ngữ truy vấn), áp cho một luật hay mọi luật, lý do, người tạo, **hạn dùng bắt buộc** (tối đa một năm), số lần đã chặn. Sắp hết hạn thì nhắc. Mọi thay đổi có dòng kiểm toán. Từ một cảnh báo có thể tạo ngoại lệ với điều kiện điền sẵn.

### Trần

Luật trả về từng sự kiện: tối đa 2.000 lần khớp mỗi lần chạy. Vượt thì giữ những lần mới nhất **và** ít nhất một lần cho mỗi thực thể, để một máy ồn không che máy im. Lần chạy ghi là "một phần". Còn thực thể nào không giữ nổi thì ra một cảnh báo vận hành "luật này đang không phủ hết". Luật có `stats` không bị cắt dữ liệu vào.

### Sức khoẻ của một luật

Mỗi luật có: lần chạy cuối, lần chạy tốt cuối, hỏng từ lúc nào, loại lỗi (không kèm nội dung log), có lần chạy "một phần" không. "Chưa từng chạy" và "không khớp gì trong 30 ngày" là hai trạng thái hiện ra được. `jobs` ghi "đang chạy luật R" trước khi chạy; sập đúng lúc đó thì lần sau luật R lùi dần 5 phút, 30 phút, 6 giờ.

### Lần đầu thấy

Bảng tra dựng sẵn cho tên miền, IP đích, băm tệp, cặp (người dùng, IP): lần đầu và lần cuối xuất hiện. Dùng bằng lệnh `lookup` như mọi bảng khác. Chưa đủ 14 ngày lịch sử thì trả "chưa biết", không trả "mới", nếu không ngày đầu cài mọi thứ đều đáng ngờ. Chỉ dùng được ở luật theo lịch và tìm kiếm, không ở luật tức thời.

nano đếm số máy từng thấy một giá trị. Mạng có hai máy thì mọi thứ đều dưới ngưỡng ba máy, nên siem-go không đi cách đó.

### Điểm rủi ro (giai đoạn 6)

Mỗi tín hiệu có điểm 0–100. Cộng theo thực thể trong 24 giờ và 7 ngày, điểm cũ nhẹ dần. "Nhiều việc nhỏ của cùng một người" là một luật theo lịch bình thường trên bảng điểm đó. Luật loại này không được sinh điểm, bị từ chối ngay lúc lưu. Công thức giảm theo tuổi chốt ở LLD.

### Tệp luật và Git

Một luật là một tệp YAML: `id` cố định, tên, tác giả, mức độ, chế độ, truy vấn, cửa sổ, thực thể, thời gian nguội, mã ATT&CK, trường cần có, mẫu phải khớp và mẫu không được khớp, câu "bỏ qua khi", "đáng ngờ khi" cho người đọc cảnh báo.

| Lệnh | Việc |
|---|---|
| `siemctl rule validate` | Kiểm tệp trên máy, không cần siem-go đang chạy |
| `siemctl rule test` | Chạy với mẫu trong tệp, hoặc với log thật trong kho |
| `siemctl rule diff` | Tệp khác bản đang chạy ở đâu |
| `siemctl rule sync` | Đẩy lên. Luật mới vào ở "chỉ ghi nhận". Không xoá luật thiếu tệp, trừ khi có `--prune` |

Khớp theo `id`, không theo tên: đổi tên không thành luật mới. Trường lạ, thiếu cửa sổ, sai mã ATT&CK là lỗi ngay ở `validate`.

**Luật dịch từ Sigma** đi cùng đường. nano đã bỏ Sigma vì luật dịch ra không khớp gì. siem-go chặn lỗi đó bằng hai điều: trường không ánh xạ được thì **không dịch**, và luật chỉ rời "nháp" khi có một mẫu thật khớp.

### Hệ quả

- Tốt: ngoại lệ và nguội có dấu vết; không có đường nào chặn cảnh báo trong im lặng.
- Tốt: luật xem lại được trong Git như mã.
- Xấu: kho có thêm tín hiệu. Luật ồn ở "chỉ ghi nhận" vẫn tốn chỗ; trần 2.000 mỗi lần chạy giữ nó hữu hạn.
- Xấu: có hai nơi sửa luật là web và tệp. `diff` cho thấy lệch, và luật do Git quản thì web chỉ cho xem.

### Xác nhận

- `_INV05`: nguội và khoá cảnh báo qua giết tiến trình, chạy hai bản; một cảnh báo.
- `_INV10`: 100.000 lần khớp từ một máy và một lần từ máy khác; máy kia vẫn có tín hiệu.
- `_T16`: luật làm sập `jobs` ba lần; luật khác vẫn ra cảnh báo đúng hạn.
- Test: mọi trường của tệp luật có ca sai bị từ chối; `sync` hai lần liên tiếp thì lần sau không đổi gì.
- Test ngoại lệ hết hạn với đồng hồ giả.

## Ưu nhược của từng phương án

### Tín hiệu rồi cảnh báo

- Ưu: xem lại được mọi thứ đã khớp; chỉnh luật bằng số liệu.
- Nhược: thêm một khái niệm phải học.

### Cảnh báo thẳng

- Ưu: đơn giản nhất.
- Nhược: muốn bớt ồn là sửa truy vấn, và không biết mình vừa giấu gì.

### Chỉ dùng điểm rủi ro

- Ưu: rất ít cảnh báo.
- Nhược: việc nghiêm trọng xảy ra một lần có thể không đủ điểm.
