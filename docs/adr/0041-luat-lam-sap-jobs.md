# ADR-0041. Luật làm sập `jobs`: lần đầu chạy lại ngay, từ lần thứ hai mới lùi; luật bị nghi chạy một mình

- **Trạng thái:** Chấp nhận (ddevtk, 25/12/2026)
- **Ngày:** 24/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0027; đổi một câu của ADR-0034 (lùi dần sau khi sập). Phần còn lại của ADR-0034 giữ nguyên.

## Bối cảnh và vấn đề

ADR-0027 hứa: chết một bản `jobs`, bản kia nhận luật trong tối đa 35 giây. ADR-0034 nói: `jobs` ghi "đang chạy luật R" trước khi chạy; sập đúng lúc đó thì lần sau luật R lùi dần 5 phút, 30 phút, 6 giờ.

Hai câu đá nhau. Bản `jobs` bị giết, mất máy hay khởi động lại để nâng cấp cũng để lại dấu "đang chạy" y như một luật làm sập nó. Theo ADR-0034 thì mọi luật đang chạy lúc đó nghỉ 5 phút, tức mỗi lần nâng cấp là 5 phút mù cho những luật xui.

Một chỗ nữa: `jobs` chạy vài luật cùng lúc. Một luật làm sập tiến trình thì các luật đang chạy bên cạnh cũng mang dấu đó, và bị phạt oan.

## Yếu tố quyết định

- INV-07: mỗi cửa sổ được tính ít nhất một lần, và không trễ vô cớ.
- T-16: một luật hỏng không kéo theo luật khác.
- Không phân biệt được "bị giết" với "tự sập" chỉ bằng một lần.

## Phương án đã cân nhắc

1. Giữ ADR-0034: lùi ngay từ lần sập đầu.
2. Lần đầu chạy lại ngay, từ lần hai mới lùi; luật đã sập một lần thì chạy một mình.
3. Không đếm khi `jobs` bị giết, chỉ đếm panic bắt được.

## Quyết định

Chọn **phương án 2**.

```text
lần dừng giữa chừng thứ   1        2         3          4 trở đi
luật chạy lại             ngay     5 phút    30 phút    6 giờ
                          (một mình)
```

- "Dừng giữa chừng" là panic bắt được, hay quyền đổi chủ (cùng tên nhận lại cũng tính) khi dấu "đang chạy" còn đó.
- Một lần chạy tốt đưa số đếm về 0.
- **Luật có số đếm lớn hơn 0, hay còn dấu "đang chạy" khi quyền đã hết, là luật nghi.** Một bản `jobs` chỉ chạy luật nghi khi không đang chạy gì, và không nhận thêm cho tới khi nó xong.
- Tắt êm trả quyền và xoá dấu, nên không tính.

### Hệ quả

- Tốt: giết một `jobs` thì luật chạy lại trong khoảng 35 giây như ADR-0027 hứa.
- Tốt: luật bị sập lây chạy lại một mình, thành công, về 0; chỉ luật xấu tích số.
- Xấu: luật xấu làm sập `jobs` hai lần trước khi bị lùi. Chỉ có một bản `jobs` thì là hai lần khởi động lại.
- Xấu: trong lúc cạn để chạy luật nghi, luật khác trên bản đó chờ, tối đa bằng lần chạy dài nhất đang bay.

### Xác nhận

- `TestRule_CrashBackoff_Nano14_T16`: dãy 0, 5 phút, 30 phút, 6 giờ; chạy tốt thì về 0.
- `TestRule_InnocentNotDelayed`: hai luật cùng đang chạy thì tiến trình sập; luật lành chạy lại ngay, chỉ luật xấu bị lùi.
- `_T16`: luật làm sập `jobs`; luật khác vẫn ra cảnh báo đúng hạn.

## Ưu nhược của từng phương án

### Lùi ngay từ lần đầu

- Ưu: luật xấu chỉ làm sập một lần.
- Nhược: mỗi lần giết hay mất một `jobs` là 5 phút mù cho các luật đang chạy; trái ADR-0027.

### Lần đầu ngay, luật nghi chạy một mình

- Ưu: giữ được cả hai lời hứa.
- Nhược: thêm một trạng thái trong vòng lập lịch; luật xấu được sập thêm một lần.

### Không đếm khi bị giết

- Ưu: đơn giản.
- Nhược: hết bộ nhớ và tràn stack không bắt được bằng `recover`, nên đúng loại luật nguy hiểm nhất không bao giờ bị lùi.

## Thông tin thêm

[LLD 04 mục 3.8](../thiet-ke/04-truy-van-canh-bao-luat.md#38-vòng-lập-lịch-và-quyền-chạy).
