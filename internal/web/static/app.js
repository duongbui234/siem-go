// Tự hỏi lại một phần của trang: bảng cảnh báo (LLD 07 mục 3.7) và các ô của trang bảng số (LLD 11b mục 3.3). Không có
// tệp này thì trang vẫn dùng được, chỉ phải tải lại bằng tay. CSP không cho script viết trong trang, nên mọi thứ nó
// cần nằm trong thuộc tính data-.
"use strict";
(() => {
  const rows = document.getElementById("rows");
  const stale = document.getElementById("stale");
  const source = rows && rows.dataset.refresh;
  if (!source) return;

  // Số giây giữa hai lần hỏi do phần vừa nhận tự khai ở data-next; không khai thì 15 giây. 0 nghĩa là không còn gì để
  // chờ, thôi hỏi.
  const wait = () => {
    const next = rows.querySelector("[data-next]");
    return next ? Number(next.dataset.next) * 1000 : 15000;
  };

  let busy = false; // một lần hỏi chậm không được chồng lên lần sau
  let timer = 0;
  let asked = Date.now(); // lúc hỏi gần nhất, tính cả lần máy chủ dựng cả trang
  const schedule = () => {
    clearTimeout(timer);
    if (wait() > 0) timer = setTimeout(refresh, wait());
  };
  const refresh = async () => {
    if (busy) return;
    if (document.visibilityState !== "visible") {
      schedule(); // tab bị che: không hỏi, chỉ hẹn lại
      return;
    }
    busy = true;
    asked = Date.now();
    try {
      // redirect: "manual": bị chuyển đi nghĩa là phiên đã hết. Tải lại cả trang để máy chủ đưa tới trang đăng nhập.
      const response = await fetch(source, { redirect: "manual", signal: AbortSignal.timeout(10000) });
      if (response.type === "opaqueredirect" || response.status === 403) {
        location.reload();
        return;
      }
      if (!response.ok) throw new Error(response.status);
      // Người đang mở "Bảng số" nào thì sau khi thay vẫn thấy nó mở.
      const open = [...rows.querySelectorAll("details")].map((d) => d.open);
      // HTML này do chính mẫu của máy chủ dựng và thoát; CSP chặn mọi script viết trong nó.
      rows.innerHTML = await response.text();
      rows.querySelectorAll("details").forEach((d, i) => (d.open = open[i] === true));
      stale.hidden = true;
    } catch {
      stale.hidden = false; // giữ phần cũ, nói rằng nó cũ
    } finally {
      busy = false;
      schedule();
    }
  };
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible" || wait() === 0) return;
    // Trang cảnh báo hỏi ngay khi người quay lại. Trang bảng số khai nhịp riêng: chưa tới nhịp thì chưa hỏi.
    if (!rows.querySelector("[data-next]") || Date.now() - asked >= wait()) refresh();
  });
  schedule();
})();
