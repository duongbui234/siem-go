// Tự hỏi lại phần bảng của trang cảnh báo (LLD 07 mục 3.7). Không có tệp này thì trang vẫn dùng được, chỉ phải tải
// lại bằng tay. CSP không cho script viết trong trang, nên mọi thứ nó cần nằm trong thuộc tính data-.
"use strict";
(() => {
  const rows = document.getElementById("rows");
  const stale = document.getElementById("stale");
  const source = rows && rows.dataset.refresh;
  if (!source) return;

  let busy = false; // một lần hỏi chậm không được chồng lên lần sau
  const refresh = async () => {
    if (busy || document.visibilityState !== "visible") return;
    busy = true;
    try {
      // redirect: "manual": bị chuyển đi nghĩa là phiên đã hết. Tải lại cả trang để máy chủ đưa tới trang đăng nhập.
      const response = await fetch(source, { redirect: "manual", signal: AbortSignal.timeout(10000) });
      if (response.type === "opaqueredirect" || response.status === 403) {
        location.reload();
        return;
      }
      if (!response.ok) throw new Error(response.status);
      // HTML này do chính mẫu của máy chủ dựng và thoát; CSP chặn mọi script viết trong nó.
      rows.innerHTML = await response.text();
      stale.hidden = true;
    } catch {
      stale.hidden = false; // giữ bảng cũ, nói rằng nó cũ
    } finally {
      busy = false;
    }
  };
  setInterval(refresh, 15000);
  document.addEventListener("visibilitychange", refresh);
})();
