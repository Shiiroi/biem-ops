(() => {
  const PANEL_ID = "biem-custom-qr-studio";
  let logoImg = null;
  let lastQrSrc = "";
  let timer = null;

  function isQrRoute() {
    return location.pathname.includes("qrcode-generator");
  }

  function findQrImg() {
    const imgs = document.querySelectorAll("img");
    for (const img of imgs) {
      if (img.src && img.src.startsWith("data:image/png")) {
        return img;
      }
    }
    return null;
  }

  function drawPreview() {
    const panel = document.getElementById(PANEL_ID);
    if (!panel) return;
    const srcImg = findQrImg();
    const canvas = panel.querySelector("#biemQrCanvas");
    const status = panel.querySelector("#biemQrStatus");
    if (!srcImg || !srcImg.complete || !srcImg.naturalWidth) {
      status.textContent = "Waiting for QR preview above...";
      return;
    }
    status.textContent = "";
    const ctx = canvas.getContext("2d");
    const size = canvas.width;
    ctx.clearRect(0, 0, size, size);
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(srcImg, 0, 0, size, size);

    if (logoImg) {
      ctx.imageSmoothingEnabled = true;
      const pct = Number(panel.querySelector("#biemQrSize").value) / 100;
      const shape = panel.querySelector("#biemQrShape").value;
      const padBg = panel.querySelector("#biemQrPadBg").value;
      const box = Math.round(size * pct);
      const x = Math.round((size - box) / 2);
      const y = Math.round((size - box) / 2);
      const pad = Math.round(box * 0.14);

      if (shape !== "none") {
        ctx.fillStyle = padBg;
        ctx.beginPath();
        if (shape === "circle") {
          ctx.arc(size / 2, size / 2, box / 2 + pad, 0, Math.PI * 2);
        } else {
          ctx.roundRect(x - pad, y - pad, box + pad * 2, box + pad * 2, 16);
        }
        ctx.fill();
      }
      if (shape === "circle") {
        ctx.save();
        ctx.beginPath();
        ctx.arc(size / 2, size / 2, box / 2, 0, Math.PI * 2);
        ctx.clip();
        ctx.drawImage(logoImg, x, y, box, box);
        ctx.restore();
      } else {
        ctx.drawImage(logoImg, x, y, box, box);
      }
    }
  }

  function ensurePanel() {
    if (!isQrRoute()) {
      const old = document.getElementById(PANEL_ID);
      if (old) old.remove();
      return;
    }
    const qrImg = findQrImg();
    if (!qrImg) return;

    let panel = document.getElementById(PANEL_ID);
    if (!panel) {
      const card = qrImg.closest(".n-card") || qrImg.parentElement?.parentElement;
      if (!card || !card.parentElement) return;
      panel = document.createElement("div");
      panel.id = PANEL_ID;
      panel.style.cssText = [
        "margin:20px auto 0",
        "max-width:720px",
        "padding:18px",
        "border-radius:10px",
        "border:1px solid rgba(128,128,128,0.28)",
        "background:rgba(128,128,128,0.06)",
        "font-family:inherit"
      ].join(";");
      panel.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
          <strong style="font-size:15px;">Custom Logo QR Studio</strong>
          <span style="font-size:12px;opacity:0.75;">Tip: Set Error resistance above to <b>High</b> when adding a center logo</span>
        </div>
        <div style="display:grid;grid-template-columns:240px 1fr;gap:18px;align-items:center;">
          <div style="text-align:center;">
            <canvas id="biemQrCanvas" width="640" height="640" style="width:220px;height:220px;border-radius:8px;background:#fff;box-shadow:0 2px 10px rgba(0,0,0,0.12);"></canvas>
            <div id="biemQrStatus" style="font-size:11px;opacity:0.7;margin-top:4px;"></div>
          </div>
          <div style="display:flex;flex-direction:column;gap:10px;font-size:13px;">
            <label>Center Logo Image
              <input id="biemQrLogo" type="file" accept="image/*" style="display:block;margin-top:4px;width:100%;" />
            </label>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
              <label>Logo Size (<span id="biemQrSizeLbl">22%</span>)
                <input id="biemQrSize" type="range" min="14" max="30" value="22" style="width:100%;margin-top:4px;" />
              </label>
              <label>Frame Shape
                <select id="biemQrShape" style="display:block;width:100%;margin-top:4px;padding:6px;border-radius:6px;">
                  <option value="rounded" selected>Rounded Box</option>
                  <option value="circle">Circle</option>
                  <option value="none">No Frame</option>
                </select>
              </label>
            </div>
            <div style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;">
              <label>Frame Background
                <input id="biemQrPadBg" type="color" value="#ffffff" style="display:block;height:34px;width:72px;margin-top:4px;border:none;cursor:pointer;" />
              </label>
              <button id="biemQrClear" type="button" style="padding:8px 12px;border-radius:6px;border:1px solid rgba(128,128,128,0.35);background:transparent;color:inherit;cursor:pointer;">Clear Logo</button>
              <button id="biemQrDl" type="button" style="padding:8px 16px;border-radius:6px;border:none;background:#18a058;color:#fff;font-weight:600;cursor:pointer;margin-left:auto;">Download Logo QR (PNG)</button>
            </div>
          </div>
        </div>
      `;
      card.parentElement.appendChild(panel);

      panel.querySelector("#biemQrLogo").addEventListener("change", (e) => {
        const f = e.target.files[0];
        if (!f) { logoImg = null; drawPreview(); return; }
        const img = new Image();
        img.onload = () => { logoImg = img; drawPreview(); };
        img.src = URL.createObjectURL(f);
      });
      panel.querySelector("#biemQrSize").addEventListener("input", (e) => {
        panel.querySelector("#biemQrSizeLbl").textContent = e.target.value + "%";
        drawPreview();
      });
      panel.querySelector("#biemQrShape").addEventListener("change", drawPreview);
      panel.querySelector("#biemQrPadBg").addEventListener("input", drawPreview);
      panel.querySelector("#biemQrClear").addEventListener("click", () => {
        logoImg = null;
        panel.querySelector("#biemQrLogo").value = "";
        drawPreview();
      });
      panel.querySelector("#biemQrDl").addEventListener("click", () => {
        const a = document.createElement("a");
        a.download = "custom-logo-qr.png";
        a.href = panel.querySelector("#biemQrCanvas").toDataURL("image/png");
        a.click();
      });
    }

    if (qrImg.src !== lastQrSrc) {
      lastQrSrc = qrImg.src;
      if (qrImg.complete) drawPreview();
      else qrImg.addEventListener("load", drawPreview, { once: true });
    }
  }

  function scheduleCheck() {
    clearTimeout(timer);
    timer = setTimeout(ensurePanel, 120);
  }

  const origPush = history.pushState;
  history.pushState = function () { origPush.apply(this, arguments); lastQrSrc = ""; scheduleCheck(); };
  const origReplace = history.replaceState;
  history.replaceState = function () { origReplace.apply(this, arguments); lastQrSrc = ""; scheduleCheck(); };
  window.addEventListener("popstate", () => { lastQrSrc = ""; scheduleCheck(); });

  const obs = new MutationObserver(scheduleCheck);
  obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["src"] });
  scheduleCheck();
})();
