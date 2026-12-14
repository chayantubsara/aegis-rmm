(function () {
  const ua = navigator.userAgent || "";
  const isAndroid = /Android/i.test(ua);
  const isWindows = /Windows/i.test(ua);

  const detectedText = document.getElementById("detected-text");
  const primaryBtn = document.getElementById("primary-download-btn");
  const winCard = document.getElementById("card-windows");
  const apkCard = document.getElementById("card-android");

  if (isAndroid) {
    detectedText.textContent = "ตรวจพบระบบปฏิบัติการ Android — แนะนำไฟล์ .APK";
    primaryBtn.textContent = "ดาวน์โหลด Aegis-RMM-Android.apk";
    primaryBtn.setAttribute("href", "/download/Aegis-RMM-Android.apk");
    apkCard?.classList.add("recommended");
  } else if (isWindows) {
    detectedText.textContent = "ตรวจพบระบบปฏิบัติการ Windows — แนะนำตัวติดตั้ง .EXE";
    primaryBtn.textContent = "ดาวน์โหลด Aegis-RMM-Setup.exe";
    primaryBtn.setAttribute("href", "/download/Aegis-RMM-Setup.exe");
    winCard?.classList.add("recommended");
  } else {
    detectedText.textContent = "เลือกแพลตฟอร์มที่ต้องการดาวน์โหลดด้านล่าง (Windows / Android)";
  }

  // Load live release metadata from Cloudflare R2 manifest if available
  fetch("/download/manifest.json")
    .then((r) => (r.ok ? r.json() : null))
    .then((m) => {
      if (!m) return;
      if (m.windows?.size_mb) {
        const el = document.getElementById("win-size");
        if (el) el.textContent = `Size: ${m.windows.size_mb} MB · R2 Verified`;
      }
      if (m.android?.size_mb) {
        const el = document.getElementById("apk-size");
        if (el) el.textContent = `Size: ${m.android.size_mb} MB · R2 Verified`;
      }
    })
    .catch(() => {});
})();
