(async () => {
  const inv = window.__TAURI_INTERNALS__.invoke;
  const folder = (name, parentId = null) => inv("save_folder", { input: { id: null, name, parentId } });
  const entry = (name, parentId, user, pw, extra = [], rules = [], notes = null) =>
    inv("save_entry", { input: { id: null, name, parentId, template: "generic",
      fields: [{ key: "username", value: user }, ...extra.map(([key, value]) => ({ key, value }))],
      notes, secretPolicy: "store", secrets: { password: pw }, removedSecrets: [], windowRules: rules, autoType: "standard" } });
  const work = await folder("İş");
  await entry("Jira", work, "d.kara@sirket.example", "Xk7!mP2#qL9v", [["url", "https://jira.sirket.example"]], [{ process: "msedge.exe", title: "Jira*" }]);
  await entry("Şirket VPN", work, "dkara", "Rt4$wN8@zB1c", [], [], "Bağlanmadan önce doğrulama uygulamasını açın.");
  await entry("Uzak Masaüstü – Dosya sunucusu", work, "dkara@sirket.local", "Hy6^dF3*vM5s");
  await entry("İş e-postası", work, "d.kara@sirket.example", "Pq2&jS9!kD4w");
  const servers = await folder("Sunucular");
  await entry("Web sunucusu (SSH)", servers, "deploy", "Bv8#cX1$nM6p", [["host", "web01.sirket.example"]]);
  await entry("Veritabanı – Canlı", servers, "app_ro", "Zm3@gH7^tR2y", [["host", "db01.sirket.example"]]);
  await entry("Yedekleme paneli", servers, "admin", "Wc5!pL8&qN3x");
  const own = await folder("Kişisel");
  await entry("GitHub", own, "dkara", "Lt9*eW2!sP7h", [["url", "https://github.com"]]);
  await entry("E-posta", own, "d.kara@example.com", "Gj4^rT8@xC1n");
  await entry("Ev modemi", own, "admin", "Fs1$yK6#mV9b");
  return "ok";
})()
