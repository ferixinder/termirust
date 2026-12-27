const texts = {
  en: {
    login: "Sign in",
    loginHint: "Use the user name and password that you set in termirust, in the sync settings of a connected computer.",
    name: "User name",
    password: "Password",
    working: "Checking the password on this device. This takes a few seconds…",
    logout: "Sign out",
    other: "Türkçe",
    computers: "Computers",
    computersHint: "A locked computer can no longer sync. It keeps what it already has. To delete your hosts there too, remove it in termirust, in the sync settings of another computer. Then set a new password.",
    unnamed: "Unnamed computer",
    seen: (time) => `Last connected ${time}`,
    never: "Not connected since the server was updated",
    locked: "Locked",
    lock: "Lock",
    unlock: "Unlock",
    lockAsk: (name) => `Lock “${name}”? It can no longer sync until you unlock it.`,
    space: (size) => `Encrypted data on the server: ${size}`,
    accounts: "Accounts",
    places: (count, limit) => `${count} of ${limit} accounts`,
    noName: "Account without a password",
    you: "You",
    adminMark: "Admin",
    count: (count) => (count === 1 ? "1 computer" : `${count} computers`),
    disable: "Lock out",
    enable: "Let in",
    disableAsk: (name) => `Lock out “${name}”? None of their computers can sync until you let them in again. Their data stays.`,
    enroll: "Create setup code",
    codeHint: "This code creates one new account and works for 15 minutes. Enter it in termirust under “Set up a new server”. Whoever has it can use it.",
    copy: "Copy",
    copied: "Copied",
    version: (version) => `Server version ${version}. The server cannot read your hosts, passwords and keys.`,
    wrong: "The user name or the password is wrong.",
    address: "Open this page at the address that is configured for the server.",
    off: "Nobody can sign in with a password on this server.",
    busy: "Too many tries. Wait a minute and try again.",
    failed: "That did not work. Check the connection and try again.",
    ended: "You were signed out. Sign in again.",
  },
  tr: {
    login: "Giriş yap",
    loginHint: "Bağlı bir bilgisayarda, termirust'ın eşitleme ayarlarında belirlediğin kullanıcı adı ve parolayı kullan.",
    name: "Kullanıcı adı",
    password: "Parola",
    working: "Parola bu cihazda denetleniyor. Bu birkaç saniye sürer…",
    logout: "Çıkış yap",
    other: "English",
    computers: "Bilgisayarlar",
    computersHint: "Kilitlenen bilgisayar artık eşitlenemez. Ona daha önce gelenler orada kalır. Hostların oradan da silinsin istersen başka bir bilgisayarda termirust'ın eşitleme ayarlarından onu çıkar, sonra yeni bir parola belirle.",
    unnamed: "Adsız bilgisayar",
    seen: (time) => `Son bağlantı: ${time}`,
    never: "Sunucu güncellendiğinden beri bağlanmadı",
    locked: "Kilitli",
    lock: "Kilitle",
    unlock: "Kilidi aç",
    lockAsk: (name) => `“${name}” kilitlensin mi? Kilidini açana kadar eşitlenemez.`,
    space: (size) => `Sunucudaki şifreli veri: ${size}`,
    accounts: "Hesaplar",
    places: (count, limit) => `${limit} hesaptan ${count} tanesi kullanılıyor`,
    noName: "Parolası olmayan hesap",
    you: "Sen",
    adminMark: "Yönetici",
    count: (count) => `${count} bilgisayar`,
    disable: "Hesabı kilitle",
    enable: "Kilidi aç",
    disableAsk: (name) => `“${name}” hesabı kilitlensin mi? Kilidini açana kadar hiçbir bilgisayarı eşitlenemez. Verileri silinmez.`,
    enroll: "Kurulum kodu oluştur",
    codeHint: "Bu kod bir yeni hesap açar ve 15 dakika geçerlidir. termirust'ta “Yeni sunucu kur” bölümüne gir. Kodu bilen herkes kullanabilir.",
    copy: "Kopyala",
    copied: "Kopyalandı",
    version: (version) => `Sunucu sürümü ${version}. Sunucu hostlarını, parolalarını ve anahtarlarını okuyamaz.`,
    wrong: "Kullanıcı adı veya parola yanlış.",
    address: "Bu sayfayı sunucunun ayarlarındaki adresle aç.",
    off: "Bu sunucuda parolayla giriş kapalı.",
    busy: "Çok fazla deneme yapıldı. Bir dakika bekleyip yeniden dene.",
    failed: "Olmadı. Bağlantıyı denetleyip yeniden dene.",
    ended: "Oturumun kapandı. Yeniden giriş yap.",
  },
};

const get = (id) => document.getElementById(id);
const wanted = localStorage.getItem("language") ?? navigator.language.slice(0, 2);
let language = wanted === "tr" ? "tr" : "en";
let state = null;
let problem = null;
const text = (key, ...values) => {
  const found = texts[language][key];
  return typeof found === "function" ? found(...values) : found;
};

function show(message) {
  problem = message;
  get("message").hidden = !message;
  get("message").textContent = message ? text(message) : "";
}

async function ask(path, body) {
  let answer;
  try {
    answer = await fetch(path, body === undefined ? {} : {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("failed");
  }
  if (answer.ok) {
    return answer.status === 204 ? null : answer.json();
  }
  throw new Error({ 401: "ended", 403: "address", 429: "busy" }[answer.status] ?? "failed");
}

function size(bytes) {
  const [value, unit] = bytes < 1024 * 1024 ? [bytes / 1024, "KiB"] : [bytes / 1024 / 1024, "MiB"];
  const digits = { maximumFractionDigits: value < 10 ? 1 : 0 };
  return `${value.toLocaleString(language, digits)} ${unit}`;
}

function seen(time) {
  if (time === null) {
    return text("never");
  }
  const style = { dateStyle: "medium", timeStyle: "short" };
  return text("seen", new Date(time * 1000).toLocaleString(language, style));
}

// Names come from others, so they are only ever set as text.
function row(title, marks, detail, button) {
  const item = document.createElement("li");
  const content = document.createElement("div");
  const head = document.createElement("div");
  head.className = "title";
  head.textContent = title;
  for (const [label, isGood] of marks) {
    const mark = document.createElement("span");
    mark.className = isGood ? "mark good" : "mark";
    mark.textContent = label;
    head.append(mark);
  }
  const line = document.createElement("div");
  line.className = "muted";
  line.textContent = detail;
  content.append(head, line);
  item.append(content);
  if (button) {
    const element = document.createElement("button");
    element.type = "button";
    element.textContent = button.label;
    element.setAttribute("aria-label", `${button.label}: ${title}`);
    element.addEventListener("click", () => act(element, button.work));
    item.append(element);
  }
  return item;
}

async function act(button, work) {
  button.disabled = true;
  show(null);
  try {
    await work();
  } catch (error) {
    fail(error);
  } finally {
    button.disabled = false;
  }
}

function fail(error) {
  if (error.message === "ended") {
    state = null;
    render();
  }
  show(error.message in texts.en ? error.message : "failed");
}

async function load() {
  state = await ask("/web/state");
  render();
}

function computer({ id, name, seen: time, locked }) {
  const title = name || `${text("unnamed")} (${id.slice(0, 8)})`;
  return row(title, locked ? [[text("locked"), false]] : [], seen(time), {
    label: text(locked ? "unlock" : "lock"),
    work: async () => {
      if (locked || confirm(text("lockAsk", title))) {
        await ask("/web/lock", { device: id, locked: !locked });
        await load();
      }
    },
  });
}

function account(each) {
  const { id, disabled } = each;
  const title = each.name ?? `${text("noName")} (${id.slice(0, 8)})`;
  const isOwn = id === state.id;
  const marks = [];
  if (isOwn) marks.push([text("you"), true]);
  if (each.admin) marks.push([text("adminMark"), true]);
  if (disabled) marks.push([text("locked"), false]);
  const detail = [text("count", each.computers), size(each.bytes), seen(each.seen)].join(" · ");
  return row(title, marks, detail, isOwn ? null : {
    label: text(disabled ? "enable" : "disable"),
    work: async () => {
      if (disabled || confirm(text("disableAsk", title))) {
        await ask("/web/account", { account: id, disabled: !disabled });
        await load();
      }
    },
  });
}

function render() {
  document.documentElement.lang = language;
  for (const element of document.querySelectorAll("[data-text]")) {
    element.textContent = text(element.dataset.text);
  }
  get("language").textContent = text("other");
  show(problem);
  get("login").hidden = state !== null;
  get("panel").hidden = state === null;
  get("logout").hidden = state === null;
  get("who").textContent = state?.name ?? "";
  if (!state) {
    get("code").hidden = true;
    get("value").value = "";
    // Whoever comes next must not find it.
    for (const id of ["computers", "accounts", "space", "places"]) {
      get(id).replaceChildren();
    }
    return;
  }
  get("computers").replaceChildren(...state.computers.map(computer));
  get("space").textContent = text("space", size(state.bytes));
  get("version").textContent = text("version", state.version);
  get("admin").hidden = !state.accounts;
  get("accounts").replaceChildren();
  if (state.accounts) {
    get("places").textContent = text("places", state.accounts.length, state.limit);
    get("accounts").replaceChildren(...state.accounts.map(account));
  }
}

function prove(name, password) {
  return new Promise((resolve, reject) => {
    const worker = new Worker("/worker.js", { type: "module" });
    const end = (result) => {
      worker.terminate();
      result === "done" ? resolve() : reject(new Error(result));
    };
    worker.onmessage = ({ data }) => end(data);
    worker.onerror = () => end("failed");
    worker.postMessage({ name, password });
  });
}

get("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = get("password");
  get("submit").disabled = true;
  get("working").hidden = false;
  show(null);
  try {
    await prove(get("name").value.trim(), password.value);
    password.value = "";
    await load();
  } catch (error) {
    fail(error);
    password.select();
  } finally {
    get("submit").disabled = false;
    get("working").hidden = true;
  }
});

get("logout").addEventListener("click", ({ target }) =>
  act(target, async () => {
    await ask("/web/logout", {});
    state = null;
    render();
  }));

get("enroll").addEventListener("click", ({ target }) =>
  act(target, async () => {
    get("value").value = (await ask("/web/enroll", {})).code;
    get("copy").textContent = text("copy");
    get("code").hidden = false;
  }));

get("copy").addEventListener("click", ({ target }) =>
  act(target, async () => {
    await navigator.clipboard.writeText(get("value").value);
    target.textContent = text("copied");
  }));

get("language").addEventListener("click", () => {
  language = language === "tr" ? "en" : "tr";
  localStorage.setItem("language", language);
  render();
});

// Whoever has signed in before comes back to the panel.
load().catch((error) => {
  state = null;
  render();
  if (error.message !== "ended") {
    show(error.message);
  }
});
