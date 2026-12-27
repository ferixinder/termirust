// Proves that somebody knows the password without sending it. This takes a few seconds, so it
// runs beside the page.
import init, { Login } from "/signin.js";

async function post(path, body) {
  const answer = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body,
  });
  if (answer.ok) {
    return new Uint8Array(await answer.arrayBuffer());
  }
  // The server does not say whether the name or the password was wrong.
  const reasons = { 401: "wrong", 403: "address", 404: "off", 429: "busy" };
  throw new Error(reasons[answer.status] ?? "failed");
}

const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

onmessage = async ({ data }) => {
  try {
    await init({ module_or_path: "/signin.wasm" });
    const login = new Login(data.name, data.password);
    const answer = await post("/web/login", login.request());
    const done = login.finish(answer);
    await post(`/web/login/${hex(done.subarray(0, 16))}`, done.slice(16));
    postMessage("done");
  } catch (error) {
    const known = ["wrong", "address", "off", "busy"];
    postMessage(known.includes(error.message) ? error.message : "failed");
  }
};
