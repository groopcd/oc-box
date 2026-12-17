// Only the reserved pre-native document runs this module; stock is unchanged.
const notice = document.getElementById("studio-opening");
const originPattern = /^(https?):\/\/(manager|native)\.([0-9a-f]{32})\.localhost:[1-9][0-9]{0,4}$/u;
const word32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u;
const word = value => typeof value === "string" && word32.exec(value)?.[0] === value;
const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
  .replaceAll("/", "_").replace(/=+$/u, "");
const decode = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/") + "="),
  byte => byte.charCodeAt(0));
const hmac256 = { name: "HMAC", hash: "SHA-256" };
const input = (domain, ...parts) =>
  Uint8Array.from([...new TextEncoder().encode(domain), ...parts.flatMap(part => [...part])]);

function submit(target, fields) {
  const form = document.createElement("form");
  form.method = "post";
  form.action = target;
  for (const [name, value] of fields) {
    const field = document.createElement("input");
    field.type = "hidden";
    field.name = name;
    field.value = value;
    form.append(field);
  }
  document.body.append(form);
  form.submit(); // A bounded mount proof, never a draft or Send.
}

async function nonce(response, path, check) {
  check();
  if (response.status !== 200 || response.type !== "basic" || response.redirected ||
      response.url !== path || response.headers.get("content-type") !== "text/plain" ||
      response.headers.get("content-length") !== "43" ||
      response.headers.get("cache-control") !== "no-store" || !response.body) throw new TypeError();
  const buffer = new Uint8Array(43), reader = response.body.getReader();
  let length = 0, ended = false;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      check();
      if (done) {
        ended = true;
        const result = String.fromCharCode(...buffer);
        if (length !== 43 || !word(result)) throw new TypeError();
        return result;
      }
      if (!value.byteLength || value.byteLength > 43 - length) throw new TypeError();
      buffer.set(value, length);
      length += value.byteLength;
    }
  } finally {
    if (!ended) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function mount() {
  const original = document, origin = location.origin;
  const manager = notice?.dataset.managerOrigin, slot = notice?.dataset.slot;
  const originalNonce = notice?.dataset.original;
  const own = originPattern.exec(origin), parentSite = originPattern.exec(manager);
  const framePath = `${origin}/oc-box/studio/${originalNonce === undefined ? "frame" : "original-frame"}`;
  const mountPath = notice?.dataset.mountPath;
  const route = `/server/${encode(new TextEncoder().encode(origin))}/session/`;
  const root = mountPath?.slice(route.length);
  if (!isSecureContext || !own || own[0] !== origin || own[2] !== "native" ||
      !parentSite || parentSite[0] !== manager || parentSite[2] !== "manager" ||
      own[1] !== parentSite[1] || own[3] !== parentSite[3] ||
      window.parent === window || window.parent !== window.top || location.href !== framePath ||
      (mountPath !== "/" && (!mountPath?.startsWith(route) ||
        /^ses[A-Za-z0-9_-]{1,125}$/u.exec(root)?.[0] !== root)) ||
      (originalNonce === undefined ? !word(slot) : !word(originalNonce) || mountPath === "/") ||
      navigator.serviceWorker?.controller) throw new TypeError();
  const parent = window.parent;
  const controller = new AbortController();
  const deadline = performance.now() + 20000;
  const abort = () => controller.abort();
  const timer = setTimeout(abort, 20000);
  window.addEventListener("pagehide", abort, { once: true });
  const check = () => {
    if (controller.signal.aborted || performance.now() >= deadline || document !== original ||
        location.href !== framePath || window.parent !== parent || !notice.isConnected ||
        navigator.serviceWorker?.controller) throw new TypeError();
  };
  const post = (url, body, redirect = "error") => {
    check();
    return fetch(url, {
      method: "POST", credentials: "same-origin", mode: "same-origin", redirect,
      cache: "no-store", referrerPolicy: "origin", signal: controller.signal,
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    });
  };
  try {
    if (originalNonce !== undefined) {
      const proof = await new Promise((resolve, reject) => {
        function clean() {
          window.removeEventListener("message", hear);
          controller.signal.removeEventListener("abort", cancel);
        }
        function cancel() { clean(); reject(new TypeError()); }
        function hear(event) {
          if (event.isTrusted && event.source === parent && event.origin === manager &&
              event.data?.originalNonce === originalNonce && word(event.data?.originalProof)) {
            clean();
            resolve(event.data.originalProof);
          }
        }
        window.addEventListener("message", hear);
        controller.signal.addEventListener("abort", cancel, { once: true });
        parent.postMessage({ originalNonce }, manager);
      });
      check();
      const target = new URL(mountPath, origin);
      if (notice.dataset.rune === "true") {
        // The native client omits cookies from API requests. Give it a proof
        // scoped to this verified Studio mount, never the upstream credential.
        const digest = await crypto.subtle.digest("SHA-256",
          input("oc-box/studio-manager/rune-view/v1\0", decode(proof)));
        check();
        // Rune resolves its preloads and server against this root document.
        target.pathname = "/";
        target.search = new URLSearchParams({ session: root }).toString();
        target.hash = `token=rune-${encode(new Uint8Array(digest))}`;
      }
      submit(target.href, [["challenge", originalNonce], ["proof", proof]]);
      return;
    }
    const opening = crypto.getRandomValues(new Uint8Array(32)), slotBytes = decode(slot);
    let openingWord, key, commitment;
    try {
      key = await crypto.subtle.importKey("raw", opening, hmac256, false, ["sign"]);
      commitment = encode(new Uint8Array(await crypto.subtle.digest("SHA-256",
        input("studio-tab-fixture/v1/frame\0", slotBytes, opening))));
      openingWord = encode(opening);
    } finally { opening.fill(0); }
    check();
    const bound = new Promise((resolve, reject) => {
      function clean() {
        window.removeEventListener("message", hear);
        controller.signal.removeEventListener("abort", cancel);
      }
      function cancel() { clean(); reject(new TypeError()); }
      function hear(event) {
        if (event.isTrusted && event.source === parent && event.origin === manager &&
            event.data?.slot === slot && word(event.data?.binding)) {
          const view = event.data.view ?? "stock";
          if (view === "stock" || view === "chat") {
            clean();
            resolve({ binding: event.data.binding, view });
          }
        }
      }
      window.addEventListener("message", hear);
      controller.signal.addEventListener("abort", cancel, { once: true });
    });
    parent.postMessage({ slot, commitment }, manager);
    const { binding, view } = await bound;
    const redemption = post(framePath, `binding=${binding}&opening=${openingWord}`, "manual");
    openingWord = null;
    const redeemed = await redemption;
    check();
    if (redeemed.type !== "opaqueredirect" || redeemed.status !== 0) throw new TypeError();

    const challengePath = `${origin}/oc-box/studio/before-mount/challenge`;
    const challenge = await nonce(await post(challengePath, `slot=${slot}`), challengePath, check);
    const proof = encode(new Uint8Array(await crypto.subtle.sign("HMAC", key,
      input("oc-box/studio-manager/before-mount/v1\0", slotBytes, decode(challenge)))));
    key = null;
    check();
    if (view === "chat") {
      const path = `${origin}/oc-box/studio/before-mount/confirm`;
      const reply = await post(path, `challenge=${challenge}&proof=${proof}`);
      check();
      if (reply.status !== 204 || reply.type !== "basic" || reply.redirected || reply.url !== path ||
          reply.headers.get("cache-control") !== "no-store" || reply.headers.has("content-length") ||
          reply.headers.has("content-type")) throw new TypeError();
      parent.postMessage({ slot, chatReady: true }, manager);
      return;
    }
    submit(`${origin}${mountPath}`, [["challenge", challenge], ["proof", proof]]);
  } finally {
    abort();
    clearTimeout(timer);
    window.removeEventListener("pagehide", abort);
  }
}

void mount().catch(() => {
  if (notice?.isConnected) notice.textContent = "The original workspace launch could not be verified.";
});
