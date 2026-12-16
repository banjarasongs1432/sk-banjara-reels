
const COOKIE = "sk_admin_session";
const SESSION_SECONDS = 60 * 60 * 8;

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function getKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSession(secret) {
  const payload = toBase64Url(
    new TextEncoder().encode(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS
    }))
  );

  const key = await getKey(secret);
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload)
  );

  return payload + "." + toBase64Url(new Uint8Array(signature));
}

async function validSession(request, secret) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)"));
    if (!match) return false;

    const parts = match[1].split(".");
    if (parts.length !== 2) return false;

    const key = await getKey(secret);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[0]))
    );

    return Number.isInteger(payload.exp) &&
      payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store", ...headers }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/login" && request.method === "POST") {
      if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
        return json({ success: false, message: "Server setup incomplete" }, 500);
      }

      let data;
      try {
        data = await request.json();
      } catch {
        return json({ success: false, message: "Invalid request" }, 400);
      }

      if (
        typeof data.username !== "string" ||
        typeof data.password !== "string" ||
        data.username !== env.ADMIN_USERNAME ||
        data.password !== env.ADMIN_PASSWORD
      ) {
        return json({ success: false, message: "Invalid username or password" }, 401);
      }

      const session = await createSession(env.SESSION_SECRET);

      return json(
        { success: true, message: "Login successful" },
        200,
        {
          "Set-Cookie": `${COOKIE}=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}`
        }
      );
    }

    if (url.pathname === "/api/logout" && request.method === "POST") {
      return json(
        { success: true },
        200,
        {
          "Set-Cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
        }
      );
    }

    if (url.pathname === "/api/me" && request.method === "GET") {
      if (!env.SESSION_SECRET || !(await validSession(request, env.SESSION_SECRET))) {
        return json({ authenticated: false }, 401);
      }
      return json({ authenticated: true });
    }

    return env.ASSETS.fetch(request);
  }
};
