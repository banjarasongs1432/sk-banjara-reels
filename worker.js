
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/login" && request.method === "POST") {
      const data = await request.json();

      const valid =
        data.username === env.ADMIN_USERNAME &&
        data.password === env.ADMIN_PASSWORD;

      if (!valid) {
        return Response.json(
          { success: false, message: "Invalid login" },
          { status: 401 }
        );
      }

      return Response.json({
        success: true,
        message: "Credentials verified"
      });
    }

    return env.ASSETS.fetch(request);
  }
};
