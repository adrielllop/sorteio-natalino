// server/_core/index.ts
import "dotenv/config";
import express2 from "express";
import { createServer } from "http";
import { createExpressMiddleware } from "@trpc/server/adapters/express";

// shared/const.ts
var COOKIE_NAME = "webdev_app_session";
var ONE_YEAR_MS = 1e3 * 60 * 60 * 24 * 365;
var AXIOS_TIMEOUT_MS = 3e4;
var UNAUTHED_ERR_MSG = "Please login (10001)";
var NOT_ADMIN_ERR_MSG = "You do not have required permission (10002)";
var OAUTH_STATE_COOKIE = "__Host-oauth_state";
var decodeOAuthState = (state) => {
  let decoded;
  try {
    decoded = atob(state);
  } catch {
    return { redirectUri: "" };
  }
  try {
    const parsed = JSON.parse(decoded);
    if (parsed && typeof parsed.redirectUri === "string") return parsed;
  } catch {
  }
  return { redirectUri: decoded };
};

// server/_core/oauth.ts
import { parse as parseCookieHeader2 } from "cookie";

// server/db.ts
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/mysql2";
import mysql from "mysql2/promise";

// drizzle/schema.ts
import { int, mysqlEnum, mysqlTable, text, timestamp, varchar } from "drizzle-orm/mysql-core";
var users = mysqlTable("users", {
  /**
   * Surrogate primary key. Auto-incremented numeric value managed by the database.
   * Use this for relations between tables.
   */
  id: int("id").autoincrement().primaryKey(),
  /** Manus OAuth identifier (openId) returned from the OAuth callback. Unique per user. */
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull()
});

// server/_core/env.ts
var ENV = {
  get appId() {
    return process.env.MANUS_PROJECT_ID ?? "";
  },
  get cookieSecret() {
    return process.env.MANUS_JWT_SECRET ?? "";
  },
  get databaseUrl() {
    return process.env.DATABASE_URL ?? "";
  },
  get oAuthServerUrl() {
    return process.env.MANUS_OAUTH_API_URL ?? "";
  },
  // Preserve the legacy hint when supplied; otherwise roles remain application data.
  get ownerOpenId() {
    return process.env.OWNER_OPEN_ID ?? "";
  },
  get isProduction() {
    return process.env.NODE_ENV === "production";
  },
  get forgeApiUrl() {
    return process.env.MANUS_API_URL ?? "";
  },
  get forgeApiKey() {
    return process.env.MANUS_API_KEY ?? "";
  }
};

// server/db.ts
var IDLE_TIMEOUT_MS = 24e4;
var CONNECTION_LOST_CODES = /* @__PURE__ */ new Set(["PROTOCOL_CONNECTION_LOST", "ECONNRESET", "EPIPE"]);
function isConnectionLost(error) {
  const code = error?.code;
  return typeof code === "string" && CONNECTION_LOST_CODES.has(code);
}
function isReadStatement(query) {
  const sql = typeof query === "string" ? query : query?.sql;
  return typeof sql === "string" && /^\s*(select|show)\b/i.test(sql);
}
function createDb(uri) {
  const pool = mysql.createPool({
    uri,
    connectionLimit: 10,
    // mysql2 closes idle connections only when maxIdle is below connectionLimit.
    maxIdle: 5,
    idleTimeout: IDLE_TIMEOUT_MS
  });
  for (const method of ["query", "execute"]) {
    const run = pool[method].bind(pool);
    const runWithRetry = async (...args) => {
      try {
        return await run(...args);
      } catch (error) {
        if (!isReadStatement(args[0]) || !isConnectionLost(error)) throw error;
        return run(...args);
      }
    };
    Object.assign(pool, { [method]: runWithRetry });
  }
  return drizzle(pool);
}
var _db = null;
async function getDb() {
  if (!_db && process.env.DATABASE_URL) {
    try {
      _db = createDb(process.env.DATABASE_URL);
    } catch (error) {
      console.warn("[Database] Failed to connect:", error);
      _db = null;
    }
  }
  return _db;
}
async function upsertUser(user) {
  if (!user.openId) {
    throw new Error("User openId is required for upsert");
  }
  const db = await getDb();
  if (!db) {
    throw new Error("Database is not available");
  }
  try {
    const values = {
      openId: user.openId
    };
    const updateSet = {};
    const textFields = ["name", "email", "loginMethod"];
    const assignNullable = (field) => {
      const value = user[field];
      if (value === void 0) return;
      const normalized = value ?? null;
      values[field] = normalized;
      updateSet[field] = normalized;
    };
    textFields.forEach(assignNullable);
    if (user.lastSignedIn !== void 0) {
      values.lastSignedIn = user.lastSignedIn;
      updateSet.lastSignedIn = user.lastSignedIn;
    }
    if (user.role !== void 0) {
      values.role = user.role;
      updateSet.role = user.role;
    } else if (user.openId === ENV.ownerOpenId) {
      values.role = "admin";
      updateSet.role = "admin";
    }
    if (!values.lastSignedIn) {
      values.lastSignedIn = /* @__PURE__ */ new Date();
    }
    if (Object.keys(updateSet).length === 0) {
      updateSet.lastSignedIn = /* @__PURE__ */ new Date();
    }
    await db.insert(users).values(values).onDuplicateKeyUpdate({
      set: updateSet
    });
  } catch (error) {
    console.error("[Database] Failed to upsert user:", error);
    throw error;
  }
}
async function getUserByOpenId(openId) {
  const db = await getDb();
  if (!db) {
    console.warn("[Database] Cannot get user: database not available");
    return void 0;
  }
  const result = await db.select().from(users).where(eq(users.openId, openId)).limit(1);
  return result.length > 0 ? result[0] : void 0;
}

// server/_core/cookies.ts
function getSessionCookieOptions(_req) {
  return { httpOnly: true, path: "/", sameSite: "none", secure: true };
}

// shared/_core/errors.ts
var HttpError = class extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
    this.name = "HttpError";
  }
};
var ForbiddenError = (msg) => new HttpError(403, msg);

// server/_core/sdk.ts
import axios from "axios";
import { parse as parseCookieHeader } from "cookie";
import { SignJWT, jwtVerify } from "jose";
var isNonEmptyString = (value) => typeof value === "string" && value.length > 0;
var EXCHANGE_TOKEN_PATH = `/webdev.v1.WebDevAuthPublicService/ExchangeToken`;
var GET_USER_INFO_PATH = `/webdev.v1.WebDevAuthPublicService/GetUserInfo`;
var GET_USER_INFO_WITH_JWT_PATH = `/webdev.v1.WebDevAuthPublicService/GetUserInfoWithJwt`;
var OAuthService = class {
  constructor(client) {
    this.client = client;
    console.log("[OAuth] Initialized with baseURL:", ENV.oAuthServerUrl);
    if (!ENV.oAuthServerUrl) {
      console.error(
        "[OAuth] ERROR: MANUS_OAUTH_API_URL is not configured! Set MANUS_OAUTH_API_URL environment variable."
      );
    }
  }
  decodeState(state) {
    return decodeOAuthState(state).redirectUri;
  }
  async getTokenByCode(code, state) {
    const payload = {
      clientId: ENV.appId,
      grantType: "authorization_code",
      code,
      redirectUri: this.decodeState(state)
    };
    const { data } = await this.client.post(
      EXCHANGE_TOKEN_PATH,
      payload
    );
    return data;
  }
  async getUserInfoByToken(token) {
    const { data } = await this.client.post(
      GET_USER_INFO_PATH,
      {
        accessToken: token.accessToken
      }
    );
    return data;
  }
};
var createOAuthHttpClient = () => axios.create({
  baseURL: ENV.oAuthServerUrl,
  timeout: AXIOS_TIMEOUT_MS
});
var SDKServer = class {
  client;
  oauthService;
  constructor(client = createOAuthHttpClient()) {
    this.client = client;
    this.oauthService = new OAuthService(this.client);
  }
  deriveLoginMethod(platforms, fallback) {
    if (fallback && fallback.length > 0) return fallback;
    if (!Array.isArray(platforms) || platforms.length === 0) return null;
    const set = new Set(
      platforms.filter((p) => typeof p === "string")
    );
    if (set.has("REGISTERED_PLATFORM_EMAIL")) return "email";
    if (set.has("REGISTERED_PLATFORM_GOOGLE")) return "google";
    if (set.has("REGISTERED_PLATFORM_APPLE")) return "apple";
    if (set.has("REGISTERED_PLATFORM_MICROSOFT") || set.has("REGISTERED_PLATFORM_AZURE"))
      return "microsoft";
    if (set.has("REGISTERED_PLATFORM_GITHUB")) return "github";
    const first = Array.from(set)[0];
    return first ? first.toLowerCase() : null;
  }
  /**
   * Exchange OAuth authorization code for access token
   * @example
   * const tokenResponse = await sdk.exchangeCodeForToken(code, state);
   */
  async exchangeCodeForToken(code, state) {
    return this.oauthService.getTokenByCode(code, state);
  }
  /**
   * Get user information using access token
   * @example
   * const userInfo = await sdk.getUserInfo(tokenResponse.accessToken);
   */
  async getUserInfo(accessToken) {
    const data = await this.oauthService.getUserInfoByToken({
      accessToken
    });
    const loginMethod = this.deriveLoginMethod(
      data?.platforms,
      data?.platform ?? data.platform ?? null
    );
    return {
      ...data,
      platform: loginMethod,
      loginMethod
    };
  }
  parseCookies(cookieHeader) {
    if (!cookieHeader) {
      return /* @__PURE__ */ new Map();
    }
    const parsed = parseCookieHeader(cookieHeader);
    return new Map(Object.entries(parsed));
  }
  getSessionSecret() {
    const secret = ENV.cookieSecret;
    if (!secret) throw new Error("MANUS_JWT_SECRET is unavailable");
    return new TextEncoder().encode(secret);
  }
  /**
   * Create a session token for a Manus user openId
   * @example
   * const sessionToken = await sdk.createSessionToken(userInfo.openId);
   */
  async createSessionToken(openId, options = {}) {
    return this.signSession(
      {
        openId,
        appId: ENV.appId,
        name: options.name || ""
      },
      options
    );
  }
  async signSession(payload, options = {}) {
    const issuedAt = Date.now();
    const expiresInMs = options.expiresInMs ?? ONE_YEAR_MS;
    const expirationSeconds = Math.floor((issuedAt + expiresInMs) / 1e3);
    const secretKey = this.getSessionSecret();
    return new SignJWT({
      openId: payload.openId,
      appId: payload.appId,
      name: payload.name
    }).setProtectedHeader({ alg: "HS256", typ: "JWT" }).setIssuedAt(Math.floor(issuedAt / 1e3)).setExpirationTime(expirationSeconds).sign(secretKey);
  }
  async verifySession(cookieValue2) {
    if (!cookieValue2) {
      console.warn("[Auth] Missing session cookie");
      return null;
    }
    try {
      const secretKey = this.getSessionSecret();
      const { payload } = await jwtVerify(cookieValue2, secretKey, {
        algorithms: ["HS256"]
      });
      const { openId, appId, name } = payload;
      if (!isNonEmptyString(openId) || (!isNonEmptyString(appId) || appId !== ENV.appId) || typeof name !== "string") {
        console.warn("[Auth] Session payload missing required fields");
        return null;
      }
      return {
        openId,
        appId,
        name
      };
    } catch (error) {
      console.warn("[Auth] Session verification failed", String(error));
      return null;
    }
  }
  async getUserInfoWithJwt(jwtToken) {
    const payload = {
      jwtToken,
      projectId: ENV.appId
    };
    const { data } = await this.client.post(
      GET_USER_INFO_WITH_JWT_PATH,
      payload
    );
    const loginMethod = this.deriveLoginMethod(
      data?.platforms,
      data?.platform ?? data.platform ?? null
    );
    return {
      ...data,
      platform: loginMethod,
      loginMethod
    };
  }
  async authenticateRequest(req) {
    const cookies = this.parseCookies(req.headers.cookie);
    let sessionToken = cookies.get(COOKIE_NAME);
    if (!sessionToken && req.path.startsWith("/api/scheduled/")) {
      const ticket = cookies.get("app_session_id");
      const identity = await this.verifySession(ticket);
      if (identity?.openId.startsWith(CRON_OPEN_ID_PREFIX)) sessionToken = ticket;
    }
    if (!sessionToken) {
      const authHeader = req.headers.authorization;
      if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
        sessionToken = authHeader.slice(7);
      }
    }
    const session = await this.verifySession(sessionToken);
    if (!session) {
      throw ForbiddenError("Invalid session cookie");
    }
    if (session.openId.startsWith(CRON_OPEN_ID_PREFIX)) {
      const userInfo = await this.getUserInfoWithJwt(sessionToken ?? "");
      const taskUid = userInfo.taskUid ?? null;
      if (!taskUid) {
        throw ForbiddenError("Cron session missing task_uid");
      }
      return buildCronUser(userInfo);
    }
    const sessionUserId = session.openId;
    const signedInAt = /* @__PURE__ */ new Date();
    let user = await getUserByOpenId(sessionUserId);
    if (!user) {
      try {
        const userInfo = await this.getUserInfoWithJwt(sessionToken ?? "");
        await upsertUser({
          openId: userInfo.openId,
          name: userInfo.name || null,
          email: userInfo.email ?? null,
          loginMethod: userInfo.loginMethod ?? userInfo.platform ?? null,
          lastSignedIn: signedInAt
        });
        user = await getUserByOpenId(userInfo.openId);
      } catch (error) {
        console.error("[Auth] Failed to sync user from OAuth:", error);
        throw ForbiddenError("Failed to sync user info");
      }
    }
    if (!user) {
      throw ForbiddenError("User not found");
    }
    await upsertUser({
      openId: user.openId,
      lastSignedIn: signedInAt
    });
    return user;
  }
};
var CRON_OPEN_ID_PREFIX = "cron_";
function buildCronUser(userInfo) {
  const now = /* @__PURE__ */ new Date();
  return {
    id: -1,
    openId: userInfo.openId,
    name: userInfo.name || "Manus Scheduled Task",
    email: null,
    loginMethod: null,
    role: "user",
    createdAt: now,
    updatedAt: now,
    lastSignedIn: now,
    taskUid: userInfo.taskUid ?? void 0,
    isCron: true
  };
}
var sdk = new SDKServer();

// server/_core/oauth.ts
function getQueryParam(req, key) {
  const value = req.query[key];
  return typeof value === "string" ? value : void 0;
}
function registerOAuthRoutes(app) {
  app.get("/api/oauth/callback", async (req, res) => {
    const code = getQueryParam(req, "code");
    const state = getQueryParam(req, "state");
    if (!code || !state) {
      res.status(400).json({ error: "code and state are required" });
      return;
    }
    const { nonce } = decodeOAuthState(state);
    const expectedNonce = parseCookieHeader2(req.headers.cookie ?? "")[OAUTH_STATE_COOKIE];
    if (!nonce || nonce !== expectedNonce) {
      res.status(403).json({ error: "invalid oauth state" });
      return;
    }
    res.clearCookie(OAUTH_STATE_COOKIE, { path: "/", secure: true, sameSite: "none" });
    try {
      const tokenResponse = await sdk.exchangeCodeForToken(code, state);
      const userInfo = await sdk.getUserInfo(tokenResponse.accessToken);
      if (!userInfo.openId) {
        res.status(400).json({ error: "openId missing from user info" });
        return;
      }
      await upsertUser({
        openId: userInfo.openId,
        name: userInfo.name || null,
        email: userInfo.email ?? null,
        loginMethod: userInfo.loginMethod ?? userInfo.platform ?? null,
        lastSignedIn: /* @__PURE__ */ new Date()
      });
      const sessionToken = await sdk.createSessionToken(userInfo.openId, {
        name: userInfo.name || "",
        expiresInMs: ONE_YEAR_MS
      });
      const cookieOptions = getSessionCookieOptions(req);
      res.cookie(COOKIE_NAME, sessionToken, { ...cookieOptions, maxAge: ONE_YEAR_MS });
      res.redirect(302, "/");
    } catch (error) {
      console.error("[OAuth] Callback failed", error instanceof Error ? error.message : "unknown error");
      res.status(500).json({ error: "OAuth callback failed" });
    }
  });
}

// server/_core/publicConfig.ts
function publicPlatformConfig(env = process.env) {
  return {
    projectId: env.MANUS_PROJECT_ID ?? "",
    oauthPortalUrl: env.MANUS_OAUTH_PORTAL_URL ?? "",
    apiUrl: env.MANUS_API_URL ?? "",
    apiBrowserKey: env.MANUS_API_BROWSER_KEY ?? ""
  };
}
function publicPlatformScript(env = process.env) {
  const json = JSON.stringify(publicPlatformConfig(env)).replaceAll("<", "\\u003c");
  return `window.__MANUS_CONFIG__=${json};`;
}

// server/_core/systemRouter.ts
import { z } from "zod";

// server/_core/notification.ts
import { TRPCError } from "@trpc/server";
var TITLE_MAX_LENGTH = 1200;
var CONTENT_MAX_LENGTH = 2e4;
var trimValue = (value) => value.trim();
var isNonEmptyString2 = (value) => typeof value === "string" && value.trim().length > 0;
var buildEndpointUrl = (baseUrl) => {
  const normalizedBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  return new URL(
    "webdevtoken.v1.WebDevService/SendNotification",
    normalizedBase
  ).toString();
};
var validatePayload = (input) => {
  if (!isNonEmptyString2(input.title)) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Notification title is required."
    });
  }
  if (!isNonEmptyString2(input.content)) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Notification content is required."
    });
  }
  const title = trimValue(input.title);
  const content = trimValue(input.content);
  if (title.length > TITLE_MAX_LENGTH) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: `Notification title must be at most ${TITLE_MAX_LENGTH} characters.`
    });
  }
  if (content.length > CONTENT_MAX_LENGTH) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: `Notification content must be at most ${CONTENT_MAX_LENGTH} characters.`
    });
  }
  return { title, content };
};
async function notifyOwner(payload) {
  const { title, content } = validatePayload(payload);
  if (!ENV.forgeApiUrl) {
    throw new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Notification service URL is not configured."
    });
  }
  if (!ENV.forgeApiKey) {
    throw new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Notification service API key is not configured."
    });
  }
  const endpoint = buildEndpointUrl(ENV.forgeApiUrl);
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        accept: "application/json",
        authorization: `Bearer ${ENV.forgeApiKey}`,
        "content-type": "application/json",
        "connect-protocol-version": "1"
      },
      body: JSON.stringify({ title, content })
    });
    if (!response.ok) {
      const detail = await response.text().catch(() => "");
      console.warn(
        `[Notification] Failed to notify owner (${response.status} ${response.statusText})${detail ? `: ${detail}` : ""}`
      );
      return false;
    }
    return true;
  } catch (error) {
    console.warn("[Notification] Error calling notification service:", error);
    return false;
  }
}

// server/_core/trpc.ts
import { initTRPC, TRPCError as TRPCError2 } from "@trpc/server";
import superjson from "superjson";
var t = initTRPC.context().create({
  transformer: superjson
});
var router = t.router;
var publicProcedure = t.procedure;
var requireUser = t.middleware(async (opts) => {
  const { ctx, next } = opts;
  if (!ctx.user) {
    throw new TRPCError2({ code: "UNAUTHORIZED", message: UNAUTHED_ERR_MSG });
  }
  return next({
    ctx: {
      ...ctx,
      user: ctx.user
    }
  });
});
var protectedProcedure = t.procedure.use(requireUser);
var adminProcedure = t.procedure.use(
  t.middleware(async (opts) => {
    const { ctx, next } = opts;
    if (!ctx.user || ctx.user.role !== "admin") {
      throw new TRPCError2({ code: "FORBIDDEN", message: NOT_ADMIN_ERR_MSG });
    }
    return next({
      ctx: {
        ...ctx,
        user: ctx.user
      }
    });
  })
);

// server/_core/systemRouter.ts
var systemRouter = router({
  health: publicProcedure.input(
    z.object({
      timestamp: z.number().min(0, "timestamp cannot be negative")
    })
  ).query(() => ({
    ok: true
  })),
  notifyOwner: adminProcedure.input(
    z.object({
      title: z.string().min(1, "title is required"),
      content: z.string().min(1, "content is required")
    })
  ).mutation(async ({ input }) => {
    const delivered = await notifyOwner(input);
    return {
      success: delivered
    };
  })
});

// server/routers.ts
var appRouter = router({
  // if you need to use socket.io, read and register route in server/_core/index.ts, all api should start with '/api/' so that the gateway can route correctly
  system: systemRouter,
  auth: router({
    me: publicProcedure.query((opts) => opts.ctx.user),
    logout: publicProcedure.mutation(({ ctx }) => {
      const cookieOptions = getSessionCookieOptions(ctx.req);
      ctx.res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: -1 });
      return {
        success: true
      };
    })
  })
  // TODO: add feature routers here, e.g.
  // todo: router({
  //   list: protectedProcedure.query(({ ctx }) =>
  //     db.getUserTodos(ctx.user.id)
  //   ),
  // }),
});

// server/_core/context.ts
async function createContext(opts) {
  let user = null;
  try {
    user = await sdk.authenticateRequest(opts.req);
  } catch (error) {
    user = null;
  }
  return {
    req: opts.req,
    res: opts.res,
    user
  };
}

// server/_core/vite.ts
import express from "express";
import fs2 from "fs";
import { nanoid } from "nanoid";
import path2 from "path";
import { createServer as createViteServer } from "vite";

// vite.config.ts
import { jsxLocPlugin } from "@builder.io/vite-plugin-jsx-loc";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
var PROJECT_ROOT = import.meta.dirname;
var LOG_DIR = path.join(PROJECT_ROOT, ".manus-logs");
var MAX_LOG_SIZE_BYTES = 1 * 1024 * 1024;
var TRIM_TARGET_BYTES = Math.floor(MAX_LOG_SIZE_BYTES * 0.6);
function ensureLogDir() {
  if (!fs.existsSync(LOG_DIR)) {
    fs.mkdirSync(LOG_DIR, { recursive: true });
  }
}
function trimLogFile(logPath, maxSize) {
  try {
    if (!fs.existsSync(logPath) || fs.statSync(logPath).size <= maxSize) {
      return;
    }
    const lines = fs.readFileSync(logPath, "utf-8").split("\n");
    const keptLines = [];
    let keptBytes = 0;
    const targetSize = TRIM_TARGET_BYTES;
    for (let i = lines.length - 1; i >= 0; i--) {
      const lineBytes = Buffer.byteLength(`${lines[i]}
`, "utf-8");
      if (keptBytes + lineBytes > targetSize) break;
      keptLines.unshift(lines[i]);
      keptBytes += lineBytes;
    }
    fs.writeFileSync(logPath, keptLines.join("\n"), "utf-8");
  } catch {
  }
}
function writeToLogFile(source, entries) {
  if (entries.length === 0) return;
  ensureLogDir();
  const logPath = path.join(LOG_DIR, `${source}.log`);
  const lines = entries.map((entry) => {
    const ts = (/* @__PURE__ */ new Date()).toISOString();
    return `[${ts}] ${JSON.stringify(entry)}`;
  });
  fs.appendFileSync(logPath, `${lines.join("\n")}
`, "utf-8");
  trimLogFile(logPath, MAX_LOG_SIZE_BYTES);
}
function vitePluginManusDebugCollector() {
  return {
    name: "manus-debug-collector",
    transformIndexHtml(html) {
      if (process.env.NODE_ENV === "production") {
        return html;
      }
      return {
        html,
        tags: [
          {
            tag: "script",
            attrs: {
              src: "/__manus__/debug-collector.js"
            },
            injectTo: "head"
          }
        ]
      };
    },
    configureServer(server) {
      server.middlewares.use("/__manus__/logs", (req, res, next) => {
        if (req.method !== "POST") {
          return next();
        }
        const handlePayload = (payload) => {
          if (payload.consoleLogs?.length > 0) {
            writeToLogFile("browserConsole", payload.consoleLogs);
          }
          if (payload.networkRequests?.length > 0) {
            writeToLogFile("networkRequests", payload.networkRequests);
          }
          if (payload.sessionEvents?.length > 0) {
            writeToLogFile("sessionReplay", payload.sessionEvents);
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ success: true }));
        };
        const reqBody = req.body;
        if (reqBody && typeof reqBody === "object") {
          try {
            handlePayload(reqBody);
          } catch (e) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ success: false, error: String(e) }));
          }
          return;
        }
        let body = "";
        req.on("data", (chunk) => {
          body += chunk.toString();
        });
        req.on("end", () => {
          try {
            const payload = JSON.parse(body);
            handlePayload(payload);
          } catch (e) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ success: false, error: String(e) }));
          }
        });
      });
    }
  };
}
function vitePluginPublicPlatformConfig() {
  return {
    name: "manus-public-platform-config",
    configureServer(server) {
      server.middlewares.use("/api/platform/config.js", (_req, res) => {
        res.setHeader("Content-Type", "application/javascript");
        res.setHeader("Cache-Control", "no-store");
        res.end(publicPlatformScript());
      });
    },
    generateBundle() {
      this.emitFile({ type: "asset", fileName: "api/platform/config.js", source: publicPlatformScript() });
    }
  };
}
var plugins = [vitePluginPublicPlatformConfig(), react(), tailwindcss(), jsxLocPlugin(), vitePluginManusDebugCollector()];
var vite_config_default = defineConfig({
  plugins,
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "client", "src"),
      "@shared": path.resolve(import.meta.dirname, "shared"),
      "@assets": path.resolve(import.meta.dirname, "attached_assets")
    }
  },
  envDir: path.resolve(import.meta.dirname),
  root: path.resolve(import.meta.dirname, "client"),
  publicDir: path.resolve(import.meta.dirname, "client", "public"),
  build: {
    outDir: path.resolve(import.meta.dirname, "dist/public"),
    emptyOutDir: true
  },
  server: {
    host: true,
    allowedHosts: [
      ".manuspre.computer",
      ".manus.computer",
      ".manus-asia.computer",
      ".manuscomputer.ai",
      ".manusvm.computer",
      "localhost",
      "127.0.0.1"
    ],
    fs: {
      strict: true,
      // Setting deny replaces Vite's defaults, so they are repeated here first. Then dotfiles, and the
      // browser debug logs: they can hold request data of the people testing the Preview.
      deny: [".env", ".env.*", "*.{crt,pem}", "**/.git/**", "**/.*", "**/.manus-logs/**"]
    }
  }
});

// server/_core/vite.ts
async function setupVite(app, server) {
  const serverOptions = {
    middlewareMode: true,
    hmr: { server },
    allowedHosts: true
  };
  const vite = await createViteServer({
    ...vite_config_default,
    configFile: false,
    // Keep the file-serving limits of vite.config.ts; only the options above differ here.
    server: { ...vite_config_default.server, ...serverOptions },
    appType: "custom"
  });
  app.use(vite.middlewares);
  app.use("*", async (req, res, next) => {
    const url = req.originalUrl;
    try {
      const clientTemplate = path2.resolve(
        import.meta.dirname,
        "../..",
        "client",
        "index.html"
      );
      let template = await fs2.promises.readFile(clientTemplate, "utf-8");
      template = template.replace(
        `src="/src/main.tsx"`,
        `src="/src/main.tsx?v=${nanoid()}"`
      );
      const page = await vite.transformIndexHtml(url, template);
      res.status(200).set({ "Content-Type": "text/html" }).end(page);
    } catch (e) {
      vite.ssrFixStacktrace(e);
      next(e);
    }
  });
}
function serveStatic(app) {
  const distPath = process.env.NODE_ENV === "development" ? path2.resolve(import.meta.dirname, "../..", "dist", "public") : path2.resolve(import.meta.dirname, ".");
  if (!fs2.existsSync(distPath)) {
    console.error(
      `Could not find the build directory: ${distPath}, make sure to build the client first`
    );
  }
  app.use((req, res, next) => { if (/^\/(?:server\.js|package\.json|pnpm-lock\.yaml|README\.md|\.env\.example|firebase\.rules\.json|vercel\.json)$/.test(req.path)) return res.sendStatus(404); next(); });
  app.get(["/index.html", "/site.js", "/site.css", "/musica.mp3", "/fundo-natal.jpg", "/papai-noel-01.png", "/papai-noel-02.png", "/papai-noel-03.png", "/papai-noel-04.png", "/manus-routes.json"], (req, res, next) => res.sendFile(path2.resolve(distPath, req.path.slice(1)), error => { if (error) next(error); }));
  app.use(express.static(distPath));
  app.get("/404", (_req, res) => {
    res.status(404).sendFile(path2.resolve(distPath, "index.html"));
  });
  app.use("*", (_req, res) => {
    res.sendFile(path2.resolve(distPath, "index.html"));
  });
}

// server/sorteio.ts
import { createCipheriv, createDecipheriv, createHash, createHmac, createSign, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { SignJWT as SignJWT2, jwtVerify as jwtVerify2 } from "jose";
var DATABASE_URL = "https://natal-623a7-default-rtdb.firebaseio.com";
var ADMIN_COOKIE = "sorteio_admin";
var PENDING_TTL_MS = 2 * 60 * 60 * 1e3;
var LOGIN_WINDOW_MS = 15 * 60 * 1e3;
var MAX_LOGIN_FAILURES = 5;
var loginAttempts = /* @__PURE__ */ new Map();
var registrationAttempts = /* @__PURE__ */ new Map();
var oauthCache;
function getServiceAccount() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!raw) throw new Error("FIREBASE_CREDENTIALS_MISSING");
  try {
    const parsed = JSON.parse(raw);
    if (!parsed.client_email || !parsed.private_key) throw new Error("missing_fields");
    return { ...parsed, private_key: parsed.private_key.replace(/\\n/g, "\n") };
  } catch {
    throw new Error("FIREBASE_CREDENTIALS_INVALID");
  }
}
function sessionKey() {
  const account = getServiceAccount();
  return createHash("sha256").update(`sorteio-admin-session-v1:${account.private_key}`).digest();
}
function piiKey() {
  const account = getServiceAccount();
  return createHash("sha256").update(`sorteio-private-registration-v1:${account.private_key}`).digest();
}
function encryptText(value) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", piiKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return `${iv.toString("base64url")}.${cipher.getAuthTag().toString("base64url")}.${encrypted.toString("base64url")}`;
}
function decryptText(value) {
  const [ivPart, tagPart, dataPart] = value.split(".");
  if (!ivPart || !tagPart || !dataPart) throw new Error("ENCRYPTED_VALUE_INVALID");
  const decipher = createDecipheriv("aes-256-gcm", piiKey(), Buffer.from(ivPart, "base64url"));
  decipher.setAuthTag(Buffer.from(tagPart, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(dataPart, "base64url")), decipher.final()]).toString("utf8");
}
function hashContact(type, contact) {
  return createHmac("sha256", piiKey()).update(`${type}:${contact.toLocaleLowerCase("pt-BR")}`).digest("hex");
}
async function getGoogleAccessToken() {
  if (oauthCache && oauthCache.expiresAt > Date.now() + 6e4) return oauthCache.token;
  const account = getServiceAccount();
  const tokenUri = account.token_uri || "https://oauth2.googleapis.com/token";
  const now = Math.floor(Date.now() / 1e3);
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    iss: account.client_email,
    sub: account.client_email,
    aud: tokenUri,
    iat: now,
    exp: now + 3600,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email"
  })).toString("base64url");
  const unsigned = `${header}.${payload}`;
  const signer = createSign("RSA-SHA256");
  signer.update(unsigned);
  const assertion = `${unsigned}.${signer.sign(account.private_key).toString("base64url")}`;
  const response = await fetch(tokenUri, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion })
  });
  if (!response.ok) throw new Error("FIREBASE_AUTH_FAILED");
  const data = await response.json();
  oauthCache = { token: data.access_token, expiresAt: Date.now() + data.expires_in * 1e3 };
  return data.access_token;
}
async function firebaseRequest(path3, init = {}, includeEtag = false) {
  const token = await getGoogleAccessToken();
  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  if (includeEtag) headers.set("X-Firebase-ETag", "true");
  const normalizedPath = path3.replace(/^\/+|\/+$/g, "");
  const response = await fetch(`${DATABASE_URL}/${normalizedPath}.json`, { ...init, headers, cache: "no-store" });
  const raw = await response.text();
  let value = null;
  try {
    value = raw ? JSON.parse(raw) : null;
  } catch {
    value = null;
  }
  if (!response.ok && response.status !== 412) {
    throw new Error(`FIREBASE_HTTP_${response.status}`);
  }
  return { value, etag: response.headers.get("ETag") ?? void 0, status: response.status };
}
async function firebaseGet(path3) {
  return (await firebaseRequest(path3)).value ?? null;
}
async function firebasePut(path3, value, etag) {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (etag) headers.set("If-Match", etag);
  const result = await firebaseRequest(path3, { method: "PUT", headers, body: JSON.stringify(value) });
  return result.status !== 412;
}
function safeString(value, maxLength) {
  return typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLength) : "";
}
function clientIp(req) {
  return String(req.ip || req.socket.remoteAddress || "unknown").slice(0, 100);
}
function rateLimited(store, key, max, windowMs) {
  const now = Date.now();
  const current = store.get(key);
  if (!current || current.resetAt <= now) {
    store.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }
  current.count += 1;
  return current.count > max;
}
function cookieValue(req, name) {
  const raw = req.headers.cookie || "";
  for (const item of raw.split(";")) {
    const [key, ...rest] = item.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return void 0;
}
function sameOrigin(req) {
  const origin = req.get("origin");
  if (!origin) return false;
  try {
    const originHost = new URL(origin).host;
    const forwardedHost = req.get("x-forwarded-host")?.split(",")[0].trim();
    const host = forwardedHost || req.get("host");
    return !!host && originHost.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}
async function isAdmin(req) {
  const token = cookieValue(req, ADMIN_COOKIE);
  if (!token) return false;
  try {
    const { payload } = await jwtVerify2(token, sessionKey(), { algorithms: ["HS256"] });
    return payload.role === "admin";
  } catch {
    return false;
  }
}
function adminGuard(req, res, next) {
  void isAdmin(req).then((valid) => {
    if (!valid) return res.status(401).json({ error: "Sess\xE3o administrativa expirada. Entre novamente." });
    next();
  }).catch(() => res.status(401).json({ error: "N\xE3o autorizado." }));
}
function setAdminCookie(res, value) {
  res.cookie(ADMIN_COOKIE, value, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/",
    maxAge: 4 * 60 * 60 * 1e3
  });
}
function genericError(res, error) {
  const code = error instanceof Error ? error.message : "UNKNOWN";
  if (code === "FIREBASE_CREDENTIALS_MISSING" || code === "FIREBASE_CREDENTIALS_INVALID") {
    return res.status(503).json({ error: "O Firebase ainda n\xE3o est\xE1 configurado. O administrador precisa revisar a credencial do servidor." });
  }
  if (code.startsWith("FIREBASE_AUTH_FAILED") || code.startsWith("FIREBASE_HTTP_")) {
    return res.status(503).json({ error: "N\xE3o foi poss\xEDvel conectar ao Firebase. Confira a conta de servi\xE7o e as regras do banco." });
  }
  console.error("[sorteio] API failure:", code.slice(0, 80));
  return res.status(500).json({ error: "N\xE3o foi poss\xEDvel concluir a solicita\xE7\xE3o agora. Tente novamente." });
}
function registerSorteioRoutes(app) {
  app.use("/api/sorteio", (_req, res, next) => {
    res.setHeader("Cache-Control", "no-store, private");
    res.setHeader("X-Content-Type-Options", "nosniff");
    next();
  });
  app.get("/api/sorteio/health", (_req, res) => res.json({ ok: true }));
  app.post("/api/sorteio/register/start", async (req, res) => {
    if (rateLimited(registrationAttempts, clientIp(req), 5, 10 * 60 * 1e3)) {
      return res.status(429).json({ error: "Muitas tentativas. Aguarde alguns minutos e tente novamente." });
    }
    const name = safeString(req.body?.name, 80);
    const contactType = req.body?.contactType;
    const contact = safeString(req.body?.contact, 100);
    const consent = req.body?.consent === true;
    if (name.length < 2 || !consent || !["whatsapp", "discord"].includes(contactType) || contact.length < 2) {
      return res.status(400).json({ error: "Confira seu nome, o contato e aceite o aviso de privacidade." });
    }
    if (contactType === "whatsapp" && !/^\+?[0-9 ()-]{10,20}$/.test(contact)) {
      return res.status(400).json({ error: "Informe um n\xFAmero de WhatsApp v\xE1lido com DDD." });
    }
    if (contactType === "discord" && !/^[\p{L}\p{N}_. -]{2,64}$/u.test(contact)) {
      return res.status(400).json({ error: "Confira seu nick do Discord." });
    }
    try {
      const shortUrl = await firebaseGet("settings/alphaShortUrl");
      if (!shortUrl || !/^https:\/\//i.test(shortUrl)) {
        return res.status(409).json({ error: "O link do Alpha ainda n\xE3o foi configurado pelo organizador." });
      }
      const id = randomBytes(18).toString("base64url");
      const confirmationToken = randomBytes(32).toString("base64url");
      const canonicalContact = contactType === "whatsapp" ? contact.replace(/\D/g, "") : contact.normalize("NFKC").trim().replace(/\s+/g, " ").toLocaleLowerCase("pt-BR");
      const contactHash = hashContact(contactType, canonicalContact);
      const indexPath = `contact-index/${contactHash}`;
      const indexSnapshot = await firebaseRequest(indexPath, {}, true);
      const existingIndex = indexSnapshot.value;
      if (existingIndex && (existingIndex.status === "confirmed" || (existingIndex.pendingExpiresAt || 0) > Date.now())) {
        return res.status(409).json({ error: "Este contato j\xE1 possui uma inscri\xE7\xE3o ativa." });
      }
      if (!indexSnapshot.etag) throw new Error("FIREBASE_ETAG_MISSING");
      const now = Date.now();
      const record = {
        id,
        nameEncrypted: encryptText(name),
        contactEncrypted: encryptText(contact),
        contactType,
        contactHash,
        status: "pending",
        createdAt: new Date(now).toISOString(),
        pendingExpiresAt: now + PENDING_TTL_MS,
        confirmationTokenHash: createHash("sha256").update(confirmationToken).digest("hex"),
        consentAt: new Date(now).toISOString()
      };
      const reserved = await firebasePut(indexPath, { id, status: "pending", pendingExpiresAt: record.pendingExpiresAt }, indexSnapshot.etag);
      if (!reserved) return res.status(409).json({ error: "Este contato j\xE1 possui uma inscri\xE7\xE3o ativa." });
      await firebasePut(`registrations/${id}`, record);
      res.status(201).json({ registrationId: id, confirmationToken, redirectUrl: shortUrl });
    } catch (error) {
      genericError(res, error);
    }
  });
  app.post("/api/sorteio/register/confirm", async (req, res) => {
    const id = safeString(req.body?.registrationId, 100);
    const token = safeString(req.body?.confirmationToken, 120);
    if (!id || !token) return res.status(400).json({ error: "Retorno de inscri\xE7\xE3o inv\xE1lido. Refa\xE7a o cadastro." });
    try {
      const record = await firebaseGet(`registrations/${id}`);
      if (!record || record.status !== "pending" || record.pendingExpiresAt < Date.now() || !record.confirmationTokenHash) {
        return res.status(410).json({ error: "Este retorno expirou. Fa\xE7a uma nova inscri\xE7\xE3o." });
      }
      const actualHash = createHash("sha256").update(token).digest("hex");
      const expected = Buffer.from(record.confirmationTokenHash, "hex");
      const actual = Buffer.from(actualHash, "hex");
      if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
        return res.status(403).json({ error: "N\xE3o foi poss\xEDvel confirmar este retorno. Volte pelo link do Alpha." });
      }
      const confirmedAt = (/* @__PURE__ */ new Date()).toISOString();
      await firebasePut(`registrations/${id}`, { ...record, status: "confirmed", confirmedAt, confirmationTokenHash: null, pendingExpiresAt: 0 });
      await firebasePut(`contact-index/${record.contactHash}`, { id, status: "confirmed", confirmedAt, pendingExpiresAt: 0 });
      res.json({ confirmed: true, message: "Voc\xEA foi cadastrado! Boa sorte no sorteio." });
    } catch (error) {
      genericError(res, error);
    }
  });
  app.get("/api/sorteio/admin/session", async (req, res) => {
    try {
      res.json({ authenticated: await isAdmin(req) });
    } catch {
      res.json({ authenticated: false });
    }
  });
  app.post("/api/sorteio/admin/session", async (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: "Origem n\xE3o autorizada." });
    const ip = clientIp(req);
    if (rateLimited(loginAttempts, ip, MAX_LOGIN_FAILURES, LOGIN_WINDOW_MS)) {
      return res.status(429).json({ error: "Muitas tentativas. Aguarde 15 minutos." });
    }
    const supplied = safeString(req.body?.password, 256);
    const expected = process.env.ADMIN_PASSWORD || "";
    if (!expected) return res.status(503).json({ error: "A senha administrativa ainda n\xE3o foi configurada." });
    const key = sessionKey();
    const digest = (value) => createHmac("sha256", key).update(value).digest();
    const match = timingSafeEqual(digest(supplied), digest(expected));
    if (!match) return res.status(401).json({ error: "Senha incorreta." });
    loginAttempts.delete(ip);
    const session = await new SignJWT2({ role: "admin" }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime("4h").sign(key);
    setAdminCookie(res, session);
    res.json({ authenticated: true });
  });
  app.delete("/api/sorteio/admin/session", (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: "Origem n\xE3o autorizada." });
    res.clearCookie(ADMIN_COOKIE, { httpOnly: true, secure: true, sameSite: "none", path: "/" });
    res.json({ authenticated: false });
  });
  app.get("/api/sorteio/admin/alpha", adminGuard, async (req, res) => {
    try {
      const shortUrl = await firebaseGet("settings/alphaShortUrl");
      res.json({ shortUrl: shortUrl || "", returnUrl: `${req.protocol}://${req.get("host")}/retorno` });
    } catch (error) {
      genericError(res, error);
    }
  });
  app.put("/api/sorteio/admin/alpha", adminGuard, async (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: "Origem n\xE3o autorizada." });
    const shortUrl = safeString(req.body?.shortUrl, 2048);
    try {
      const parsed = new URL(shortUrl);
      if (parsed.protocol !== "https:" || !parsed.hostname || shortUrl.length > 2048) {
        return res.status(400).json({ error: "Informe um link HTTPS v\xE1lido do Alpha." });
      }
      await firebasePut("settings/alphaShortUrl", parsed.toString());
      res.json({ saved: true, shortUrl: parsed.toString() });
    } catch (error) {
      if (error instanceof TypeError) return res.status(400).json({ error: "Informe um link HTTPS v\xE1lido do Alpha." });
      genericError(res, error);
    }
  });
  app.get("/api/sorteio/admin/registrations", adminGuard, async (_req, res) => {
    try {
      const data = await firebaseGet("registrations") || {};
      const entries = await Promise.all(Object.values(data).map(async (entry) => ({
        id: entry.id,
        name: decryptText(entry.nameEncrypted),
        contact: decryptText(entry.contactEncrypted),
        contactType: entry.contactType,
        status: entry.status,
        createdAt: entry.createdAt,
        confirmedAt: entry.confirmedAt || null
      })));
      entries.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      res.json({ entries });
    } catch (error) {
      genericError(res, error);
    }
  });
  app.get("/api/sorteio/admin/draw", adminGuard, async (_req, res) => {
    try {
      const draw = await firebaseGet("draw");
      if (!draw) return res.json({ draw: null });
      const data = await firebaseGet("registrations") || {};
      const winners = draw.winnerIds.map((id) => data[id]).filter(Boolean).map((entry) => ({
        id: entry.id,
        name: decryptText(entry.nameEncrypted),
        contact: decryptText(entry.contactEncrypted),
        contactType: entry.contactType
      }));
      res.json({ draw: { drawnAt: draw.drawnAt, winners } });
    } catch (error) {
      genericError(res, error);
    }
  });
  app.post("/api/sorteio/admin/draw", adminGuard, async (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: "Origem n\xE3o autorizada." });
    try {
      const before = await firebaseRequest("draw", { method: "GET" }, true);
      if (before.value) return res.status(409).json({ error: "O sorteio j\xE1 foi realizado e est\xE1 salvo." });
      const data = await firebaseGet("registrations") || {};
      const eligible = Object.values(data).filter((entry) => entry.status === "confirmed");
      if (eligible.length < 2) return res.status(409).json({ error: "S\xE3o necess\xE1rias pelo menos duas inscri\xE7\xF5es confirmadas." });
      const firstIndex = randomInt(eligible.length);
      const first = eligible[firstIndex];
      eligible.splice(firstIndex, 1);
      const second = eligible[randomInt(eligible.length)];
      const draw = { winnerIds: [first.id, second.id], drawnAt: (/* @__PURE__ */ new Date()).toISOString() };
      const saved = await firebasePut("draw", draw, before.etag);
      if (!saved) return res.status(409).json({ error: "O sorteio foi salvo em outra sess\xE3o. Atualize o painel." });
      const toWinner = (entry) => ({ id: entry.id, name: decryptText(entry.nameEncrypted), contact: decryptText(entry.contactEncrypted), contactType: entry.contactType });
      res.json({ draw: { drawnAt: draw.drawnAt, winners: [toWinner(first), toWinner(second)] } });
    } catch (error) {
      genericError(res, error);
    }
  });
}

// server/_core/index.ts
async function startServer() {
  const app = express2();
  app.set("trust proxy", 1);
  const server = createServer(app);
  app.use(express2.json({ limit: "50mb" }));
  app.use(express2.urlencoded({ limit: "50mb", extended: true }));
  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));
  app.get("/api/platform/config.js", (_req, res) => {
    res.set("Cache-Control", "no-store").type("application/javascript").send(publicPlatformScript());
  });
  registerOAuthRoutes(app);
  registerSorteioRoutes(app);
  app.use(
    "/api/trpc",
    createExpressMiddleware({
      router: appRouter,
      createContext
    })
  );
  if (process.env.NODE_ENV === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }
  const port = Number(process.env.PORT || "3000");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid PORT");
  server.on("error", (error) => {
    console.error("Server failed:", error.message);
    process.exit(1);
  });
  server.listen(port, "0.0.0.0", () => console.log(`Server listening on port ${port}`));
}
startServer().catch((error) => {
  console.error(error);
  process.exit(1);
});
