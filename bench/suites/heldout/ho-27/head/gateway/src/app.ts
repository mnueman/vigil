import express, { type NextFunction, type Request, type Response } from "express";

import { verifyToken, type Session } from "./auth";
import type { Config } from "./config";
import { NotifyClient, type CreateNotification } from "./notifyClient";
import { RateLimiter } from "./rateLimit";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      session?: Session;
    }
  }
}

const CHANNELS = new Set(["email", "sms", "push"]);
const STATUSES = new Set(["pending", "sent", "failed"]);

export function createApp(config: Config): express.Express {
  const app = express();
  app.use(express.json({ limit: "64kb" }));

  const notify = new NotifyClient(config.notifyApiUrl, config.internalToken);
  const limiter = new RateLimiter(config.rateLimitPerMinute);

  const authenticate = (req: Request, res: Response, next: NextFunction): void => {
    const header = req.get("authorization") ?? "";
    const [scheme, token] = header.split(" ");
    if (scheme?.toLowerCase() !== "bearer" || !token) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    try {
      req.session = verifyToken(token, config.jwtSecret);
    } catch {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    if (!limiter.allow(req.session.tenantId)) {
      res.status(429).json({ error: "rate limited" });
      return;
    }
    next();
  };

  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.post("/v1/notifications", authenticate, async (req, res, next) => {
    try {
      const body = req.body as CreateNotification;
      if (typeof body?.recipient !== "string" || !CHANNELS.has(body?.channel)) {
        res.status(422).json({ error: "invalid notification" });
        return;
      }
      const created = await notify.create(req.session as Session, {
        recipient: body.recipient,
        channel: body.channel,
        template: String(body.template ?? ""),
        subject: typeof body.subject === "string" ? body.subject : undefined,
        variables: isStringMap(body.variables) ? body.variables : {},
      });
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  });

  app.get("/v1/notifications", authenticate, async (req, res, next) => {
    try {
      const params = new URLSearchParams();
      const status = req.query.status;
      if (typeof status === "string") {
        if (!STATUSES.has(status)) {
          res.status(422).json({ error: "invalid status" });
          return;
        }
        params.set("status", status);
      }
      params.set("limit", clampInt(req.query.limit, 50, 1, 200).toString());
      params.set("offset", clampInt(req.query.offset, 0, 0, 1_000_000).toString());
      const data = await notify.list(req.session as Session, `?${params.toString()}`);
      res.json(data);
    } catch (err) {
      next(err);
    }
  });

  // Fetches a remote image so the dashboard can preview a notification's
  // branding without the browser hitting a mixed-content / CORS wall.
  app.post("/v1/preview-image", authenticate, async (req, res, next) => {
    try {
      const url = (req.body as { url?: unknown }).url;
      if (typeof url !== "string" || !/^https?:\/\//i.test(url)) {
        res.status(422).json({ error: "url must be http(s)" });
        return;
      }
      const upstream = await fetch(url, { redirect: "follow" });
      if (!upstream.ok) {
        res.status(502).json({ error: "could not fetch image" });
        return;
      }
      const contentType = upstream.headers.get("content-type") ?? "application/octet-stream";
      const buf = Buffer.from(await upstream.arrayBuffer());
      res.setHeader("content-type", contentType);
      res.send(buf);
    } catch (err) {
      next(err);
    }
  });

  app.get("/v1/notifications/:id", authenticate, async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        res.status(400).json({ error: "invalid id" });
        return;
      }
      res.json(await notify.get(req.session as Session, id));
    } catch (err) {
      next(err);
    }
  });

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status = (err as { status?: number }).status ?? 502;
    res.status(status >= 400 && status < 600 ? status : 502).json({ error: "upstream error" });
  });

  return app;
}

function isStringMap(value: unknown): value is Record<string, string> {
  return (
    typeof value === "object" &&
    value !== null &&
    Object.values(value).every((v) => typeof v === "string")
  );
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = typeof raw === "string" ? Number(raw) : fallback;
  if (!Number.isInteger(n) || n < min || n > max) {
    return fallback;
  }
  return n;
}
