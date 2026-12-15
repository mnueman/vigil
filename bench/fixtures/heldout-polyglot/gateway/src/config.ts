export interface Config {
  env: string;
  port: number;
  notifyApiUrl: string;
  internalToken: string;
  jwtSecret: string;
  rateLimitPerMinute: number;
}

function required(name: string, value: string | undefined): string {
  if (!value) {
    throw new Error(`${name} is required`);
  }
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const config: Config = {
    env: env.GATEWAY_ENV ?? "production",
    port: Number(env.PORT ?? "8081"),
    notifyApiUrl: (env.NOTIFY_API_URL ?? "http://127.0.0.1:8080").replace(/\/+$/, ""),
    internalToken: required("NOTIFY_INTERNAL_TOKEN", env.NOTIFY_INTERNAL_TOKEN),
    jwtSecret: required("GATEWAY_JWT_SECRET", env.GATEWAY_JWT_SECRET),
    rateLimitPerMinute: Number(env.GATEWAY_RATE_LIMIT ?? "120"),
  };
  if (config.env === "production" && config.jwtSecret.length < 32) {
    throw new Error("GATEWAY_JWT_SECRET must be at least 32 characters in production");
  }
  if (!Number.isInteger(config.port) || config.port <= 0) {
    throw new Error("PORT must be a positive integer");
  }
  return config;
}
