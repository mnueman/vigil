import type { Session } from "./auth";

export interface CreateNotification {
  recipient: string;
  channel: string;
  template: string;
  subject?: string;
  variables?: Record<string, string>;
}

/** Client for the internal notify-api service. */
export class NotifyClient {
  constructor(
    private readonly baseUrl: string,
    private readonly internalToken: string,
  ) {}

  private headers(session: Session): Record<string, string> {
    return {
      "content-type": "application/json",
      "x-internal-token": this.internalToken,
      "x-tenant-id": session.tenantId,
    };
  }

  async create(session: Session, body: CreateNotification): Promise<unknown> {
    return this.request("POST", "/v1/notifications", session, body);
  }

  async list(session: Session, query: string): Promise<unknown> {
    return this.request("GET", `/v1/notifications${query}`, session);
  }

  async get(session: Session, id: number): Promise<unknown> {
    return this.request("GET", `/v1/notifications/${id}`, session);
  }

  private async request(
    method: string,
    path: string,
    session: Session,
    body?: unknown,
  ): Promise<unknown> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers(session),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await resp.text();
    const data = text ? JSON.parse(text) : null;
    if (!resp.ok) {
      const err = new Error(`notify-api ${resp.status}`) as Error & { status?: number; data?: unknown };
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }
}
