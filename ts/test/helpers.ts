import { readFileSync } from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

export const CASES = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../testdata/cases.json", import.meta.url)), "utf8"),
) as {
  resolver: Record<string, string[]>;
  ip: Array<{ ip: string; blocked: boolean }>;
  url: Array<{ url: string; error: string | null; ip?: string }>;
  paths: Array<{ parts: string[]; ok: boolean }>;
  origin: Array<{
    name: string;
    policy: { allowed_hosts: string[]; allowed_origins?: string[]; allow_missing_origin?: boolean };
    headers: Record<string, string>;
    status: number;
  }>;
  session: Array<{ id: string; valid: boolean }>;
};

export function fakeResolver(table: Record<string, string[]> = CASES.resolver) {
  const calls: string[] = [];
  const fn = (host: string) => {
    calls.push(host);
    const found = table[host];
    if (!found) throw new Error(`no such host in test table: ${host}`);
    return found;
  };
  return Object.assign(fn, { calls });
}

function handler(req: http.IncomingMessage, res: http.ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://x");
  const q = url.searchParams;
  switch (url.pathname) {
    case "/ok":
      res.writeHead(200, { "content-type": "text/plain" }).end("hello");
      return;
    case "/redirect":
      res.writeHead(Number(q.get("status") ?? 302), { location: q.get("to") ?? "/" }).end();
      return;
    case "/loop":
      res.writeHead(302, { location: "/loop" }).end();
      return;
    case "/echo": {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ method: req.method, headers: req.headers, body: Buffer.concat(chunks).toString() }));
      });
      return;
    }
    case "/big-chunked": {
      res.writeHead(200);
      const chunk = Buffer.alloc(65536, "a");
      let i = 0;
      const write = () => {
        while (i < 40) {
          i++;
          if (!res.write(chunk)) {
            res.once("drain", write);
            return;
          }
        }
        res.end();
      };
      res.on("error", () => {});
      write();
      return;
    }
    case "/big-declared":
      res.writeHead(200, { "content-length": String(50 * 1024 * 1024) });
      res.flushHeaders();
      setTimeout(() => res.destroy(), 200);
      return;
    case "/lying-length": {
      const sock = req.socket;
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + "x".repeat(100000));
      sock.end();
      return;
    }
    case "/slow": {
      res.writeHead(200);
      let n = 0;
      const t = setInterval(() => {
        if (n++ > 50 || res.destroyed) {
          clearInterval(t);
          res.end();
          return;
        }
        res.write("x");
      }, 100);
      res.on("close", () => clearInterval(t));
      return;
    }
    default:
      res.writeHead(404).end("not found");
  }
}

export async function startServer(): Promise<{ base: string; port: number; close: () => Promise<void> }> {
  const srv = http.createServer(handler);
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  return {
    base: `http://127.0.0.1:${port}`,
    port,
    close: () =>
      new Promise<void>((r) => {
        srv.closeAllConnections();
        srv.close(() => r());
      }),
  };
}
