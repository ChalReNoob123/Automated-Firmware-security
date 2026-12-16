// Real-time WebSocket hub (/v1/ops/ws) — authenticates via JWT access token
// and streams org-scoped SIEM alerts + multi-user XR spatial presence updates.
import type { Server as HttpServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { verifyAccess } from './auth.js';
import { onSiemEvent } from './db.js';
import { onSpatialPresence, type SpatialPeer } from './routes/securityOps.js';
import { isAccessRevoked } from './store.js';

type ClientMeta = { orgId: string; userId: string; canReadAudit: boolean; alive: boolean };

const MAX_WS_CLIENTS = 250;
const MAX_WS_BUFFERED_BYTES = 512 * 1024;

function safeSend(sock: WebSocket, payload: string, clients: Map<WebSocket, ClientMeta>) {
  if (sock.readyState !== WebSocket.OPEN || sock.bufferedAmount > MAX_WS_BUFFERED_BYTES) return;
  try {
    sock.send(payload);
  } catch {
    clients.delete(sock);
  }
}

export function attachOpsWebSocket(server: HttpServer) {
  const allowedOrigins = new Set(
    (
      process.env.ALLOWED_ORIGINS ??
      'http://localhost:3005,http://localhost:3006,http://localhost:4173,http://localhost:5173,http://127.0.0.1:3005,http://127.0.0.1:3006'
    )
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const wss = new WebSocketServer({ noServer: true, maxPayload: 8 * 1024 });
  const clients = new Map<WebSocket, ClientMeta>();

  const heartbeat = setInterval(() => {
    for (const [sock, meta] of clients.entries()) {
      if (!meta.alive) {
        clients.delete(sock);
        try {
          sock.terminate();
        } catch {
          /* ignore */
        }
        continue;
      }
      meta.alive = false;
      try {
        sock.ping();
      } catch {
        clients.delete(sock);
      }
    }
  }, 30_000);
  heartbeat.unref();

  server.on('upgrade', async (req, socket, head) => {
    socket.on('error', () => {
      if (!socket.destroyed) socket.destroy();
    });
    try {
      if (clients.size >= MAX_WS_CLIENTS) {
        if (!socket.destroyed) socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
        socket.destroy();
        return;
      }
      const origin = req.headers.origin;
      if (origin && !allowedOrigins.has(origin)) {
        if (!socket.destroyed) socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      }
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname !== '/v1/ops/ws') {
        socket.destroy();
        return;
      }
      const token = url.searchParams.get('token') || (req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7) : '');
      if (!token) {
        if (!socket.destroyed) socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      const claims = await verifyAccess(token);
      if (claims.jti && (await isAccessRevoked(claims.jti))) {
        if (!socket.destroyed) socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      if (socket.destroyed) return;
      wss.handleUpgrade(req, socket, head, (ws) => {
        const canReadAudit = claims.role === 'Owner' || claims.role === 'Admin' || claims.role === 'Auditor';
        const meta: ClientMeta = { orgId: claims.org, userId: claims.sub, canReadAudit, alive: true };
        clients.set(ws, meta);
        safeSend(ws, JSON.stringify({ type: 'ready', orgId: claims.org }), clients);
        ws.on('pong', () => {
          meta.alive = true;
        });
        ws.on('error', () => clients.delete(ws));
        ws.on('close', () => clients.delete(ws));
        ws.on('message', (buf) => {
          try {
            const msg = JSON.parse(buf.toString('utf8')) as { type?: string; peer?: Partial<SpatialPeer> };
            if (msg.type === 'spatial.cursor' && msg.peer) {
              const rawCursor = Array.isArray(msg.peer.cursor) && msg.peer.cursor.length === 3 ? msg.peer.cursor : [0, 0, 0];
              const safeCursor: [number, number, number] = [
                Number.isFinite(rawCursor[0]) ? Math.max(-500, Math.min(500, Number(rawCursor[0]))) : 0,
                Number.isFinite(rawCursor[1]) ? Math.max(-500, Math.min(500, Number(rawCursor[1]))) : 0,
                Number.isFinite(rawCursor[2]) ? Math.max(-500, Math.min(500, Number(rawCursor[2]))) : 0,
              ];
              const payload = JSON.stringify({
                type: 'spatial.peer',
                peer: {
                  userId: claims.sub,
                  username: String(msg.peer.username ?? 'operator').replace(/[<>]/g, '').slice(0, 64),
                  selectedBlockId: typeof msg.peer.selectedBlockId === 'string' ? msg.peer.selectedBlockId.slice(0, 64) : null,
                  cursor: safeCursor,
                  updatedAt: Date.now(),
                },
              });
              for (const [sock, cMeta] of clients.entries()) {
                if (sock !== ws && cMeta.orgId === claims.org) {
                  safeSend(sock, payload, clients);
                }
              }
            }
          } catch {
            /* ignore malformed client frames */
          }
        });
      });
    } catch {
      if (!socket.destroyed) socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
    }
  });

  const unsubSiem = onSiemEvent((rec) => {
    const msg = JSON.stringify({ type: 'siem.event', event: rec });
    for (const [sock, meta] of clients.entries()) {
      if (!meta.canReadAudit) continue;
      if (rec.orgId && rec.orgId !== meta.orgId) continue;
      safeSend(sock, msg, clients);
    }
  });

  const unsubSpatial = onSpatialPresence((orgId, peer) => {
    const msg = JSON.stringify({ type: 'spatial.peer', peer });
    for (const [sock, meta] of clients.entries()) {
      if (meta.orgId === orgId) {
        safeSend(sock, msg, clients);
      }
    }
  });

  return () => {
    clearInterval(heartbeat);
    unsubSiem();
    unsubSpatial();
    for (const sock of clients.keys()) {
      try {
        sock.terminate();
      } catch {
        /* ignore */
      }
    }
    clients.clear();
    wss.close();
  };
}
