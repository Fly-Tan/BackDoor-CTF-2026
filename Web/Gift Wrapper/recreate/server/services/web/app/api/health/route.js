import http from 'node:http';

export const dynamic = 'force-dynamic';

export function GET() {
  return Response.json({
    ok: true,
    service: 'web',
    node: process.version,
    maxHeaderSize: http.maxHeaderSize,
    execArgv: process.execArgv,
  });
}
