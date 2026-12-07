import { auth } from '@clerk/nextjs/server';
import { NextRequest } from 'next/server';

export const dynamic = 'force-dynamic';

function backendUrl(path: string[], request: NextRequest): URL {
  const configured = process.env.PENTRA_API_URL ?? 'http://127.0.0.1:8000';
  const base = new URL(configured);
  const url = new URL(`/${path.map(encodeURIComponent).join('/')}`, base);
  url.search = request.nextUrl.search;
  return url;
}

async function forward(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  let userId: string | null = null;
  let token: string | null = null;
  try {
    const authObj = await auth();
    userId = authObj.userId;
    token = await authObj.getToken();
  } catch {}

  const { path } = await context.params;
  const headers = new Headers();
  const contentType = request.headers.get('content-type');
  if (contentType) headers.set('content-type', contentType);
  if (token) headers.set('authorization', `Bearer ${token}`);
  if (userId) {
    headers.set('x-pentra-user-id', userId);
  } else {
    headers.set('x-pentra-user-id', 'guest-user');
  }

  try {
    const response = await fetch(backendUrl(path, request), {
      method: request.method,
      headers,
      body: ['GET', 'HEAD'].includes(request.method) ? undefined : await request.arrayBuffer(),
      cache: 'no-store',
      signal: AbortSignal.timeout(30_000),
    });
    const responseHeaders = new Headers();
    const responseContentType = response.headers.get('content-type');
    if (responseContentType) responseHeaders.set('content-type', responseContentType);
    return new Response(response.body, { status: response.status, headers: responseHeaders });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Backend unavailable';
    return Response.json({ detail: message }, { status: 502 });
  }
}

export const GET = forward;
export const POST = forward;
export const PUT = forward;
export const PATCH = forward;
export const DELETE = forward;
