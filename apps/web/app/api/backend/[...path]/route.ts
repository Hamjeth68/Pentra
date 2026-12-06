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
  // The control plane verifies this Clerk session token itself
  // (control_plane/clerk_auth.py); no identity is asserted by this proxy.
  let token: string | null = null;
  try {
    token = await (await auth()).getToken();
  } catch {
    token = null;
  }
  if (!token) {
    return Response.json({ detail: 'Sign in to continue.' }, { status: 401 });
  }

  const { path } = await context.params;
  const headers = new Headers();
  const contentType = request.headers.get('content-type');
  if (contentType) headers.set('content-type', contentType);
  headers.set('authorization', `Bearer ${token}`);
  // Optional org selector; the API checks it against the user's memberships.
  const org = request.headers.get('x-pentra-org');
  if (org) headers.set('x-pentra-org', org);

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
