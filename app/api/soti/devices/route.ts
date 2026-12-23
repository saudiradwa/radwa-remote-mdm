import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { createHash, randomBytes } from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function errorResponse(message: string, status: number) {
  return NextResponse.json(
    { success: false, error: message },
    {
      status,
      headers: { 'Cache-Control': 'no-store' }
    }
  );
}

function sha256(value: string): string {
  return createHash('sha256')
    .update(value)
    .digest('hex');
}

export async function POST(request: NextRequest) {
  try {
    const supabaseUrl =
      process.env.NEXT_PUBLIC_SUPABASE_URL;

    const secretKey =
      process.env.SUPABASE_SECRET_KEY;

    if (!supabaseUrl || !secretKey) {
      return errorResponse(
        'Registration server is not configured',
        503
      );
    }

    // Reject oversized requests
    const contentLength = Number(
      request.headers.get('content-length') || 0
    );

    if (contentLength > 4096) {
      return errorResponse('Request too large', 413);
    }

    const rawBody = await request.text();

    if (rawBody.length > 4096) {
      return errorResponse('Request too large', 413);
    }

    let body: Record<string, unknown>;

    try {
      body = JSON.parse(rawBody);

      if (
        !body ||
        typeof body !== 'object' ||
        Array.isArray(body)
      ) {
        return errorResponse('Invalid request', 400);
      }
    } catch {
      return errorResponse('Invalid JSON', 400);
    }

    const {
      enrollmentCode,
      deviceName,
      manufacturer,
      model,
      androidVersion
    } = body;

    // Validate the one-time enrollment code
    if (
      typeof enrollmentCode !== 'string' ||
      !/^[a-fA-F0-9]{48}$/.test(enrollmentCode)
    ) {
      return errorResponse('Invalid enrollment code', 400);
    }

    // Validate device information
    const fields = [
      deviceName,
      manufacturer,
      model,
      androidVersion
    ];

    if (
      fields.some(
        value =>
          typeof value !== 'string' ||
          value.trim().length === 0 ||
          value.length > 150
      )
    ) {
      return errorResponse(
        'Invalid device information',
        400
      );
    }

    const codeHash = sha256(enrollmentCode.toLowerCase());

    // Generate a unique device authentication token
    const deviceToken =
      randomBytes(32).toString('hex');

    const deviceTokenHash = sha256(deviceToken);

    // Trusted server-side Supabase client
    const sup
