import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { createHash, randomBytes } from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// Return standardized API errors
function errorResponse(message: string, status: number) {
  return NextResponse.json(
    {
      success: false,
      error: message
    },
    {
      status,
      headers: {
        'Cache-Control': 'no-store'
      }
    }
  );
}

// Generate SHA-256 hash
function sha256(value: string): string {
  return createHash('sha256')
    .update(value)
    .digest('hex');
}

// Validate device information
function validText(
  value: unknown,
  maxLength: number
): value is string {
  return (
    typeof value === 'string' &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

// RADWA MDM Device Registration API
export async function POST(request: NextRequest) {

  try {

    // STEP 1: Load Supabase configuration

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

    // STEP 2: Validate request content type

    const contentType =
      request.headers.get('content-type') || '';

    if (
      !contentType
        .toLowerCase()
        .startsWith('application/json')
    ) {
      return errorResponse(
        'Content-Type must be application/json',
        415
      );
    }

    // STEP 3: Validate request size

    const contentLength =
      Number(request.headers.get('content-length') || 0);

    if (
      !Number.isFinite(contentLength) ||
      contentLength < 0 ||
      contentLength > 4096
    ) {
      return errorResponse(
        'Request too large',
        413
      );
    }

    const rawBody = await request.text();

    if (Buffer.byteLength(rawBody, 'utf8') > 4096) {
      return errorResponse(
        'Request too large',
        413
      );
    }

    // STEP 4: Parse JSON request

    let body: Record<string, unknown>;

    try {

      const parsed: unknown = JSON.parse(rawBody);

      if (
        !parsed ||
        typeof parsed !== 'object' ||
        Array.isArray(parsed)
      ) {
        return errorResponse(
          'Invalid request body',
          400
        );
      }

      body = parsed as Record<string, unknown>;

    } catch {

      return errorResponse(
        'Invalid JSON request',
        400
      );

    }

    // STEP 5: Extract registration information

    const {
      enrollmentCode,
      deviceName,
 
