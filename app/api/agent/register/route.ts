import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { createHash, randomBytes } from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// Standard API error response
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

// SHA-256 hashing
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

    // STEP 2: Validate content type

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

    const contentLength = Number(
      request.headers.get('content-length') || 0
    );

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

    // STEP 5: Read registration details

    const {
      enrollmentCode,
      deviceName,
      manufacturer,
      model,
      androidVersion
    } = body;

    // STEP 6: Validate enrollment code

    if (
      typeof enrollmentCode !== 'string' ||
      !/^[a-fA-F0-9]{48}$/.test(enrollmentCode)
    ) {
      return errorResponse(
        'Invalid enrollment code',
        400
      );
    }

    // STEP 7: Validate device information

    if (
      !validText(deviceName, 150) ||
      !validText(manufacturer, 100) ||
      !validText(model, 100) ||
      !validText(androidVersion, 50)
    ) {
      return errorResponse(
        'Invalid device information',
        400
      );
    }

    // STEP 8: Hash enrollment code

    const codeHash = sha256(
      enrollmentCode.toLowerCase()
    );

    // STEP 9: Create trusted Supabase server client

    const supabase = createClient(
      supabaseUrl,
      secretKey,
      {
        auth: {
          autoRefreshToken: false,
          persistSession: false
        }
      }
    );

    // STEP 10: Enforce enrollment rate limiting
    // Maximum 5 attempts per enrollment-code hash
    // within a rolling 15-minute window

    const { data: allowed, error: limitError } =
      await supabase.rpc(
        'check_radwa_enrollment_limit',
        {
          p_client_key_hash: codeHash
        }
      );

    if (limitError) {
      console.error(
        'RADWA enrollment rate-limit error:',
        limitError.code || 'Unknown'
      );

      return errorResponse(
        'Enrollment security check unavailable',
        503
      );
    }

    if (allowed !== true) {
      return errorResponse(
        'Too many enrollment attempts. Try again later.',
        429
      );
    }

    // STEP 11: Generate device authentication token

    const deviceToken =
      randomBytes(32).toString('hex');

    const deviceTokenHash =
      sha256(deviceToken);

    // STEP 12: Register device atomically

    const { data, error } = await supabase.rpc(
      'register_radwa_agent',
      {
        p_code_hash: codeHash,
        p_token_hash: deviceTokenHash,
        p_device_name: deviceName.trim(),
        p_manufacturer: manufacturer.trim(),
        p_model: model.trim(),
        p_android_version: androidVersion.trim()
      }
    );

    // STEP 13: Handle registration errors

    if (error || !data) {
      console.error(
        'RADWA enrollment failed:',
        error?.code || 'Unknown'
      );

      return errorResponse(
        'Enrollment code invalid, expired, or already used',
        400
      );
    }

    // STEP 14: Return successful registration

    return NextResponse.json(
      {
        success: true,
        deviceId: data,
        deviceToken,
        registrationStatus: 'pending',
        message:
          'Device registered. Administrator approval required.'
      },
      {
        status: 201,
        headers: {
          'Cache-Control': 'no-store'
        }
      }
    );

  } catch (error) {
    console.error(
      'RADWA registration error:',
      error instanceof Error
        ? error.name
        : 'Unknown error'
    );

    return errorResponse(
      'Registration service unavailable',
      500
    );
  }
}
