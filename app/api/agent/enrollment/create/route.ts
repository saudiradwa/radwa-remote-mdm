import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { randomBytes, createHash } from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  try {
    const supabaseUrl =
      process.env.NEXT_PUBLIC_SUPABASE_URL;

    const publishableKey =
      process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;

    const secretKey =
      process.env.SUPABASE_SECRET_KEY;

    if (!supabaseUrl || !publishableKey || !secretKey) {
      return NextResponse.json(
        { error: 'Server configuration missing' },
        { status: 503 }
      );
    }

    // Verify administrator authentication
    const authorization =
      request.headers.get('authorization') || '';

    if (!authorization.startsWith('Bearer ')) {
      return NextResponse.json(
        { error: 'Authentication required' },
        { status: 401 }
      );
    }

    const accessToken = authorization.slice(7);

    const supabase = createClient(
      supabaseUrl,
      publishableKey
    );

    const { data: userData, error: userError } =
      await supabase.auth.getUser(accessToken);

    if (userError || !userData.user) {
      return NextResponse.json(
        { error: 'Invalid administrator session' },
        { status: 401 }
      );
    }

    // Verify administrator role
    const userClient = createClient(
      supabaseUrl,
      publishableKey,
      {
        global: {
          headers: {
            Authorization: authorization
          }
        }
      }
    );

    const { data: profile, error: profileError } =
      await userClient
        .from('admin_profiles')
        .select('role')
        .eq('id', userData.user.id)
        .single();

    if (
      profileError ||
      !profile ||
      profile.role !== 'admin'
    ) {
      return NextResponse.json(
        { error: 'Administrator access required' },
        { status: 403 }
      );
    }

    // Generate secure one-time enrollment code
    const enrollmentCode =
      randomBytes(24).toString('hex');

    const codeHash = createHash('sha256')
      .update(enrollmentCode)
      .digest('hex');

    // Expires after 10 minutes
    const expiresAt = new Date(
      Date.now() + 10 * 60 * 1000
    ).toISOString();

    const adminClient = createClient(
      supabaseUrl,
      secretKey,
      {
        auth: {
          autoRefreshToken: false,
          persistSession: false
        }
      }
    );

    const { error: insertError } =
      await adminClient
        .from('agent_enrollment_codes')
        .insert({
          code_hash: codeHash,
          expires_at: expiresAt
        });

    if (insertError) {
      console.error(
        'Enrollment code storage failed:',
        insertError.code
      );

      return NextResponse.json(
        { error: 'Unable to create enrollment code' },
        { status: 500 }
      );
    }

    return NextResponse.json(
      {
        success: true,
        enrollmentCode,
        expiresAt
      },
      {
        headers: {
          'Cache-Control': 'no-store'
        }
      }
    );

  } catch {
    return NextResponse.json(
      { error: 'Enrollment service unavailable' },
      { status: 500 }
    );
  }
}
