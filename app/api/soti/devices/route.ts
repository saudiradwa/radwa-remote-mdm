import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function fail(message: string, status: number) {
  return NextResponse.json(
    { error: message },
    {
      status,
      headers: {
        'Cache-Control': 'no-store'
      }
    }
  );
}

export async function GET(request: NextRequest) {

  // STEP 1: Verify Supabase authentication

  const auth = request.headers.get('authorization') || '';

  if (!auth.startsWith('Bearer ')) {
    return fail('Sign in required', 401);
  }

  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;

  if (!url || !key) {
    return fail('Supabase configuration missing', 503);
  }

  const sb = createClient(url, key, {
    global: {
      headers: {
        Authorization: auth
      }
    }
  });

  const {
    data: { user },
    error: userError
  } = await sb.auth.getUser(auth.slice(7));

  if (userError || !user) {
    return fail('Session expired', 401);
  }

  // STEP 2: Verify authorized administrator profile

  const {
    data: profile,
    error: profileError
  } = await sb
    .from('admin_profiles')
    .select('role')
    .eq('id', user.id)
    .maybeSingle();

  if (
    profileError ||
    !profile ||
    !['admin', 'technician', 'viewer'].includes(profile.role)
  ) {
    return fail('Access denied', 403);
  }

  // STEP 3: Load SOTI configuration

  const host =
    process.env.SOTI_BASE_URL ||
    'https://a0010941.mobicontrol.cloud';

  const client = process.env.SOTI_CLIENT_ID;
  const secret = process.env.SOTI_CLIENT_SECRET;

  const username = process.env.SOTI_ADMIN_USERNAME;
  const password = process.env.SOTI_ADMIN_PASSWORD;

  if (!client || !secret || !username || !password) {
    return fail(
      'SOTI backend credentials are not configured',
      503
    );
  }

  try {

    const base = new URL(host);

    if (
      base.protocol !== 'https:' ||
      base.hostname !== 'a0010941.mobicontrol.cloud'
    ) {
      return fail('Invalid SOTI host configuration', 503);
    }

    // STEP 4: Authenticate with SOTI

    const tokenResponse = await fetch(
      `${base.origin}/MobiControl/api/token`,
      {
        method: 'POST',

        headers: {
          Authorization:
            'Basic ' +
            Buffer.from(
              client + ':' + secret
            ).toString('base64'),

          'Content-Type':
            'application/x-www-form-urlencoded',

          'Accept-Language': 'en-US'
        },

        body: new URLSearchParams({
          grant_type: 'password',
          username,
          password
        }),

        cache: 'no-store',
        signal: AbortSignal.timeout(15000)
      }
    );

    if (!tokenResponse.ok) {
      console.error(
        'SOTI authentication HTTP status:',
        tokenResponse.status
      );

      return fail('SOTI authentication failed', 502);
    }

    const token = await tokenResponse.json();

    if (!token.access_token) {
      return fail(
        'SOTI did not return an access token',
        502
      );
    }

    console.log('SOTI authentication successful');

    // STEP 5: Retrieve up to 500 SOTI devices

    const devicesResponse = await fetch(
      `${base.origin}/MobiControl/api/devices?Skip=0&Take=500`,
      {
        method: 'GET',

        headers: {
          Authorization:
            'Bearer ' + token.access_token,

          Accept: 'application/json',

          'Accept-Language': 'en-US'
        },

        cache: 'no-store',
        signal: AbortSignal.timeout(20000)
      }
    );

    // STEP 6: Handle SOTI retrieval errors

    if (!devicesResponse.ok) {

      const errorBody = await devicesResponse.text();

      console.error(
        'SOTI Response Status:',
        devicesResponse.status
      );

      console.error(
        'SOTI Response Content Type:',
        devicesResponse.headers.get('content-type')
      );

      let errorCode = 'Not provided';
      let errorCategory = 'Other error';

      try {

        const parsed = JSON.parse(errorBody);

        const candidate =
          parsed?.errorCode ??
          parsed?.code ??
          parsed?.error?.code ??
          parsed?.error;

        if (
          typeof candidate === 'string' &&
          /^[A-Za-z0-9_.-]{1,80}$/.test(candidate)
        ) {
          errorCode = candidate;
        } else if (
          typeof candidate === 'number' &&
          Number.isFinite(candidate)
        ) {
          errorCode = String(candidate);
        }

        const message = String(
          parsed?.message ??
          parsed?.Message ??
          parsed?.error_description ??
          parsed?.error?.message ??
          ''
        ).toLowerCase();

        if (message.includes('culture')) {
          errorCategory = 'Invalid culture or language';
        } else if (message.includes('permission')) {
          errorCategory = 'Permission issue';
        } else if (message.includes('invalid')) {
          errorCategory = 'Invalid request';
        } else if (message.includes('unauthorized')) {
          errorCategory = 'Unauthorized';
        }

      } catch {
        errorCategory = 'Non-JSON error response';
      }

      console.error('SOTI Error Code:', errorCode);

      console.error(
        'SOTI Response Category:',
        errorCategory
      );

      return fail('SOTI device retrieval failed', 502);
    }

    console.log('SOTI device retrieval successful');

    // STEP 7: Parse SOTI device response

    const payload = await devicesResponse.json();

    const list = Array.isArray(payload)
      ? payload
      : Array.isArray(payload?.Data)
      ? payload.Data
      : Array.isArray(payload?.Items)
      ? payload.Items
      : Array.isArray(payload?.devices)
      ? payload.devices
      : null;

    if (!list) {
      console.error('Unrecognized SOTI response format');

      return fail(
        'Unrecognized SOTI device response',
        502
      );
    }

    console.log(
      'Total SOTI records retrieved:',
      list.length
    );

    // STEP 8: Filter Zebra handheld devices

    const devices = list
      .filter((d: any) => {

        const manufacturer = String(
          d.Manufacturer ??
          d.manufacturer ??
          d.DeviceManufacturer ??
          ''
        ).toLowerCase();

        const model = String(
          d.Model ??
          d.DeviceModel ??
          d.model ??
          ''
        ).toUpperCase();

        return (
          manufacturer.includes('zebra') ||
          /^(TC|MC|EC|HC|ET|WT|PS|RS)\d/.test(model)
        );

      })
      .map((d: any) => ({

        id: String(
          d.DeviceId ??
          d.deviceId ??
          d.Id ??
          ''
        ),

        name: String(
          d.DeviceName ??
          d.deviceName ??
          'Unnamed device'
        ),

        model: String(
          d.Model ??
          d.DeviceModel ??
          d.model ??
          'Unknown'
        ),

        status: String(
          d.ConnectionStatus ??
          d.Status ??
          'unknown'
        ),

        battery:
          d.BatteryLevel ??
          d.Battery ??
          null,

        lastSeen:
          d.LastConnected ??
          d.LastSeen ??
          null

      }));

    console.log(
      'Zebra devices retrieved:',
      devices.length
    );

    // STEP 9: Return Zebra device inventory

    return NextResponse.json(
      {
        devices,
        notice: 'Read-only SOTI Zebra device inventory.'
      },
      {
        headers: {
          'Cache-Control': 'no-store'
        }
      }
    );

  } catch (error) {

    console.error(
      'SOTI connection error:',
      error instanceof Error
        ? error.name
        : 'Unknown error'
    );

    return fail(
      'Unable to contact SOTI securely',
      502
    );
  }
}
