# RADWA REMOTE MDM — Web Dashboard Starter

This is a **read-only, preliminary** Next.js dashboard, not a complete MDM or remote-control implementation.

## Deploy with GitHub + Vercel
1. Extract the ZIP and upload its contents to your **private** `radwa-remote-mdm` GitHub repository (replace the initial README).
2. In Vercel, select **Add New > Project**, import the repository, and select the Next.js framework.
3. Add environment variables from `.env.example`: `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`.
4. Deploy. In Supabase Auth, provision an approved administrator email/password. Configure production site URL and redirect URLs.
5. The existing SQL explicitly revokes authenticated access to the tables. The dashboard therefore **will not show devices** until you implement server-side, role-checked data access and SOTI synchronization. Do **not** remove security controls just to populate the screen.

## Architecture and security
- SOTI is the only MDM device-owner controller. No second device-owner agent should be installed.
- The SOTI API credentials belong exclusively in a secure server-side integration with audited, role-checked operations; this starter intentionally does **not** call SOTI or store those secrets.
- Do not put a Supabase secret/service-role key or SOTI credentials in `NEXT_PUBLIC_` environment variables.
- Device inventory, locking, app deployment, and remote-control integration require separate server-side development and API capability verification.
- Avoid storing device IMEI/serial in logs or screenshots. Revoke previously exposed bearer tokens.

## Local development
`npm install` then `npm run dev` (Node.js 20+ recommended). Copy `.env.example` to `.env.local` and fill only the publishable key. No API secrets needed for this starter.
