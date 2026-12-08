// TLS for direct Postgres connections (PSILY).
//
// Umami shares the PS I Love You Supabase database, so its credentials give
// access to far more than analytics. node-postgres only uses TLS when told to:
// with no `ssl` option and no `sslmode` in DATABASE_URL it connects in
// plaintext, and fails outright once Supabase enforces SSL.
//
// Rules, in order:
// - DATABASE_SSL=false: no TLS (local Postgres, e.g. docker-compose).
// - DATABASE_CA_CERT set (Supabase CA in PEM, newlines may be written as \n):
//   full certificate and hostname verification. ssl parameters in the URL are
//   removed, because pg lets them override the ssl option.
// - sslmode in the URL: the URL decides, unchanged.
// - otherwise: encrypted, but the certificate is not verified.

const SSL_PARAMS = ['sslmode', 'sslrootcert', 'sslcert', 'sslkey', 'ssl', 'uselibpqcompat'];

/**
 * @param {string} url
 * @returns {{ connectionString: string, ssl?: { ca?: string, rejectUnauthorized: boolean } }}
 */
export function pgConnection(url) {
  if (!url || process.env.DATABASE_SSL === 'false') {
    return { connectionString: url };
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { connectionString: url };
  }

  const ca = process.env.DATABASE_CA_CERT?.replace(/\\n/g, '\n').trim();
  if (ca) {
    if (!ca.includes('BEGIN CERTIFICATE')) {
      throw new Error('DATABASE_CA_CERT is set but does not contain a PEM certificate');
    }
    for (const p of SSL_PARAMS) parsed.searchParams.delete(p);
    return { connectionString: parsed.toString(), ssl: { ca, rejectUnauthorized: true } };
  }

  if (parsed.searchParams.has('sslmode') || parsed.searchParams.has('ssl')) {
    return { connectionString: url };
  }

  return { connectionString: url, ssl: { rejectUnauthorized: false } };
}
