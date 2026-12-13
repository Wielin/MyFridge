// Throwaway test PKI built with the openssl CLI (present on dev machines and CI runners).
// Used by check-tls.test.ts and runtime.docker.test.ts; never by production code.
import { execFileSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export interface TestCa {
  certPath: string;
  keyPath: string;
  /** PEM of the CA certificate, to pass as a trust anchor. */
  pem: string;
}

export interface TestLeaf {
  certPath: string;
  keyPath: string;
  cert: string;
  key: string;
  notAfter: Date;
}

function openssl(args: string[]): void {
  execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'] });
}

const EC = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];

export function makeCa(dir: string, name = 'ca'): TestCa {
  const certPath = join(dir, `${name}.crt`);
  const keyPath = join(dir, `${name}.key`);
  openssl([
    'req',
    '-x509',
    ...EC,
    '-keyout',
    keyPath,
    '-out',
    certPath,
    '-days',
    '30',
    '-subj',
    `/CN=MyFridge Test CA ${name}`,
    '-addext',
    'basicConstraints=critical,CA:TRUE',
    '-addext',
    'keyUsage=critical,keyCertSign,cRLSign',
  ]);
  return { certPath, keyPath, pem: readFileSync(certPath, 'utf8') };
}

/** OpenSSL time format for `openssl ca -startdate/-enddate`. */
const asn1Time = (date: Date): string =>
  `${date.toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;

/**
 * Server certificate signed by `ca`: valid from now for `days` days, or for the fixed
 * `validity` window (e.g. one that already ended, for a really expired certificate).
 */
export function makeLeaf(
  dir: string,
  name: string,
  ca: TestCa,
  opts: { dnsNames: string[]; days: number; validity?: { from: Date; to: Date } },
): TestLeaf {
  const keyPath = join(dir, `${name}.key`);
  const csrPath = join(dir, `${name}.csr`);
  const certPath = join(dir, `${name}.crt`);
  const extPath = join(dir, `${name}.ext`);
  const san = opts.dnsNames.map((dns) => `DNS:${dns}`).join(',');
  writeFileSync(
    extPath,
    `subjectAltName=${san}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`,
  );
  openssl([
    'req',
    '-new',
    ...EC,
    '-keyout',
    keyPath,
    '-out',
    csrPath,
    '-subj',
    `/CN=${opts.dnsNames[0] ?? name}`,
  ]);
  if (opts.validity !== undefined) {
    // `openssl x509` cannot set dates in the past on OpenSSL 3.0; `openssl ca` can.
    const caDir = join(dir, `${name}-ca-db`);
    mkdirSync(join(caDir, 'certs'), { recursive: true });
    writeFileSync(join(caDir, 'index.txt'), '');
    writeFileSync(join(caDir, 'serial'), `${randomBytes(8).toString('hex')}\n`);
    const config = join(caDir, 'ca.cnf');
    writeFileSync(
      config,
      [
        '[ca]',
        'default_ca = test',
        '[test]',
        `database = ${join(caDir, 'index.txt')}`,
        `new_certs_dir = ${join(caDir, 'certs')}`,
        `serial = ${join(caDir, 'serial')}`,
        'default_md = sha256',
        'policy = any',
        'unique_subject = no',
        '[any]',
        'commonName = supplied',
        '',
      ].join('\n'),
    );
    openssl([
      'ca',
      '-batch',
      '-notext',
      '-config',
      config,
      '-cert',
      ca.certPath,
      '-keyfile',
      ca.keyPath,
      '-in',
      csrPath,
      '-startdate',
      asn1Time(opts.validity.from),
      '-enddate',
      asn1Time(opts.validity.to),
      '-extfile',
      extPath,
      '-out',
      certPath,
    ]);
  } else
    openssl([
      'x509',
      '-req',
      '-in',
      csrPath,
      '-CA',
      ca.certPath,
      '-CAkey',
      ca.keyPath,
      '-set_serial',
      `0x${randomBytes(8).toString('hex')}`,
      '-days',
      String(opts.days),
      '-extfile',
      extPath,
      '-out',
      certPath,
    ]);
  const cert = readFileSync(certPath, 'utf8');
  return {
    certPath,
    keyPath,
    cert,
    key: readFileSync(keyPath, 'utf8'),
    notAfter: new Date(new X509Certificate(cert).validTo),
  };
}
