import { SignJWT, jwtVerify } from 'jose';
import { cookies } from 'next/headers';

const LONGITUD_MINIMA_SECRETO = 32;

/**
 * Devuelve la llave con la que se firman y verifican las sesiones.
 * Falla cerrado: si SESSION_SECRET no está configurada o es demasiado corta,
 * lanza un error en vez de usar un valor por defecto (con un valor fijo en el
 * código cualquiera podría fabricar una sesión válida para cualquier usuario).
 */
export function getSessionSecretKey(): Uint8Array {
  const secreto = process.env.SESSION_SECRET;
  if (!secreto) {
    throw new Error('SESSION_SECRET no está configurada: no se pueden firmar ni verificar sesiones.');
  }
  if (secreto.length < LONGITUD_MINIMA_SECRETO) {
    throw new Error(`SESSION_SECRET debe tener al menos ${LONGITUD_MINIMA_SECRETO} caracteres.`);
  }
  return new TextEncoder().encode(secreto);
}

export interface SessionPayload {
  userId: string;
  userRecordId: string;
  email: string;
  nombre: string;
  expiresAt: Date;
}

export async function encrypt(payload: SessionPayload): Promise<string> {
  return new SignJWT({ ...payload })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('24h')
    .sign(getSessionSecretKey());
}

export async function decrypt(token: string): Promise<SessionPayload | null> {
  try {
    // Si falta el secreto, getSessionSecretKey() lanza y el catch devuelve null
    const { payload } = await jwtVerify(token, getSessionSecretKey(), {
      algorithms: ['HS256'],
    });
    return payload as unknown as SessionPayload;
  } catch {
    return null;
  }
}

export async function createSession(data: Omit<SessionPayload, 'expiresAt'>): Promise<void> {
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24 horas
  const session = await encrypt({ ...data, expiresAt });

  const cookieStore = await cookies();
  cookieStore.set('session', session, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    expires: expiresAt,
    sameSite: 'lax',
    path: '/',
  });
}

export async function getSession(): Promise<SessionPayload | null> {
  const cookieStore = await cookies();
  const sessionCookie = cookieStore.get('session');

  if (!sessionCookie?.value) {
    return null;
  }

  return decrypt(sessionCookie.value);
}

export async function deleteSession(): Promise<void> {
  const cookieStore = await cookies();
  cookieStore.delete('session');
}

export async function updateSession(): Promise<void> {
  const session = await getSession();
  if (!session) return;

  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const newSession = await encrypt({ ...session, expiresAt });

  const cookieStore = await cookies();
  cookieStore.set('session', newSession, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    expires: expiresAt,
    sameSite: 'lax',
    path: '/',
  });
}
