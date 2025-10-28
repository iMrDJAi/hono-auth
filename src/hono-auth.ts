import {
  randomBytes, createCipheriv, createDecipheriv, createHash
} from 'crypto'
import { getCookie, setCookie, deleteCookie } from 'hono/cookie'
import { HTTPException } from 'hono/http-exception'
import { encode, decode, type CBORMap } from 'microcbor'
import type { Context, Env, Input } from 'hono'


type Awaitable<T> = T | PromiseLike<T>

const DefaultEncodeToken = <T extends CBORMap>(
  token: T, tokenSecret: string
): Awaitable<string> => {
  const payload = encode(token)
  const iv = randomBytes(12)
  const derivedKey = createHash('sha256').update(tokenSecret)
    .update(iv).digest()
  const cipher = createCipheriv('aes-256-gcm', derivedKey, iv)
  const encrypted = Buffer.concat([
    cipher.update(payload), cipher.final()
  ])
  const authTag = cipher.getAuthTag()
  const combined = Buffer.concat([iv, authTag, encrypted])
  return combined.toString('base64')
}

const DefaultDecodeToken = <T extends CBORMap>(
  token: string, tokenSecret: string
): Awaitable<T> => {
  const combined = Buffer.from(token, 'base64')
  const iv = combined.subarray(0, 12)
  const authTag = combined.subarray(12, 28)
  const encrypted = combined.subarray(28)
  const derivedKey = createHash('sha256').update(tokenSecret)
    .update(iv).digest()
  const decipher = createDecipheriv('aes-256-gcm', derivedKey, iv)
  decipher.setAuthTag(authTag)
  const decrypted = Buffer.concat([
    decipher.update(encrypted), decipher.final()
  ])
  return decode<T>(decrypted)
}

/** Bare minimum token interface. */
type DefaultToken = {
  /** Subject (user identifier) */
  sub: string
  /** Issued at (in seconds) */
  iat: number
  /** Expiration time (in seconds) */
  exp: number
  /** JWT ID (session identifier) */
  jti: string
}
/** Bare minimum session interface. */
interface DefaultSession {
  sessionId: string
  userId: string
}
/** Bare user interface. */
interface DefaultUser {
  id: string
  name: string
}

/** Custom Hono context containing token, session, and user. */
type AuthContext<
  Token = DefaultToken,
  Session = DefaultSession,
  User = DefaultUser,
  E extends Env = object,
  P extends string = string,
  I extends Input = object
> = Context<E & {
  Variables: {
    token?: Token
    session?: Session
    user?: User
    redirectUrl?: string
  }
}, P, I>

interface AuthOptions<C extends AuthContext<any, any, any> = AuthContext> {
  /** Used for token encryption. Must be long and cryptographically secure */
  tokenSecret: string
  /** In seconds. Default is 24 hours */
  tokenMaxAge?: number
  /**
   * Whether to check and update token's iat and exp after tokenCallback().
   * Token will be automatically invalidated if expired. Default is `true`
   */
  autoManageToken?: boolean
  /** Use HTTPS only cookies. Default is `false`. Must change in production */
  useSecureCookie?: boolean
  /** Default is `session-cookie` */
  tokenCookieName?: string
  /**
   * Used to redirect users back after successful authentication.
   * Default is `redirect-url-cookie`
   */
  redirectUrlCookieName?: string
  /**
   * Whether to automatically redirect user to the URL from redirectUrlCookie
   * after successful authentication. Default is `true`
   */
  useRedirect?: boolean
  /** Base path for authentication routes. Default is `/auth` */
  authBasePath?: string
  /** URL of the login page. Used for redirects. Default is `/login` */
  loginPageUrl?: string
  /**
   * Custom token encoding function. Default uses CBOR payload with AES-256-GCM
   * encryption, encoded in base64
   */
  encodeToken?: <T>(token: T, tokenSecret: string) => Awaitable<string>
  /** Custom token decoding function */
  decodeToken?: <T>(token: string, tokenSecret: string) => Awaitable<T>
  /** Function to validate/update token */
  tokenCallback: (c: C, ref?: string) => Awaitable<C['var']['token'] | null>
  /** Optional function to create session object */
  sessionCallback?: (c: C, ref?: string) => Awaitable<C['var']['session'] | null>
  /** Functions to handle different authentication providers */
  providers: {
    [name: string]: (c: C) => Awaitable<{
      user?: C['var']['user'] | null
      res?: C['res'] | void
    } | null>
  }
  /** Enable debug logs. Default is `false` */
  debug?: boolean
}

/** Create authentication middleware for Hono
 * @param authOptions Authentication options
 * @return Object containing authMiddleware and authRequired function
 */
const createAuthMiddleware = <
  C extends AuthContext<any, any, any> = AuthContext
>(
  authOptions: AuthOptions<C>
) => {
  const {
    tokenSecret, tokenMaxAge = 60 * 60 * 24, autoManageToken = true,
    useSecureCookie = false, tokenCookieName = 'session-cookie',
    redirectUrlCookieName = 'redirect-url-cookie', useRedirect = true,
    authBasePath = '/auth', loginPageUrl = '/login',
    decodeToken = DefaultDecodeToken<C['var']['token'] & {}>,
    encodeToken = DefaultEncodeToken<C['var']['token'] & {}>,
    tokenCallback, sessionCallback, providers, debug = false
  } = authOptions
  const basePath = authBasePath.replace(/\/$/, '')
  const log = debug ? console.log : undefined

  const loadToken = async (c: C) => {
    const sessionCookie = getCookie(
      c, tokenCookieName, useSecureCookie ? 'secure' : void 0
    )
    log?.('[hono-auth] Session Cookie:', sessionCookie)
    if (sessionCookie) try {
      const token = await decodeToken(sessionCookie, tokenSecret)
      c.set('token', token)
    } catch {
      c.set('token', undefined)
    }
    log?.('[hono-auth] Decoded Token:', c.var.token)
  }

  const updateToken = async (c: C, endpoint?: string) => {
    let token = await tokenCallback(c, endpoint)
    if (token && autoManageToken) {
      if (Date.now() / 1000 >= token.exp) {
        token = null
        log?.('[hono-auth] Token expired')
      } else {
        token.iat = Date.now() / 1000
        token.exp = token.iat + tokenMaxAge
      }
    }

    // Undo previous Set-Cookie for the token cookie
    const setCookies = c.res.headers.getSetCookie()
    c.res.headers.delete('Set-Cookie')
    for (const cookie of setCookies) {
      if (cookie.startsWith(`${tokenCookieName}=`)) continue
      c.res.headers.append('Set-Cookie', cookie)
    }

    log?.('[hono-auth] token' in c.var, c.var.token, c.var)
    if (!token) {
      if ('token' in c.var) deleteCookie(c, tokenCookieName)
    } else {
      c.set('token', token || undefined)
      log?.('[hono-auth] New Token:', c.var.token)
      const tokenData = await encodeToken(c.var.token, tokenSecret)
      log?.('[hono-auth] Encoded Token:', tokenData)
      setCookie(c, tokenCookieName, tokenData, {
        secure: useSecureCookie,
        maxAge: tokenMaxAge,
        httpOnly: true,
        sameSite: 'lax',
        path: '/'
      })
    }
  }

  const updateSession = async (c: C, endpoint?: string) => {
    const session = await sessionCallback?.(c, endpoint)
    c.set('session', session || undefined)
    log?.('[hono-auth] Session:', c.var.session)
  }

  const loadRedirectUrl = (c: C) => {
    const redirectUrlCookie = getCookie(
      c, redirectUrlCookieName, useSecureCookie ? 'secure' : void 0
    )
    log?.('[hono-auth] Redirect URL Cookie:', redirectUrlCookie)
    if (redirectUrlCookie) try {
      const redirectUrl = decodeURIComponent(redirectUrlCookie)
      c.set('redirectUrl', redirectUrl)
    } catch {
      c.set('redirectUrl', '/')
    }
    log?.('[hono-auth] Redirect URL:', c.var.redirectUrl)
  }

  const authMiddleware = async (c: C, next: () => Promise<void>) => {
    try {
      await loadToken(c)
      await updateToken(c)
      await updateSession(c)

      if (!c.req.path.startsWith(basePath)) return next()
      const [, endpoint] = /^\/([a-zA-Z0-9-]+)\/?$/
        .exec(c.req.path.slice(basePath.length)) || []
      log?.('[hono-auth] Base path:', basePath, 'Endpoint:', endpoint)

      // Endpoints must be lowercase
      if (!endpoint || endpoint !== endpoint.toLowerCase())
        return c.json({ error: 'ENDPOINT_NOT_FOUND' }, 404)

      if (useRedirect) loadRedirectUrl(c)

      const provider = providers[endpoint]
      log?.('[hono-auth] Provider:', provider)
      if (!provider) return c.json({ error: 'ENDPOINT_NOT_FOUND' }, 404)

      const { user, res } = await provider(c) || {}
      c.set('user', user || undefined)
      if (res instanceof Response) c.res = res
      log?.('[hono-auth] User:', c.var.user)
      log?.('[hono-auth] Response:', c.res)

      await updateToken(c, endpoint)
      await updateSession(c, endpoint)

      if (res instanceof Response) return c.res
      if (useRedirect) {
        if (!c.var.user) return c.redirect(
          loginPageUrl + '?error=AUTH_FAILED', 302
        )
        if (c.var.redirectUrl) deleteCookie(c, redirectUrlCookieName)
        return c.redirect(c.var.redirectUrl || '/', 302)
      }
      if (!c.var.user) return c.json({ error: 'AUTH_FAILED' }, 401)
      return c.json({ success: true })
    } catch (err) {
      log?.('[hono-auth] authMiddleware error:', err)
      if (err instanceof HTTPException)
        return err.getResponse()
      return c.json({
        error: process.env.NODE_ENV === 'development'
          && err instanceof Error
          ? err.message : 'SOMETHING_WENT_WRONG'
      }, 500)
    }
  }

  const authRequired = (c: C) => {
    if (useRedirect && c.req.method === 'GET') {
      const currentUrl = encodeURIComponent(c.req.url)
      setCookie(c, redirectUrlCookieName, currentUrl, {
        secure: useSecureCookie,
        maxAge: 300, // 5 minutes
        httpOnly: true,
        sameSite: 'lax',
        path: '/'
      })
      return c.redirect(loginPageUrl, 302)
    }
    return c.json({ error: 'AUTHENTICATION_REQUIRED' }, 401)
  }

  return {
    /**
     * Authentication middleware for Hono
     * @param c Hono context
     * @param next Next middleware
     * @return Response
     */
    authMiddleware,
    /**
     * A helper function to handle unauthenticated scenarios
     * - Sets redirect URL cookie and redirects GET requests to login
     * page if `useRedirect` is `true`
     * - Otherwise, responds with error: AUTHENTICATION_REQUIRED 401
     * @param c Hono context
     * @return 302 or 401 Response
     */
    authRequired
  }
}

export { createAuthMiddleware, DefaultEncodeToken, DefaultDecodeToken }
export type {
  AuthContext, AuthOptions, Awaitable,
  DefaultToken, DefaultSession, DefaultUser,
}
