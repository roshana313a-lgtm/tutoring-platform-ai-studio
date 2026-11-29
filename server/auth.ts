import type { NextFunction, Request, Response } from 'express'
import jwt from 'jsonwebtoken'

import { store, type UserRecord, type UserRole } from './store.js'

const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-in-production'
const JWT_EXPIRE_MINUTES = Number(process.env.JWT_EXPIRE_MINUTES) || 60

const MAINTENANCE_MESSAGE = 'سامانه موقتاً در حال به‌روزرسانی است. لطفاً بعداً مراجعه کنید.'
const ALWAYS_ALLOWED_PATHS = new Set(['/health', '/api/v1/auth/login'])

export interface TokenPayload {
  sub: string
  role: UserRole
}

export interface AuthenticatedRequest extends Request {
  currentUser?: UserRecord
}

export function sendError(
  res: Response,
  statusCode: number,
  code: string,
  message: string,
  details: unknown = {},
): Response {
  return res.status(statusCode).json({
    error: {
      code,
      message,
      details,
    },
  })
}

export function createAccessToken(subject: string, role: UserRole): string {
  return jwt.sign({ sub: subject, role }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: JWT_EXPIRE_MINUTES * 60,
  })
}

export function decodeAccessToken(token: string): TokenPayload | null {
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] })
    if (
      typeof decoded === 'object' &&
      decoded !== null &&
      typeof decoded.sub === 'string' &&
      typeof decoded.role === 'string'
    ) {
      return { sub: decoded.sub, role: decoded.role as UserRole }
    }
    return null
  } catch {
    return null
  }
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization
  if (!header || !header.toLowerCase().startsWith('bearer ')) {
    return null
  }
  return header.slice(7).trim()
}

export function maintenanceMiddleware(req: Request, res: Response, next: NextFunction): void {
  const path = req.path
  if (
    !path.startsWith('/api/') ||
    ALWAYS_ALLOWED_PATHS.has(path) ||
    req.method === 'OPTIONS'
  ) {
    next()
    return
  }

  const token = extractBearerToken(req)
  const payload = token ? decodeAccessToken(token) : null
  if (payload?.role === 'admin') {
    next()
    return
  }

  if (store.settings.maintenance_mode) {
    sendError(res, 503, 'MAINTENANCE_MODE', MAINTENANCE_MESSAGE)
    return
  }

  next()
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req)
  if (!token) {
    sendError(res, 401, 'INVALID_TOKEN', 'Invalid or expired token')
    return
  }

  const payload = decodeAccessToken(token)
  if (!payload) {
    sendError(res, 401, 'INVALID_TOKEN', 'Invalid or expired token')
    return
  }

  const user = store.users.get(payload.sub)
  if (!user) {
    sendError(res, 401, 'INVALID_TOKEN', 'Invalid or expired token')
    return
  }

  req.currentUser = user
  next()
}

export function requireRole(...roles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    requireAuth(req, res, () => {
      if (!req.currentUser || !roles.includes(req.currentUser.role)) {
        sendError(res, 403, 'FORBIDDEN', 'Insufficient role')
        return
      }
      next()
    })
  }
}
