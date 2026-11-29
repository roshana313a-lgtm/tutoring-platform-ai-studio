import crypto from 'node:crypto'
import path from 'node:path'

import bcrypt from 'bcryptjs'
import express, { type Request, type Response } from 'express'
import multer from 'multer'
import { z } from 'zod'

import {
  type AuthenticatedRequest,
  createAccessToken,
  requireAuth,
  requireRole,
  sendError,
} from './auth.js'
import { store, toPublicUser } from './store.js'

const INSTRUCTOR_ONLY_FIELDS = new Set([
  'bio',
  'years_of_experience',
  'short_summary',
  'hourly_rate',
  'teaching_languages',
])
const STUDENT_ONLY_FIELDS = new Set(['current_level', 'learning_goal'])
const MANAGED_ROLES = new Set(['student', 'instructor'])

const MAX_AVATAR_BYTES = 2 * 1024 * 1024
const ALLOWED_AVATAR_TYPES: Record<string, string> = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
  'image/gif': '.gif',
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_AVATAR_BYTES },
})

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  role: z.enum(['student', 'instructor']),
})

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string(),
})

const profileUpdateSchema = z
  .object({
    full_name: z.string().max(255).nullable().optional(),
    phone_number: z.string().max(50).nullable().optional(),
    avatar_url: z.string().max(1024).nullable().optional(),
    timezone: z.string().max(64).nullable().optional(),
    date_of_birth: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .nullable()
      .optional(),
    education_level: z.string().max(64).nullable().optional(),
    bio: z.string().max(5000).nullable().optional(),
    years_of_experience: z.number().int().min(0).nullable().optional(),
    short_summary: z.string().max(200).nullable().optional(),
    hourly_rate: z.number().int().min(0).nullable().optional(),
    teaching_languages: z.array(z.string().min(1).max(64)).max(20).nullable().optional(),
    current_level: z.string().max(64).nullable().optional(),
    learning_goal: z.string().max(1000).nullable().optional(),
  })
  .strict()

const complaintCreateSchema = z.object({
  subject: z.string().trim().min(1).max(200),
  description: z.string().trim().min(1).max(2000),
})

const complaintStatusSchema = z.object({
  status: z.enum(['in_progress', 'resolved']),
})

const trimmedOptString = (min: number, max: number) =>
  z.preprocess(
    (val) => (typeof val === 'string' ? val.trim() : val),
    z.string().min(min).max(max).nullable().optional(),
  )

const platformSettingsUpdateSchema = z
  .object({
    institute_name: trimmedOptString(1, 120),
    support_email: z.preprocess(
      (val) => (typeof val === 'string' ? val.trim() : val),
      z.string().email().nullable().optional(),
    ),
    default_class_duration: z.number().int().min(1).max(1440).nullable().optional(),
    min_cancellation_hours: z.number().int().min(0).max(720).nullable().optional(),
    default_hourly_rate: z.number().int().min(0).max(1_000_000_000).nullable().optional(),
    currency: trimmedOptString(1, 16),
    commission_rate: z.number().int().min(0).max(100).nullable().optional(),
    enable_email_notifications: z.boolean().nullable().optional(),
    maintenance_mode: z.boolean().nullable().optional(),
  })
  .strict()

function validationError(res: Response, issues: unknown): Response {
  return sendError(res, 422, 'VALIDATION_ERROR', 'Validation failed', issues)
}

function paramStr(val: string | string[] | undefined): string {
  return Array.isArray(val) ? (val[0] ?? '') : (val ?? '')
}

export function createApiRouter(): express.Router {
  const router = express.Router()

  // --- Auth ---
  router.post('/auth/register', (req: Request, res: Response) => {
    const parsed = registerSchema.safeParse(req.body)
    if (!parsed.success) {
      validationError(res, parsed.error.issues)
      return
    }

    const email = parsed.data.email.trim().toLowerCase()
    if (store.getUserByEmail(email)) {
      sendError(res, 409, 'EMAIL_EXISTS', 'Email already registered')
      return
    }

    const user = store.createUser(email, parsed.data.password, parsed.data.role)
    const access_token = createAccessToken(user.id, user.role)
    res.status(201).json({
      user: toPublicUser(user),
      access_token,
      token_type: 'bearer',
    })
  })

  router.post('/auth/login', (req: Request, res: Response) => {
    const parsed = loginSchema.safeParse(req.body)
    if (!parsed.success) {
      validationError(res, parsed.error.issues)
      return
    }

    const email = parsed.data.email.trim().toLowerCase()
    const user = store.getUserByEmail(email)
    if (!user || !bcrypt.compareSync(parsed.data.password, user.hashed_password)) {
      sendError(res, 401, 'INVALID_CREDENTIALS', 'Invalid email or password')
      return
    }

    if (!user.is_active) {
      sendError(res, 403, 'ACCOUNT_SUSPENDED', 'This account has been suspended')
      return
    }

    const access_token = createAccessToken(user.id, user.role)
    res.json({
      user: toPublicUser(user),
      access_token,
      token_type: 'bearer',
    })
  })

  router.get('/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json(toPublicUser(req.currentUser!))
  })

  router.put('/auth/profile', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const parsed = profileUpdateSchema.safeParse(req.body)
    if (!parsed.success) {
      validationError(res, parsed.error.issues)
      return
    }

    const user = req.currentUser!
    const suppliedKeys = Object.keys(parsed.data) as Array<keyof typeof parsed.data>
    const forbidden: string[] = []

    for (const key of suppliedKeys) {
      if (user.role !== 'instructor' && INSTRUCTOR_ONLY_FIELDS.has(key)) {
        forbidden.push(key)
      }
      if (user.role !== 'student' && STUDENT_ONLY_FIELDS.has(key)) {
        forbidden.push(key)
      }
    }

    if (forbidden.length > 0) {
      sendError(res, 422, 'VALIDATION_ERROR', 'Fields not allowed for this role', {
        fields: forbidden.sort(),
      })
      return
    }

    for (const [key, value] of Object.entries(parsed.data)) {
      if (value !== undefined && value !== null) {
        ;(user as unknown as Record<string, unknown>)[key] = value
      }
    }

    res.json(toPublicUser(user))
  })

  // --- Uploads ---
  router.post(
    '/uploads/avatar',
    requireAuth,
    (req: AuthenticatedRequest, res: Response) => {
      upload.single('file')(req, res, (err: unknown) => {
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
          sendError(res, 422, 'VALIDATION_ERROR', 'Avatar must be 2 MB or smaller')
          return
        }
        if (err) {
          sendError(res, 422, 'VALIDATION_ERROR', 'Invalid file upload')
          return
        }

        const file = req.file
        if (!file) {
          sendError(res, 422, 'VALIDATION_ERROR', 'Uploaded file is empty')
          return
        }

        const suffix = ALLOWED_AVATAR_TYPES[file.mimetype.toLowerCase()]
        if (!suffix) {
          sendError(
            res,
            422,
            'VALIDATION_ERROR',
            'Only JPEG, PNG, WebP or GIF images are allowed',
          )
          return
        }

        if (file.size === 0) {
          sendError(res, 422, 'VALIDATION_ERROR', 'Uploaded file is empty')
          return
        }

        const filename = `${crypto.randomUUID().replace(/-/g, '')}${suffix}`
        store.avatars.set(filename, {
          buffer: file.buffer,
          contentType: file.mimetype,
        })

        res.status(201).json({
          avatar_url: `/media/avatars/${filename}`,
        })
      })
    },
  )

  // --- Instructors (Discovery) ---
  router.get('/instructors', requireAuth, (req: Request, res: Response) => {
    const searchRaw = typeof req.query.search === 'string' ? req.query.search.trim() : ''
    const maxPriceRaw = req.query.max_price
    let maxPrice: number | null = null

    if (maxPriceRaw !== undefined && maxPriceRaw !== '') {
      const parsedPrice = Number(maxPriceRaw)
      if (!Number.isInteger(parsedPrice) || parsedPrice < 0) {
        validationError(res, [{ path: ['max_price'], message: 'Must be a non-negative integer' }])
        return
      }
      maxPrice = parsedPrice
    }

    const needle = searchRaw.toLowerCase()
    const instructors = Array.from(store.users.values())
      .filter((u) => u.role === 'instructor' && u.is_approved && u.is_active)
      .filter((u) => (maxPrice === null ? true : u.hourly_rate <= maxPrice))
      .filter((u) => {
        if (!needle) return true
        if (u.full_name.toLowerCase().includes(needle)) return true
        return u.teaching_languages.some((lang) => lang.toLowerCase().includes(needle))
      })
      .sort((a, b) => {
        const nameCmp = a.full_name.localeCompare(b.full_name)
        return nameCmp !== 0 ? nameCmp : a.email.localeCompare(b.email)
      })
      .map((u) => ({
        id: u.id,
        full_name: u.full_name,
        email: u.email,
        short_summary: u.short_summary,
        teaching_languages: u.teaching_languages,
        hourly_rate: u.hourly_rate,
        education_level: u.education_level,
        avatar_url: u.avatar_url,
        average_rating: null,
      }))

    res.json(instructors)
  })

  router.get('/instructors/:instructorId', requireAuth, (req: Request, res: Response) => {
    const u = store.users.get(paramStr(req.params.instructorId))
    if (!u || u.role !== 'instructor' || !u.is_approved || !u.is_active) {
      sendError(res, 404, 'NOT_FOUND', 'Instructor not found')
      return
    }

    res.json({
      id: u.id,
      full_name: u.full_name,
      avatar_url: u.avatar_url,
      short_summary: u.short_summary,
      bio: u.bio,
      teaching_languages: u.teaching_languages,
      hourly_rate: u.hourly_rate,
      average_rating: null,
      years_of_experience: u.years_of_experience,
      education_level: u.education_level,
    })
  })

  // --- Complaints (User submission) ---
  router.post('/complaints', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const parsed = complaintCreateSchema.safeParse(req.body)
    if (!parsed.success) {
      validationError(res, parsed.error.issues)
      return
    }

    const complaint = store.createComplaint(
      req.currentUser!.id,
      parsed.data.subject,
      parsed.data.description,
    )
    res.status(201).json(complaint)
  })

  // --- Role Dashboards ---
  router.get('/dashboard/admin/stats', requireRole('admin'), (_req: Request, res: Response) => {
    let pendingInstructors = 0
    for (const u of store.users.values()) {
      if (u.role === 'instructor' && !u.is_approved) pendingInstructors++
    }
    let openComplaints = 0
    for (const c of store.complaints.values()) {
      if (c.status === 'open') openComplaints++
    }

    res.json({
      pending_instructors: pendingInstructors,
      total_users: store.users.size,
      active_classes: 0,
      open_complaints: openComplaints,
    })
  })

  router.get(
    '/dashboard/instructor/stats',
    requireRole('instructor'),
    (_req: Request, res: Response) => {
      res.json({
        today_classes: 0,
        pending_grading: 0,
        total_students: 0,
      })
    },
  )

  router.get(
    '/dashboard/student/stats',
    requireRole('student'),
    (_req: Request, res: Response) => {
      res.json({
        upcoming_classes: 0,
        pending_homework: 0,
        average_grade: 0.0,
      })
    },
  )

  // --- Admin ---
  router.get('/admin/users', requireRole('admin'), (_req: Request, res: Response) => {
    const users = Array.from(store.users.values())
      .filter((u) => MANAGED_ROLES.has(u.role))
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map(toPublicUser)
    res.json(users)
  })

  router.patch(
    '/admin/users/:userId/suspend',
    requireRole('admin'),
    (req: Request, res: Response) => {
      const user = store.users.get(paramStr(req.params.userId))
      if (!user || !MANAGED_ROLES.has(user.role)) {
        sendError(res, 404, 'USER_NOT_FOUND', 'User not found')
        return
      }
      user.is_active = !user.is_active
      res.json(toPublicUser(user))
    },
  )

  router.get('/admin/settings', requireRole('admin'), (_req: Request, res: Response) => {
    res.json(store.settings)
  })

  router.put('/admin/settings', requireRole('admin'), (req: Request, res: Response) => {
    const parsed = platformSettingsUpdateSchema.safeParse(req.body)
    if (!parsed.success) {
      validationError(res, parsed.error.issues)
      return
    }

    for (const [key, value] of Object.entries(parsed.data)) {
      if (value !== undefined && value !== null) {
        ;(store.settings as unknown as Record<string, unknown>)[key] = value
      }
    }

    res.json(store.settings)
  })

  router.get('/admin/instructors', requireRole('admin'), (_req: Request, res: Response) => {
    const instructors = Array.from(store.users.values())
      .filter((u) => u.role === 'instructor')
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map(toPublicUser)
    res.json(instructors)
  })

  router.get('/admin/instructors/pending', requireRole('admin'), (_req: Request, res: Response) => {
    const pending = Array.from(store.users.values())
      .filter((u) => u.role === 'instructor' && !u.is_approved)
      .sort((a, b) => a.created_at.localeCompare(b.created_at))
      .map(toPublicUser)
    res.json(pending)
  })

  router.patch(
    '/admin/instructors/:instructorId/approve',
    requireRole('admin'),
    (req: Request, res: Response) => {
      const user = store.users.get(paramStr(req.params.instructorId))
      if (!user || user.role !== 'instructor') {
        sendError(res, 404, 'INSTRUCTOR_NOT_FOUND', 'Instructor not found')
        return
      }
      user.is_approved = true
      res.json(toPublicUser(user))
    },
  )

  router.patch(
    '/admin/instructors/:instructorId/reject',
    requireRole('admin'),
    (req: Request, res: Response) => {
      const user = store.users.get(paramStr(req.params.instructorId))
      if (!user || user.role !== 'instructor') {
        sendError(res, 404, 'INSTRUCTOR_NOT_FOUND', 'Instructor not found')
        return
      }
      store.users.delete(user.id)
      res.status(204).send()
    },
  )

  router.get('/admin/complaints', requireRole('admin'), (_req: Request, res: Response) => {
    const rows = Array.from(store.complaints.values())
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map((c) => {
        const submitter = store.users.get(c.user_id)
        const userEmail = submitter?.email ?? 'unknown@institute.com'
        const userName = submitter?.full_name.trim() || userEmail.split('@')[0]
        return {
          ...c,
          user_name: userName,
          user_email: userEmail,
        }
      })
    res.json(rows)
  })

  router.patch(
    '/admin/complaints/:complaintId/status',
    requireRole('admin'),
    (req: Request, res: Response) => {
      const parsed = complaintStatusSchema.safeParse(req.body)
      if (!parsed.success) {
        validationError(res, parsed.error.issues)
        return
      }

      const complaint = store.complaints.get(paramStr(req.params.complaintId))
      if (!complaint) {
        sendError(res, 404, 'COMPLAINT_NOT_FOUND', 'Complaint not found')
        return
      }

      complaint.status = parsed.data.status
      res.json(complaint)
    },
  )

  router.get('/admin/stats/registrations', requireRole('admin'), (_req: Request, res: Response) => {
    const windowDays = 7
    const now = new Date()
    const counts = new Map<string, number>()

    for (const user of store.users.values()) {
      const dayKey = user.created_at.slice(0, 10)
      counts.set(dayKey, (counts.get(dayKey) ?? 0) + 1)
    }

    const days: Array<{ date: string; count: number }> = []
    for (let offset = windowDays - 1; offset >= 0; offset--) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - offset))
      const dateStr = d.toISOString().slice(0, 10)
      days.push({
        date: dateStr,
        count: counts.get(dateStr) ?? 0,
      })
    }

    res.json({ days })
  })

  router.get('/admin/quality', requireRole('admin'), (_req: Request, res: Response) => {
    let suspended = 0
    for (const u of store.users.values()) {
      if (MANAGED_ROLES.has(u.role) && !u.is_active) suspended++
    }
    res.json({
      total_classes: 0,
      average_rating: 0.0,
      suspended_users: suspended,
    })
  })

  return router
}

export function mediaHandler(req: Request, res: Response): void {
  const filename = path.basename(paramStr(req.params.filename))
  const item = store.avatars.get(filename)
  if (!item) {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'File not found', details: {} } })
    return
  }
  res.setHeader('Content-Type', item.contentType)
  res.setHeader('Cache-Control', 'public, max-age=3600')
  res.send(item.buffer)
}
