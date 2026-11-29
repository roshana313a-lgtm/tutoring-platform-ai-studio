import crypto from 'node:crypto'
import bcrypt from 'bcryptjs'

export type UserRole = 'student' | 'instructor' | 'admin'
export type ComplaintStatus = 'open' | 'in_progress' | 'resolved'

export interface UserRecord {
  id: string
  email: string
  hashed_password: string
  role: UserRole
  created_at: string
  full_name: string
  phone_number: string
  avatar_url: string
  timezone: string
  bio: string
  years_of_experience: number
  current_level: string
  date_of_birth: string | null
  education_level: string
  short_summary: string
  hourly_rate: number
  teaching_languages: string[]
  learning_goal: string
  is_approved: boolean
  is_active: boolean
}

export type PublicUser = Omit<UserRecord, 'hashed_password'>

export interface ComplaintRecord {
  id: string
  user_id: string
  subject: string
  description: string
  status: ComplaintStatus
  created_at: string
}

export interface PlatformSettings {
  institute_name: string
  support_email: string
  default_class_duration: number
  min_cancellation_hours: number
  default_hourly_rate: number
  currency: string
  commission_rate: number
  enable_email_notifications: boolean
  maintenance_mode: boolean
}

export interface StoredAvatar {
  buffer: Buffer
  contentType: string
}

const DEFAULT_SETTINGS: PlatformSettings = {
  institute_name: 'مؤسسه آموزش آنلاین',
  support_email: 'support@institute.com',
  default_class_duration: 60,
  min_cancellation_hours: 24,
  default_hourly_rate: 250000,
  currency: 'تومان',
  commission_rate: 10,
  enable_email_notifications: true,
  maintenance_mode: false,
}

function daysAgoIso(days: number): string {
  const d = new Date(Date.now() - days * 24 * 60 * 60 * 1000)
  return d.toISOString()
}

export function toPublicUser(user: UserRecord): PublicUser {
  const { hashed_password: _ignored, ...rest } = user
  return rest
}

class InMemoryStore {
  public readonly users = new Map<string, UserRecord>()
  public readonly complaints = new Map<string, ComplaintRecord>()
  public readonly avatars = new Map<string, StoredAvatar>()
  public settings: PlatformSettings = { ...DEFAULT_SETTINGS }

  constructor() {
    this.seed()
  }

  private seed(): void {
    const adminPass = bcrypt.hashSync('Admin@1234', 10)
    const demoPass = bcrypt.hashSync('Demo@1234', 10)

    const adminId = '00000000-0000-4000-8000-000000000001'
    const studentId = '00000000-0000-4000-8000-000000000002'
    const instructor1Id = '00000000-0000-4000-8000-000000000003'
    const instructor2Id = '00000000-0000-4000-8000-000000000004'
    const pendingInstructorId = '00000000-0000-4000-8000-000000000005'

    const seedUsers: UserRecord[] = [
      {
        id: adminId,
        email: 'admin@institute.com',
        hashed_password: adminPass,
        role: 'admin',
        created_at: daysAgoIso(6),
        full_name: 'System Administrator',
        phone_number: '',
        avatar_url: '',
        timezone: 'Asia/Tehran',
        bio: '',
        years_of_experience: 0,
        current_level: '',
        date_of_birth: null,
        education_level: '',
        short_summary: '',
        hourly_rate: 0,
        teaching_languages: [],
        learning_goal: '',
        is_approved: true,
        is_active: true,
      },
      {
        id: studentId,
        email: 'student@institute.com',
        hashed_password: demoPass,
        role: 'student',
        created_at: daysAgoIso(3),
        full_name: 'سارا احمدی',
        phone_number: '09120000001',
        avatar_url: '',
        timezone: 'Asia/Tehran',
        bio: '',
        years_of_experience: 0,
        current_level: 'متوسط (B1)',
        date_of_birth: '1999-05-14',
        education_level: 'کارشناسی',
        short_summary: '',
        hourly_rate: 0,
        teaching_languages: [],
        learning_goal: 'آمادگی آزمون آیلتس و تقویت مکالمه تخصصی',
        is_approved: false,
        is_active: true,
      },
      {
        id: instructor1Id,
        email: 'instructor@institute.com',
        hashed_password: demoPass,
        role: 'instructor',
        created_at: daysAgoIso(4),
        full_name: 'دکتر علی رضایی',
        phone_number: '09120000002',
        avatar_url: '',
        timezone: 'Asia/Tehran',
        bio: 'دارای مدرک دکتری آموزش زبان انگلیسی و بیش از ۸ سال سابقه تدریس دوره‌های آیلتس و مکالمه پیشرفته.',
        years_of_experience: 8,
        current_level: '',
        date_of_birth: '1988-09-21',
        education_level: 'دکتری',
        short_summary: 'مدرس تخصصی آیلتس و مکالمه انگلیسی با ۸ سال سابقه',
        hourly_rate: 350000,
        teaching_languages: ['انگلیسی', 'آیلتس'],
        learning_goal: '',
        is_approved: true,
        is_active: true,
      },
      {
        id: instructor2Id,
        email: 'maryam.karimi@institute.com',
        hashed_password: demoPass,
        role: 'instructor',
        created_at: daysAgoIso(2),
        full_name: 'مریم کریمی',
        phone_number: '09120000003',
        avatar_url: '',
        timezone: 'Asia/Tehran',
        bio: 'کارشناس ارشد ادبیات فرانسه و مدرس دوره‌های مکالمه روزمره و آمادگی آزمون‌های DELF و DALF.',
        years_of_experience: 5,
        current_level: '',
        date_of_birth: '1992-03-10',
        education_level: 'کارشناسی ارشد',
        short_summary: 'مدرس زبان فرانسه و انگلیسی برای سطوح مبتدی تا پیشرفته',
        hourly_rate: 280000,
        teaching_languages: ['فرانسه', 'انگلیسی'],
        learning_goal: '',
        is_approved: true,
        is_active: true,
      },
      {
        id: pendingInstructorId,
        email: 'pending@institute.com',
        hashed_password: demoPass,
        role: 'instructor',
        created_at: daysAgoIso(1),
        full_name: 'امیرحسین مرادی',
        phone_number: '09120000004',
        avatar_url: '',
        timezone: 'Asia/Tehran',
        bio: 'مدرس زبان آلمانی با تمرکز بر آمادگی آزمون‌های گوته سطوح A1 تا B2.',
        years_of_experience: 3,
        current_level: '',
        date_of_birth: '1994-11-02',
        education_level: 'کارشناسی',
        short_summary: 'مدرس زبان آلمانی و دوره‌های آمادگی آزمون گوته',
        hourly_rate: 240000,
        teaching_languages: ['آلمانی'],
        learning_goal: '',
        is_approved: false,
        is_active: true,
      },
    ]

    for (const user of seedUsers) {
      this.users.set(user.id, user)
    }

    const complaint1Id = '00000000-0000-4000-8000-000000000101'
    this.complaints.set(complaint1Id, {
      id: complaint1Id,
      user_id: studentId,
      subject: 'سؤال درباره زمان‌بندی کلاس‌های آزمایشی',
      description: 'لطفاً راهنمایی بفرمایید چطور می‌توانم پیش از ثبت‌نام نهایی یک جلسه آزمایشی هماهنگ کنم.',
      status: 'open',
      created_at: daysAgoIso(1),
    })
  }

  public getUserByEmail(email: string): UserRecord | undefined {
    const normalized = email.trim().toLowerCase()
    for (const user of this.users.values()) {
      if (user.email === normalized) return user
    }
    return undefined
  }

  public createUser(email: string, password: string, role: 'student' | 'instructor'): UserRecord {
    const id = crypto.randomUUID()
    const user: UserRecord = {
      id,
      email: email.trim().toLowerCase(),
      hashed_password: bcrypt.hashSync(password, 10),
      role,
      created_at: new Date().toISOString(),
      full_name: '',
      phone_number: '',
      avatar_url: '',
      timezone: 'Asia/Tehran',
      bio: '',
      years_of_experience: 0,
      current_level: '',
      date_of_birth: null,
      education_level: '',
      short_summary: '',
      hourly_rate: 0,
      teaching_languages: [],
      learning_goal: '',
      is_approved: false,
      is_active: true,
    }
    this.users.set(id, user)
    return user
  }

  public createComplaint(userId: string, subject: string, description: string): ComplaintRecord {
    const id = crypto.randomUUID()
    const complaint: ComplaintRecord = {
      id,
      user_id: userId,
      subject,
      description,
      status: 'open',
      created_at: new Date().toISOString(),
    }
    this.complaints.set(id, complaint)
    return complaint
  }
}

export const store = new InMemoryStore()
