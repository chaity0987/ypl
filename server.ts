import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from '@supabase/supabase-js';
import {
  MAX_DOCUMENT_BYTES,
  generateReferenceId,
  mapSupabaseError,
  sanitizeFileName,
  validateCVSubmission,
  validateDocumentFile,
  validateEmployerMandate,
  validateInquiry,
} from './src/lib/submissionValidation.ts';
import {
  createSessionToken,
  extractBearerToken,
  hashPasswordScrypt,
  parseStoragePath,
  verifyPasscodeTimingSafe,
  verifyPasswordScrypt,
  verifySessionToken,
} from './src/lib/adminAuth.ts';
import {
  getDefaultSiteContent,
  mergeSiteContent,
  validateSiteContentPayload,
} from './src/lib/siteContent.ts';
import type { SiteContentState } from './src/lib/siteContent.ts';
import { resolveSupabaseConfig } from './src/lib/supabaseConfig.ts';
import {
  appendCVSubmissionMirror,
  appendEmployerMandateMirror,
  appendInquiryMirror,
  deleteLocalUploadMirror,
  deleteMirrorRecord,
  mergeSubmissionsByCode,
  readLocalUploadMirror,
  readSubmissionsMirror,
  saveLocalUploadMirror,
  updateMirrorStatus,
} from './src/lib/localSubmissionsStore.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(__dirname, '.data');
const CMS_FILE = path.join(DATA_DIR, 'site-content.json');
const ADMIN_AUTH_FILE = path.join(DATA_DIR, 'admin-auth.json');
const SUBMISSIONS_MIRROR_FILE = path.join(DATA_DIR, 'submissions.json');
const UPLOADS_MIRROR_DIR = path.join(DATA_DIR, 'uploads');

const SESSION_SECRET =
  (process.env.ADMIN_SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');
const revokedTokenJtis = new Set<string>();

const resolvedSupabase = resolveSupabaseConfig(process.env);
const supabaseProjectId = resolvedSupabase.projectId;
const supabaseUrl = resolvedSupabase.supabaseUrl;
const supabasePublicKey = resolvedSupabase.publicKey;
const supabaseServiceRoleKey = resolvedSupabase.serviceRoleKey;

const supabasePublic =
  supabaseUrl && supabasePublicKey
    ? createClient(supabaseUrl, supabasePublicKey, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      })
    : null;

const supabaseAdmin =
  supabaseUrl && supabaseServiceRoleKey
    ? createClient(supabaseUrl, supabaseServiceRoleKey, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      })
    : null;

const supabase = supabasePublic || supabaseAdmin;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_DOCUMENT_BYTES,
  },
});

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_STATUS_BY_TYPE: Record<string, Set<string>> = {
  cv: new Set(['new', 'reviewed', 'reviewing', 'shortlisted', 'interviewing', 'contacted', 'hired', 'archived']),
  employer: new Set(['new', 'reviewed', 'in_progress', 'shortlisting', 'shortlisted', 'contacted', 'closed', 'archived']),
  inquiry: new Set(['new', 'reviewed', 'contacted', 'resolved', 'archived']),
};

function getEnvAdminPasscode(): string {
  return (process.env.ADMIN_PASSCODE || '').trim();
}

async function ensureDataDir(): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
}

async function readClaimedAdminHash(): Promise<string | null> {
  if (supabaseAdmin) {
    try {
      const { data } = await supabaseAdmin
        .from('admin_config')
        .select('password_hash')
        .eq('id', 'primary_admin')
        .maybeSingle();
      if (data && typeof data.password_hash === 'string' && data.password_hash) {
        return data.password_hash;
      }
    } catch {
      // Fallback to local hash store if admin_config table is not yet created
    }
  }

  try {
    const raw = await fs.readFile(ADMIN_AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as { passwordHash?: string };
    return parsed.passwordHash || null;
  } catch {
    return null;
  }
}

async function saveClaimedAdminHash(passwordHash: string): Promise<void> {
  await ensureDataDir();
  await fs.writeFile(
    ADMIN_AUTH_FILE,
    JSON.stringify({ passwordHash, updatedAt: new Date().toISOString() }, null, 2),
    'utf8'
  );

  if (supabaseAdmin) {
    try {
      await supabaseAdmin.from('admin_config').upsert({
        id: 'primary_admin',
        password_hash: passwordHash,
        updated_at: new Date().toISOString(),
      });
    } catch {
      // Non-fatal if table is not created yet
    }
  }
}

async function readSiteContent(): Promise<SiteContentState> {
  if (supabase) {
    try {
      const { data, error } = await supabase
        .from('site_settings')
        .select('value')
        .eq('key', 'main_content')
        .maybeSingle();
      if (!error && data && data.value) {
        return mergeSiteContent(data.value);
      }
    } catch {
      // Fall back to local CMS file or defaults
    }
  }

  try {
    const raw = await fs.readFile(CMS_FILE, 'utf8');
    return mergeSiteContent(JSON.parse(raw));
  } catch {
    return getDefaultSiteContent();
  }
}

async function saveSiteContent(
  content: SiteContentState
): Promise<{ persistedToSupabase: boolean; warning?: string }> {
  await ensureDataDir();
  await fs.writeFile(CMS_FILE, JSON.stringify(content, null, 2), 'utf8');

  if (supabaseAdmin) {
    const { error } = await supabaseAdmin.from('site_settings').upsert({
      key: 'main_content',
      value: content,
      updated_at: new Date().toISOString(),
    });
    if (error) {
      return {
        persistedToSupabase: false,
        warning: `Saved locally on server, but Supabase site_settings write failed: ${error.message}`,
      };
    }
    return { persistedToSupabase: true };
  }

  return {
    persistedToSupabase: false,
    warning:
      'Changes are live and saved on the server. Add SUPABASE_SERVICE_ROLE_KEY in Secrets to sync CMS edits to Supabase site_settings across deployments.',
  };
}

async function resetSiteContent(): Promise<SiteContentState> {
  const defaults = getDefaultSiteContent();
  await ensureDataDir();
  await fs.writeFile(CMS_FILE, JSON.stringify(defaults, null, 2), 'utf8');

  if (supabaseAdmin) {
    try {
      await supabaseAdmin.from('site_settings').upsert({
        key: 'main_content',
        value: defaults,
        updated_at: new Date().toISOString(),
      });
    } catch {
      // Ignore if table not yet created
    }
  }
  return defaults;
}

function parseSingleFile(fieldName: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    upload.single(fieldName)(req, res, (err: unknown) => {
      if (!err) return next();
      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          return res.status(400).json({ error: 'File size exceeds the 10MB limit.' });
        }
        return res.status(400).json({ error: err.message });
      }
      return res.status(400).json({ error: 'Unable to process uploaded file.' });
    });
  };
}

function getSupabaseOrFail(res: Response) {
  if (!supabase) {
    res.status(503).json({
      code: 'SUPABASE_NOT_CONFIGURED',
      error:
        'Supabase connection is not configured. Set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY in the server environment.',
    });
    return null;
  }
  return supabase;
}

function requireAdminAuth(req: Request, res: Response, next: NextFunction) {
  const token = extractBearerToken(req.headers.authorization);
  if (!token) {
    return res.status(401).json({ error: 'Admin authentication required.' });
  }
  const verified = verifySessionToken(token, SESSION_SECRET, revokedTokenJtis);
  if (!verified.ok || !verified.payload) {
    return res.status(401).json({ error: 'Invalid or expired admin session.' });
  }
  res.locals.adminTokenPayload = verified.payload;
  return next();
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      supabaseConfigured: Boolean(supabase),
      hasServiceRole: Boolean(supabaseAdmin),
      projectId: supabaseProjectId || null,
      supabaseProjectId: supabaseProjectId || null,
      urlNormalized: resolvedSupabase.urlWasNormalized,
    });
  });

  // Public Website Content Endpoint
  app.get('/api/site-content', async (_req: Request, res: Response) => {
    const content = await readSiteContent();
    return res.json({ content });
  });

  // Admin Auth Endpoints
  app.get('/api/admin/auth/status', async (_req: Request, res: Response) => {
    const configuredViaEnv = Boolean(getEnvAdminPasscode());
    const claimedHash = configuredViaEnv ? null : await readClaimedAdminHash();
    return res.json({
      configuredViaEnv,
      claimed: configuredViaEnv || Boolean(claimedHash),
      hasServiceRole: Boolean(supabaseAdmin),
    });
  });

  app.post('/api/admin/auth/setup', async (req: Request, res: Response) => {
    if (getEnvAdminPasscode()) {
      return res.status(403).json({
        error: 'Admin passcode is already managed via server environment configuration.',
      });
    }

    const existingHash = await readClaimedAdminHash();
    if (existingHash) {
      return res.status(409).json({
        error: 'Admin password has already been claimed. Please sign in.',
      });
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: 'Admin password must be between 8 and 128 characters.',
      });
    }

    const hash = hashPasswordScrypt(password);
    await saveClaimedAdminHash(hash);
    const token = createSessionToken(SESSION_SECRET);
    return res.status(201).json({ token });
  });

  app.post('/api/admin/auth/login', async (req: Request, res: Response) => {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password) {
      return res.status(400).json({ error: 'Password is required.' });
    }

    const envPasscode = getEnvAdminPasscode();
    if (envPasscode) {
      if (!verifyPasscodeTimingSafe(password, envPasscode)) {
        return res.status(401).json({ error: 'Incorrect admin passcode.' });
      }
      const token = createSessionToken(SESSION_SECRET);
      return res.json({ token });
    }

    const claimedHash = await readClaimedAdminHash();
    if (!claimedHash) {
      return res.status(400).json({ error: 'Admin password has not been claimed yet.' });
    }

    if (!verifyPasswordScrypt(password, claimedHash)) {
      return res.status(401).json({ error: 'Incorrect admin password.' });
    }

    const token = createSessionToken(SESSION_SECRET);
    return res.json({ token });
  });

  app.post('/api/admin/auth/logout', requireAdminAuth, (_req: Request, res: Response) => {
    const payload = res.locals.adminTokenPayload as { jti?: string } | undefined;
    if (payload?.jti) {
      revokedTokenJtis.add(payload.jti);
    }
    return res.json({ ok: true });
  });

  // Admin CMS Content Routes
  app.put('/api/admin/site-content', requireAdminAuth, async (req: Request, res: Response) => {
    const validation = validateSiteContentPayload(req.body);
    if (!validation.ok || !validation.data) {
      return res.status(400).json({ error: validation.error || 'Invalid site content payload.' });
    }

    const result = await saveSiteContent(validation.data);
    return res.json({
      success: true,
      content: validation.data,
      persistedToSupabase: result.persistedToSupabase,
      warning: result.warning,
    });
  });

  app.post('/api/admin/site-content/reset', requireAdminAuth, async (_req: Request, res: Response) => {
    const content = await resetSiteContent();
    return res.json({ success: true, content });
  });

  // Admin Submissions Management Routes
  app.get('/api/admin/submissions', requireAdminAuth, async (_req: Request, res: Response) => {
    const mirror = await readSubmissionsMirror(SUBMISSIONS_MIRROR_FILE);

    if (!supabaseAdmin) {
      return res.json({
        serviceRoleConfigured: false,
        serviceRoleActive: false,
        usingLocalMirror: true,
        infoNotice:
          'Showing submissions captured through this website. Add SUPABASE_SERVICE_ROLE_KEY in Secrets if you also want to fetch older historical records directly from Supabase.',
        cvSubmissions: mirror.cvSubmissions,
        employerMandates: mirror.employerMandates,
        inquiries: mirror.inquiries,
      });
    }

    try {
      const [cvRes, empRes, inqRes] = await Promise.all([
        supabaseAdmin
          .from('cv_submissions')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(200),
        supabaseAdmin
          .from('employer_mandates')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(200),
        supabaseAdmin
          .from('contact_inquiries')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(200),
      ]);

      const firstError = cvRes.error || empRes.error || inqRes.error;
      if (firstError) {
        const mapped = mapSupabaseError(firstError);
        return res.json({
          serviceRoleConfigured: true,
          serviceRoleActive: false,
          usingLocalMirror: true,
          infoNotice: `Showing website-captured submissions. Direct Supabase admin query could not connect (${mapped.message}). Verify SUPABASE_SERVICE_ROLE_KEY in Secrets to sync older Supabase rows.`,
          cvSubmissions: mirror.cvSubmissions,
          employerMandates: mirror.employerMandates,
          inquiries: mirror.inquiries,
        });
      }

      return res.json({
        serviceRoleConfigured: true,
        serviceRoleActive: true,
        usingLocalMirror: false,
        cvSubmissions: mergeSubmissionsByCode(
          cvRes.data || [],
          mirror.cvSubmissions,
          (item) => item.tracking_id
        ),
        employerMandates: mergeSubmissionsByCode(
          empRes.data || [],
          mirror.employerMandates,
          (item) => item.mandate_id
        ),
        inquiries: mergeSubmissionsByCode(
          inqRes.data || [],
          mirror.inquiries,
          (item) => item.reference_id
        ),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to reach Supabase admin API.';
      return res.json({
        serviceRoleConfigured: true,
        serviceRoleActive: false,
        usingLocalMirror: true,
        infoNotice: `Showing website-captured submissions (${message}).`,
        cvSubmissions: mirror.cvSubmissions,
        employerMandates: mirror.employerMandates,
        inquiries: mirror.inquiries,
      });
    }
  });

  app.patch(
    '/api/admin/submissions/:type/:id',
    requireAdminAuth,
    async (req: Request, res: Response) => {
      const type = String(req.params.type || '');
      const id = String(req.params.id || '');
      const status = typeof req.body?.status === 'string' ? req.body.status.trim() : '';

      const allowed = ALLOWED_STATUS_BY_TYPE[type];
      if (!allowed || !UUID_REGEX.test(id)) {
        return res.status(400).json({ error: 'Invalid submission type or identifier.' });
      }
      if (!allowed.has(status)) {
        return res.status(400).json({ error: 'Invalid status value.' });
      }

      const table =
        type === 'cv'
          ? 'cv_submissions'
          : type === 'employer'
            ? 'employer_mandates'
            : 'contact_inquiries';

      const mirrorUpdated = await updateMirrorStatus(
        SUBMISSIONS_MIRROR_FILE,
        type as 'cv' | 'employer' | 'inquiry',
        id,
        status
      );

      let supabaseUpdated = false;
      if (supabaseAdmin) {
        const { error } = await supabaseAdmin.from(table).update({ status }).eq('id', id);
        if (!error) {
          supabaseUpdated = true;
        } else if (!mirrorUpdated) {
          const mapped = mapSupabaseError(error);
          return res.status(mapped.status).json({ error: mapped.message });
        }
      }

      if (!mirrorUpdated && !supabaseUpdated) {
        return res.status(404).json({ error: 'Submission record not found.' });
      }

      return res.json({ success: true });
    }
  );

  app.delete(
    '/api/admin/submissions/:type/:id',
    requireAdminAuth,
    async (req: Request, res: Response) => {
      const type = String(req.params.type || '');
      const id = String(req.params.id || '');
      if (!ALLOWED_STATUS_BY_TYPE[type] || !UUID_REGEX.test(id)) {
        return res.status(400).json({ error: 'Invalid submission type or identifier.' });
      }

      const table =
        type === 'cv'
          ? 'cv_submissions'
          : type === 'employer'
            ? 'employer_mandates'
            : 'contact_inquiries';

      const mirrorResult = await deleteMirrorRecord(
        SUBMISSIONS_MIRROR_FILE,
        type as 'cv' | 'employer' | 'inquiry',
        id
      );
      if (mirrorResult.fileStoragePath) {
        await deleteLocalUploadMirror(UPLOADS_MIRROR_DIR, mirrorResult.fileStoragePath);
      }

      let supabaseDeleted = false;
      if (supabaseAdmin) {
        if (type === 'cv' || type === 'employer') {
          const col = type === 'cv' ? 'cv_file_path' : 'jd_file_path';
          const { data: row } = await supabaseAdmin
            .from(table)
            .select(col)
            .eq('id', id)
            .maybeSingle();
          const rawPath = row ? (row as Record<string, unknown>)[col] : null;
          if (typeof rawPath === 'string') {
            const parsed = parseStoragePath(rawPath);
            if (parsed) {
              await supabaseAdmin.storage.from(parsed.bucket).remove([parsed.objectPath]);
            }
          }
        }

        const { error } = await supabaseAdmin.from(table).delete().eq('id', id);
        if (!error) {
          supabaseDeleted = true;
        } else if (!mirrorResult.deleted) {
          const mapped = mapSupabaseError(error);
          return res.status(mapped.status).json({ error: mapped.message });
        }
      }

      if (!mirrorResult.deleted && !supabaseDeleted) {
        return res.status(404).json({ error: 'Submission record not found.' });
      }

      return res.json({ success: true });
    }
  );

  app.get('/api/admin/files/download', requireAdminAuth, async (req: Request, res: Response) => {
    const rawPath = typeof req.query.path === 'string' ? req.query.path : '';
    const parsed = parseStoragePath(rawPath);
    if (!parsed) {
      return res.status(400).json({ error: 'Invalid document path.' });
    }

    const fileName = path.basename(parsed.objectPath).replace(/["\r\n]/g, '_');

    const localBuffer = await readLocalUploadMirror(UPLOADS_MIRROR_DIR, rawPath);
    if (localBuffer) {
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      return res.send(localBuffer);
    }

    if (!supabaseAdmin) {
      return res.status(404).json({
        error: 'Document file is stored in private Supabase Storage; add SUPABASE_SERVICE_ROLE_KEY in Secrets to download older remote files.',
      });
    }

    const { data, error } = await supabaseAdmin.storage
      .from(parsed.bucket)
      .download(parsed.objectPath);

    if (error || !data) {
      return res.status(404).json({ error: error?.message || 'Document not found in storage.' });
    }

    const buffer = Buffer.from(await data.arrayBuffer());
    res.setHeader('Content-Type', data.type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(buffer);
  });

  // Public Submission Endpoints
  app.post('/api/cv-submissions', parseSingleFile('cvFile'), async (req: Request, res: Response) => {
    const client = getSupabaseOrFail(res);
    if (!client) return;

    const body = (req.body || {}) as Record<string, unknown>;
    const validation = validateCVSubmission(body);
    if (!validation.ok || !validation.data) {
      return res.status(400).json({ error: validation.error || 'Invalid CV submission data.' });
    }

    const file = req.file;
    const requireFile = validation.data.source !== 'contact-page';
    const fileValidation = validateDocumentFile(
      file
        ? {
            originalName: file.originalname,
            mimeType: file.mimetype,
            size: file.size,
          }
        : null,
      requireFile
    );

    if (!fileValidation.ok) {
      return res.status(400).json({ error: fileValidation.error || 'Invalid CV file.' });
    }

    const recordId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const prefix = validation.data.targetType === 'professionals' ? 'YPL-PRO' : 'YPL-CAN';
    const trackingId = generateReferenceId(prefix);
    let storagePath: string | null = null;

    if (file) {
      const safeName = sanitizeFileName(file.originalname);
      const objectPath = `${trackingId}/${Date.now()}-${safeName}`;
      const { error: uploadError } = await client.storage
        .from('cv-uploads')
        .upload(objectPath, file.buffer, {
          contentType: file.mimetype || 'application/octet-stream',
          upsert: false,
        });

      if (uploadError) {
        console.error('[CV Storage Upload Error]', uploadError);
        const mapped = mapSupabaseError(uploadError);
        return res.status(mapped.status).json({
          code: mapped.code,
          error: mapped.message,
        });
      }

      storagePath = `cv-uploads/${objectPath}`;
    }

    const recordPayload = {
      id: recordId,
      tracking_id: trackingId,
      target_type: validation.data.targetType,
      full_name: validation.data.fullName,
      email: validation.data.email,
      phone: validation.data.phone,
      current_title: validation.data.currentTitle || null,
      experience_years: validation.data.experienceYears || null,
      industry: validation.data.industry || null,
      linkedin_url: validation.data.linkedinUrl || null,
      notes: validation.data.notes || null,
      cv_file_name: file ? file.originalname : null,
      cv_file_path: storagePath,
      source: validation.data.source || 'modal',
    };

    const { error: insertError } = await client.from('cv_submissions').insert(recordPayload);

    if (insertError) {
      console.error('[CV Insert Error]', insertError);
      const mapped = mapSupabaseError(insertError);
      return res.status(mapped.status).json({
        code: mapped.code,
        error: mapped.message,
      });
    }

    if (file && storagePath) {
      await saveLocalUploadMirror(UPLOADS_MIRROR_DIR, storagePath, file.buffer);
    }
    await appendCVSubmissionMirror(SUBMISSIONS_MIRROR_FILE, {
      ...recordPayload,
      status: 'new',
      created_at: createdAt,
    });

    return res.status(201).json({
      success: true,
      trackingId,
      fileName: file ? file.originalname : null,
      filePath: storagePath,
    });
  });

  app.post('/api/employer-mandates', parseSingleFile('jdFile'), async (req: Request, res: Response) => {
    const client = getSupabaseOrFail(res);
    if (!client) return;

    const body = (req.body || {}) as Record<string, unknown>;
    const validation = validateEmployerMandate(body);
    if (!validation.ok || !validation.data) {
      return res.status(400).json({ error: validation.error || 'Invalid employer mandate data.' });
    }

    const file = req.file;
    const fileValidation = validateDocumentFile(
      file
        ? {
            originalName: file.originalname,
            mimeType: file.mimetype,
            size: file.size,
          }
        : null,
      false
    );

    if (!fileValidation.ok) {
      return res.status(400).json({ error: fileValidation.error || 'Invalid JD document.' });
    }

    const recordId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const mandateId = generateReferenceId('YPL-EMP');
    let storagePath: string | null = null;

    if (file) {
      const safeName = sanitizeFileName(file.originalname);
      const objectPath = `${mandateId}/${Date.now()}-${safeName}`;
      const { error: uploadError } = await client.storage
        .from('jd-uploads')
        .upload(objectPath, file.buffer, {
          contentType: file.mimetype || 'application/octet-stream',
          upsert: false,
        });

      if (uploadError) {
        console.error('[JD Storage Upload Error]', uploadError);
        const mapped = mapSupabaseError(uploadError);
        return res.status(mapped.status).json({
          code: mapped.code,
          error: mapped.message,
        });
      }

      storagePath = `jd-uploads/${objectPath}`;
    }

    const recordPayload = {
      id: recordId,
      mandate_id: mandateId,
      company_name: validation.data.companyName,
      contact_person: validation.data.contactPerson,
      designation: validation.data.designation || null,
      phone: validation.data.phone,
      email: validation.data.email,
      role_title: validation.data.roleTitle,
      seniority_level: validation.data.seniorityLevel || null,
      industry: validation.data.industry || null,
      timeline: validation.data.timeline || null,
      jd_notes: validation.data.jdNotes || null,
      jd_file_name: file ? file.originalname : null,
      jd_file_path: storagePath,
      source: validation.data.source || 'modal',
    };

    const { error: insertError } = await client.from('employer_mandates').insert(recordPayload);

    if (insertError) {
      console.error('[Employer Mandate Insert Error]', insertError);
      const mapped = mapSupabaseError(insertError);
      return res.status(mapped.status).json({
        code: mapped.code,
        error: mapped.message,
      });
    }

    if (file && storagePath) {
      await saveLocalUploadMirror(UPLOADS_MIRROR_DIR, storagePath, file.buffer);
    }
    await appendEmployerMandateMirror(SUBMISSIONS_MIRROR_FILE, {
      ...recordPayload,
      status: 'new',
      created_at: createdAt,
    });

    return res.status(201).json({
      success: true,
      mandateId,
      fileName: file ? file.originalname : null,
      filePath: storagePath,
    });
  });

  app.post('/api/inquiries', async (req: Request, res: Response) => {
    const client = getSupabaseOrFail(res);
    if (!client) return;

    const body = (req.body || {}) as Record<string, unknown>;
    const validation = validateInquiry(body);
    if (!validation.ok || !validation.data) {
      return res.status(400).json({ error: validation.error || 'Invalid inquiry data.' });
    }

    const recordId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const prefix =
      validation.data.inquiryType === 'consultation'
        ? 'YPL-CNS'
        : validation.data.inquiryType === 'callback'
          ? 'YPL-CBK'
          : 'YPL';
    const referenceId = generateReferenceId(prefix);

    const recordPayload = {
      id: recordId,
      reference_id: referenceId,
      inquiry_type: validation.data.inquiryType,
      name: validation.data.name || null,
      company: validation.data.company || null,
      phone: validation.data.phone,
      email: validation.data.email || null,
      category: validation.data.category || null,
      urgency: validation.data.urgency || null,
      message: validation.data.message || null,
    };

    const { error: insertError } = await client.from('contact_inquiries').insert(recordPayload);

    if (insertError) {
      console.error('[Inquiry Insert Error]', insertError);
      const mapped = mapSupabaseError(insertError);
      return res.status(mapped.status).json({
        code: mapped.code,
        error: mapped.message,
      });
    }

    await appendInquiryMirror(SUBMISSIONS_MIRROR_FILE, {
      ...recordPayload,
      status: 'new',
      created_at: createdAt,
    });

    return res.status(201).json({
      success: true,
      referenceId,
    });
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*all', (req: Request, res: Response, next: NextFunction) => {
      if (req.path.startsWith('/api/')) return next();
      return res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`YPL server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
