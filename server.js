import "dotenv/config";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import nodemailer from "nodemailer";
import { createDatabase } from "./database.js";
import {
  ADMIN_ROLES,
  hashEmailVerificationCode,
  hashAdminPin,
  isValidAdminPin,
  isValidAdminId,
  isValidSouthAfricanIdNumber,
  newAdminId,
  newAdminPin,
  newEmailVerificationCode,
  normalizeAdminId,
  normalizeAdminPin,
  verifyAdminPin
} from "./admin-auth.js";
import {
  amountToCents,
  calculateOrder,
  centsToAmount,
  createOrderFingerprint,
  DEFAULT_SHIPPING_SETTINGS,
  equalHash,
  makeHash,
  validateDeliveryAddress,
  ValidationError
} from "./domain.js";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const ORDER_FIELDS = [
  "SiteCode", "CountryCode", "CurrencyCode", "Amount", "TransactionReference", "BankReference",
  "Optional1", "Optional2", "Optional3", "Optional4", "Optional5", "Customer",
  "CancelUrl", "ErrorUrl", "SuccessUrl", "NotifyUrl", "IsTest"
];
const PAYMENT_SESSION_TTL_MS = 20 * 60 * 1000;
const ADMIN_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PRODUCT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,29}$/;
const FULFILLMENT_STATUSES = new Set([
  "awaiting_fulfillment", "processing", "shipped", "delivered", "inventory_review"
]);
const NOTIFICATION_FIELDS = [
  "SiteCode", "TransactionId", "TransactionReference", "Amount", "Status",
  "Optional1", "Optional2", "Optional3", "Optional4", "Optional5",
  "CurrencyCode", "IsTest", "StatusMessage"
];
const allowedStaticFiles = new Set([
  "index.html", "store.html", "products.html", "cart.html", "checkout.html",
  "payment-success.html", "payment-failed.html", "about.html", "policy.html", "terms.html",
  "store.css", "store.js",
  "admin.html", "admin.css", "admin.js"
]);

function requiredEnv(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function getConfig() {
  const nodeEnv = process.env.NODE_ENV || "development";
  const publicUrl = new URL(requiredEnv("PUBLIC_BASE_URL"));
  const isLoopback = ["localhost", "127.0.0.1", "::1"].includes(publicUrl.hostname);
  if (publicUrl.protocol !== "https:" && !(nodeEnv !== "production" && isLoopback && publicUrl.protocol === "http:")) {
    throw new Error("PUBLIC_BASE_URL must use HTTPS (HTTP is allowed for localhost development only).");
  }
  if (publicUrl.username || publicUrl.password || publicUrl.search || publicUrl.hash || publicUrl.pathname !== "/") {
    throw new Error("PUBLIC_BASE_URL must be a site origin without credentials, path, query, or fragment.");
  }

  const apiUrl = new URL(process.env.OZOW_API_BASE_URL || "https://api.ozow.com");
  if (apiUrl.protocol !== "https:" || apiUrl.username || apiUrl.password || apiUrl.search || apiUrl.hash
    || apiUrl.pathname !== "/" || !["api.ozow.com", "stagingapi.ozow.com"].includes(apiUrl.hostname)) {
    throw new Error("OZOW_API_BASE_URL must be the official Ozow API or staging API origin.");
  }
  const isTestValue = process.env.OZOW_IS_TEST;
  if (!["true", "false"].includes(isTestValue || "")) {
    throw new Error("Set OZOW_IS_TEST explicitly to true for testing or false for live payments.");
  }
  if (nodeEnv === "production" && isTestValue !== "false") {
    throw new Error("Set OZOW_IS_TEST=false before starting the production server.");
  }

  const ozowSiteCode = process.env.OZOW_SITE_CODE?.trim() || "";
  const ozowPrivateKey = process.env.OZOW_PRIVATE_KEY?.trim() || "";
  const ozowApiKey = process.env.OZOW_API_KEY?.trim() || "";
  const ozowCredentials = [ozowSiteCode, ozowPrivateKey, ozowApiKey];
  const ozowConfigured = ozowCredentials.every(Boolean);
  if (ozowCredentials.some(Boolean) && !ozowConfigured) {
    throw new Error("Configure all three Ozow merchant credentials, or leave all three blank in local development.");
  }
  if (nodeEnv === "production" && !ozowConfigured) {
    throw new Error("OZOW_SITE_CODE, OZOW_PRIVATE_KEY, and OZOW_API_KEY are required in production.");
  }

  const sessionSecret = process.env.ADMIN_SESSION_SECRET?.trim() || "";
  const smtpPort = Number(process.env.SMTP_PORT || 587);
  const sqlServerPort = Number(process.env.MSSQL_PORT || 1433);
  if (sessionSecret && sessionSecret.length < 32) {
    throw new Error("ADMIN_SESSION_SECRET must be at least 32 characters.");
  }
  if (!Number.isInteger(sqlServerPort) || sqlServerPort < 1 || sqlServerPort > 65535) {
    throw new Error("MSSQL_PORT must be a valid TCP port.");
  }

  return {
    nodeEnv,
    port: Number(process.env.PORT || 8080),
    database: {
      server: requiredEnv("MSSQL_SERVER"),
      port: sqlServerPort,
      database: requiredEnv("MSSQL_DATABASE"),
      user: requiredEnv("MSSQL_USER"),
      password: requiredEnv("MSSQL_PASSWORD"),
      encrypt: process.env.MSSQL_ENCRYPT === "true" || nodeEnv === "production",
      trustServerCertificate: nodeEnv !== "production" && process.env.MSSQL_TRUST_SERVER_CERTIFICATE === "true"
    },
    publicBaseUrl: publicUrl.toString().replace(/\/$/, ""),
    ozowSiteCode,
    ozowPrivateKey,
    ozowApiKey,
    ozowConfigured,
    ozowIsTest: isTestValue === "true",
    ozowApiBaseUrl: apiUrl.toString().replace(/\/$/, ""),
    adminSessionSecret: sessionSecret,
    smtpHost: process.env.SMTP_HOST?.trim() || "",
    smtpPort,
    smtpSecure: process.env.SMTP_SECURE === "true",
    smtpAuth: process.env.SMTP_AUTH !== "false",
    smtpUser: process.env.SMTP_USER?.trim() || "",
    smtpPass: process.env.SMTP_PASS?.trim() || "",
    smtpFrom: process.env.SMTP_FROM?.trim() || ""
  };
}

const config = getConfig();
const TERMS_VERSION = "2026-12-04";
const TERMS_EFFECTIVE_DATE = "2026-12-04";
const DEFAULT_SITE_SETTINGS = Object.freeze({
  storeOpen: true,
  announcement: "Thoughtful goods, delivered across South Africa",
  advertEnabled: false,
  advertMediaType: "",
  advertMedia: "",
  advertAltText: "",
  advertHeadline: "",
  advertMessage: "",
  advertButtonText: "",
  advertButtonUrl: "",
  ...DEFAULT_SHIPPING_SETTINGS
});

function smtpEncryptionKey() {
  if (!config.adminSessionSecret) {
    throw new Error("ADMIN_SESSION_SECRET must be configured before saving SMTP credentials.");
  }
  return crypto.scryptSync(config.adminSessionSecret, "cannibus-smtp-settings-v1", 32);
}

function encryptSmtpPassword(password) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", smtpEncryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(password, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString("base64url")).join(".");
}

function decryptSmtpPassword(value) {
  const [ivValue, tagValue, ciphertextValue] = String(value).split(".");
  if (!ivValue || !tagValue || !ciphertextValue) throw new Error("Stored SMTP password is invalid.");
  const decipher = crypto.createDecipheriv("aes-256-gcm", smtpEncryptionKey(), Buffer.from(ivValue, "base64url"));
  decipher.setAuthTag(Buffer.from(tagValue, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertextValue, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

function ozowEncryptionKey() {
  if (!config.adminSessionSecret) {
    throw new Error("ADMIN_SESSION_SECRET must be configured before saving Ozow credentials.");
  }
  return crypto.scryptSync(config.adminSessionSecret, "cannibus-ozow-settings-v1", 32);
}

function encryptOzowSecret(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", ozowEncryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString("base64url")).join(".");
}

function decryptOzowSecret(value) {
  const [ivValue, tagValue, ciphertextValue] = String(value).split(".");
  if (!ivValue || !tagValue || !ciphertextValue) throw new Error("Stored Ozow credential is invalid.");
  const decipher = crypto.createDecipheriv("aes-256-gcm", ozowEncryptionKey(), Buffer.from(ivValue, "base64url"));
  decipher.setAuthTag(Buffer.from(tagValue, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertextValue, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

async function loadStoredOzowSettings() {
  try {
  const result = await pool.query(
    "SELECT site_code, private_key_ciphertext, api_key_ciphertext, is_test, api_base_url FROM admin_ozow_settings WHERE id = 1"
  );
  if (!result.rowCount) return;
  const row = result.rows[0];
  const privateKey = decryptOzowSecret(row.private_key_ciphertext);
  const apiKey = decryptOzowSecret(row.api_key_ciphertext);
  config.ozowSiteCode = row.site_code;
  config.ozowPrivateKey = privateKey;
  config.ozowApiKey = apiKey;
  config.ozowIsTest = row.is_test;
  config.ozowApiBaseUrl = row.api_base_url;
  config.ozowConfigured = true;
  } catch (error) {
    console.error("Could not load saved Ozow settings; environment settings or checkout disablement remain in effect.", error);
  }
}

function adminSignupIdEncryptionKey() {
  if (!config.adminSessionSecret) {
    throw new Error("ADMIN_SESSION_SECRET must be configured before accepting staff applications.");
  }
  return crypto.scryptSync(config.adminSessionSecret, "cannibus-admin-signup-id-v1", 32);
}

function encryptSignupIdNumber(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", adminSignupIdEncryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return {
    ciphertext: ciphertext.toString("base64url"),
    iv: iv.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url")
  };
}

function decryptSignupIdNumber(application) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    adminSignupIdEncryptionKey(),
    Buffer.from(application.id_number_iv, "base64url")
  );
  decipher.setAuthTag(Buffer.from(application.id_number_tag, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(application.id_number_ciphertext, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

function matchesVerificationHash(expected, supplied) {
  if (typeof supplied !== "string" || !/^[a-f\d]{64}$/i.test(supplied)) return false;
  return crypto.timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(supplied, "hex"));
}

async function getMailTransporter() {
  const result = await pool.query(
    "SELECT host, port, secure, auth_enabled, username, password_ciphertext, sender FROM admin_smtp_settings WHERE id = 1"
  );
  if (result.rowCount) {
    const settings = result.rows[0];
    return {
      transporter: nodemailer.createTransport({
        host: settings.host,
        port: settings.port,
        secure: settings.secure,
        ...(settings.auth_enabled
          ? { auth: { user: settings.username, pass: decryptSmtpPassword(settings.password_ciphertext) } }
          : {})
      }),
      sender: settings.sender
    };
  }
  if (config.smtpHost && config.smtpFrom && (!config.smtpAuth || (config.smtpUser && config.smtpPass))) {
    return {
      transporter: nodemailer.createTransport({
        host: config.smtpHost,
        port: config.smtpPort,
        secure: config.smtpSecure,
        ...(config.smtpAuth
          ? { auth: { user: config.smtpUser, pass: config.smtpPass } }
          : {})
      }),
      sender: config.smtpFrom
    };
  }
  return null;
}

function normalizeEmailRecipients(value) {
  if (typeof value !== "string") return [];
  const unique = new Set();
  for (const recipient of value.split(/[,;]/)) {
    const email = recipient.trim().toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) unique.add(email);
  }
  return [...unique];
}

async function sendPaidOrderDeliveryEmail(order) {
  const mail = await getMailTransporter();
  if (!mail) return;
  const [settingResult] = await Promise.all([
    pool.query("SELECT recipient_name, email, phone, address, address2, city, province, postal_code FROM admin_delivery_settings WHERE id = 1")
  ]);
  if (!settingResult.rowCount) return;
  const setting = settingResult.rows[0];
  const recipients = normalizeEmailRecipients(setting.email);
  if (!recipients.length) return;

  const customer = order.delivery_address || {};
  const destinationAddress = [setting.address, setting.address2, setting.city, setting.province, setting.postal_code]
    .filter(Boolean).join(", ");
  const itemLines = (order.items || []).map((item) => `${item.quantity || 1} x ${item.name || item.productId || "Item"}`);
  const text = [
    `Paid order: ${order.order_number}`,
    `Customer: ${customer.name || ""}`,
    `Customer email: ${customer.email || ""}`,
    `Customer phone: ${customer.phone || ""}`,
    `Customer address: ${[customer.address, customer.address2, customer.city, customer.province, customer.postalCode].filter(Boolean).join(", ")}`,
    "",
    "Items:",
    ...itemLines,
    "",
    `Deliver to: ${setting.recipient_name}`,
    `Destination address: ${destinationAddress}`,
    `Destination phone: ${setting.phone}`
  ].join("\n");

  await mail.transporter.sendMail({
    from: mail.sender,
    to: recipients,
    subject: `Paid order ${order.order_number} - delivery details`,
    text,
    html: text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll("\n", "<br>")
  });
}
if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
  throw new Error("PORT must be a valid TCP port.");
}

const transientDatabaseErrorCodes = new Set(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENETUNREACH", "ESOCKET", "ETIMEOUT", "ECONNCLOSED"]);

function isTransientDatabaseError(error) {
  return transientDatabaseErrorCodes.has(error?.code) || /timeout expired|connection.*(closed|refused|reset)/i.test(error?.message || "");
}

function isUniqueConstraintViolation(error, name) {
  return [2601, 2627].includes(error?.number) && String(error.message || "").includes(name);
}

async function retryDatabaseOperation(operation, description) {
  while (true) {
    try {
      return await operation();
    } catch (error) {
      if (!isTransientDatabaseError(error)) throw error;
      console.warn(`${description} unavailable; retrying database connection in 5 seconds.`, error.message);
      await new Promise((resolve) => setTimeout(resolve, 5000));
    }
  }
}

const database = createDatabase(config.database);
const pool = {
  query: (...args) => retryDatabaseOperation(() => database.query(...args), "SQL Server"),
  connect: () => retryDatabaseOperation(() => database.connect(), "SQL Server"),
  end: () => database.end()
};

async function acquireTransactionLock(client, resource) {
  const result = await client.query(
    "DECLARE @lockResult int; EXEC @lockResult = sp_getapplock @Resource = $1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 15000; SELECT @lockResult AS lock_result;",
    [resource]
  );
  if (result.rows[0]?.lock_result < 0) throw new Error(`Could not acquire database lock: ${resource}`);
}

const app = express();
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      formAction: ["'self'", "https://pay.ozow.com"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"]
    }
  }
}));
app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});
app.use(express.json({ limit: "450mb", strict: true }));
app.use(express.urlencoded({ extended: false, limit: "16kb" }));

const orderLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { message: "Too many checkout attempts. Please wait a few minutes and try again." }
});

function newOrderNumber() {
  return `FF${crypto.randomBytes(9).toString("hex").toUpperCase()}`;
}

function paymentReturnUrl(pathname, orderId) {
  const url = new URL(pathname, `${config.publicBaseUrl}/`);
  url.searchParams.set("orderId", orderId);
  if (url.toString().length > 150) throw new Error("PUBLIC_BASE_URL is too long for Ozow payment callback URLs.");
  return url.toString();
}

async function initializeDatabase() {
  const schema = await fs.readFile(path.join(ROOT, "schema.sql"), "utf8");
  await pool.query(schema);
}

function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function secretsMatch(supplied, expected) {
  const suppliedHash = crypto.createHash("sha256").update(supplied).digest();
  const expectedHash = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(suppliedHash, expectedHash);
}

function requestAdminId(value) {
  const adminId = normalizeAdminId(value);
  if (!isValidAdminId(adminId)) throw new ValidationError("Enter a valid ADMIN-ID, such as ADM-12AB34CD.");
  return adminId;
}

function normalizeStaffRole(value) {
  if (typeof value !== "string") return "";
  const normalized = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  const aliases = {
    website: "website_management",
    website_manager: "website_management",
    website_management: "website_management",
    delivery: "delivery_management",
    delivery_manager: "delivery_management",
    delivery_management: "delivery_management",
    staff: "staff_management",
    staff_manager: "staff_management",
    staff_management: "staff_management",
    top: "top_management",
    top_manager: "top_management",
    top_management: "top_management"
  };
  return aliases[normalized] || "";
}

const PASSWORD_ERROR = "Password must be at least 12 characters and include uppercase, lowercase, number and symbol.";

function requestAdminPin(value) {
  const pin = normalizeAdminPin(value);
  if (!isValidAdminPin(pin)) {
    throw new ValidationError(PASSWORD_ERROR);
  }
  return pin;
}

async function createAdminSession(adminId, res, queryable = pool) {
  const sessionToken = crypto.randomBytes(32).toString("hex");
  const sessionExpiry = new Date(Date.now() + ADMIN_SESSION_TTL_MS);
  await queryable.query("DELETE FROM admin_sessions WHERE expires_at <= now()");
  await queryable.query(
    "INSERT INTO admin_sessions (token_hash, admin_id, expires_at) VALUES ($1, $2, $3)",
    [hashSessionToken(sessionToken), adminId, sessionExpiry]
  );
  res.setHeader(
    "Set-Cookie",
    `${adminSessionCookieName()}=${sessionToken}; ${cookieOptions("/", ADMIN_SESSION_TTL_MS / 1000)}`
  );
}

function adminSessionCookieName() {
  return config.publicBaseUrl.startsWith("https://")
    ? "__Host-field_found_admin"
    : "field_found_admin_session";
}

function readCookie(req, name) {
  const cookie = req.headers.cookie?.split(";").map((part) => part.trim())
    .find((part) => part.startsWith(`${name}=`));
  if (!cookie) return "";
  try {
    return decodeURIComponent(cookie.slice(name.length + 1));
  } catch {
    return "";
  }
}

function cookieOptions(pathname, maxAge) {
  const secure = config.publicBaseUrl.startsWith("https://");
  return `Path=${pathname}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

async function loadAdminSession(req) {
  const token = readCookie(req, adminSessionCookieName());
  if (!/^[a-f\d]{64}$/i.test(token)) return;
  const result = await pool.query(
    `SELECT a.admin_id, a.display_name, a.role, a.password_reset_required
     FROM admin_sessions s
     JOIN staff_admins a ON a.admin_id = s.admin_id AND a.active = true
     WHERE s.token_hash = $1 AND s.expires_at > now()`,
    [hashSessionToken(token)]
  );
  if (result.rowCount) {
    req.adminUser = {
      adminId: result.rows[0].admin_id,
      displayName: result.rows[0].display_name,
      role: result.rows[0].role,
      passwordResetRequired: result.rows[0].password_reset_required
    };
  }
}

async function optionalAdminSession(req, _res, next) {
  try {
    await loadAdminSession(req);
    next();
  } catch (error) {
    next(error);
  }
}

function requireRoles(...roles) {
  return async (req, res, next) => {
    try {
      await loadAdminSession(req);
      if (!req.adminUser) {
        return res.status(401).json({ message: "Sign in with an authorized staff account to continue." });
      }
      if (req.adminUser.passwordResetRequired && req.path !== "/api/admin/logout") {
        return res.status(428).json({ message: "Change your temporary password before continuing." });
      }
      if (req.adminUser.role !== "top_management" && !roles.includes(req.adminUser.role)) {
        return res.status(403).json({ message: "Your staff role does not allow this action." });
      }
      next();
    } catch (error) {
      next(error);
    }
  };
}

const requireAdmin = requireRoles("website_management", "delivery_management", "top_management");
const requireWebsiteManagement = requireRoles("website_management");
const requireDeliveryManagement = requireRoles("delivery_management");
const requireStaffManagement = requireRoles("staff_management");
const requireTopManagement = requireRoles("top_management");

function requireSameOrigin(req, res, next) {
  const origin = req.get("Origin");
  const allowedOrigins = new Set([config.publicBaseUrl]);
  if (config.publicBaseUrl.startsWith("https://localhost:")) {
    allowedOrigins.add(config.publicBaseUrl.replace("https://localhost:", "https://127.0.0.1:"));
  }
  const referer = req.get("Referer");
  let refererOrigin = "";
  if (referer) {
    try { refererOrigin = new URL(referer).origin; } catch {}
  }
  const isExplicitSameOrigin = !origin
    && (req.get("Sec-Fetch-Site") === "same-origin" || allowedOrigins.has(refererOrigin));
  const publicHost = (() => {
    try { return new URL(config.publicBaseUrl).host; } catch { return ""; }
  })();
  let originHostname = "";
  if (origin) {
    try { originHostname = new URL(origin).hostname; } catch {}
  }
  const isLocalLoopbackOrigin = config.nodeEnv !== "production"
    && ["localhost", "127.0.0.1", "::1"].includes(originHostname);
  const isLocalDevelopmentRequest = config.nodeEnv !== "production"
    && !origin
    && req.get("Host") === publicHost;
  if ((!origin && !isExplicitSameOrigin && !isLocalDevelopmentRequest)
    || (origin && !allowedOrigins.has(origin) && !isLocalLoopbackOrigin)) {
    return res.status(403).json({ message: "This admin action must come from the store website." });
  }
  next();
}

function adminText(value, field, maxLength, { required = true } = {}) {
  if (typeof value !== "string") {
    if (!required && (value === undefined || value === null)) return "";
    throw new ValidationError(`${field} is required.`);
  }
  const normalized = value.trim();
  if (required && !normalized) throw new ValidationError(`${field} is required.`);
  if (normalized.length > maxLength) throw new ValidationError(`${field} must be ${maxLength} characters or fewer.`);
  return normalized;
}

function publicProduct(product) {
  return {
    id: product.id,
    name: product.name,
    description: product.description,
    image: product.image,
    priceCents: product.price_cents,
    price: product.price_cents / 100,
    stock: product.stock_quantity,
    active: product.active
  };
}

function publicSiteSettings(row) {
  let advertMediaItems = Array.isArray(row?.advert_media_items) ? row.advert_media_items : [];
  if (!advertMediaItems.length && row?.advert_media) {
    advertMediaItems = [{ type: row.advert_media_type || "image", dataUrl: row.advert_media }];
  }
  return {
    storeOpen: row?.store_open ?? DEFAULT_SITE_SETTINGS.storeOpen,
    paymentConfigured: config.ozowConfigured,
    announcement: row?.announcement_text ?? DEFAULT_SITE_SETTINGS.announcement,
    shippingFeeCents: row?.shipping_fee_cents ?? DEFAULT_SITE_SETTINGS.shippingFeeCents,
    freeShippingThresholdCents: row?.free_shipping_threshold_cents ?? DEFAULT_SITE_SETTINGS.freeShippingThresholdCents,
    advertEnabled: row?.advert_enabled ?? DEFAULT_SITE_SETTINGS.advertEnabled,
    advertMediaType: row?.advert_media_type ?? DEFAULT_SITE_SETTINGS.advertMediaType,
    advertMedia: row?.advert_media ?? DEFAULT_SITE_SETTINGS.advertMedia,
    advertMediaItems,
    advertAltText: row?.advert_alt_text ?? DEFAULT_SITE_SETTINGS.advertAltText,
    advertHeadline: row?.advert_headline ?? DEFAULT_SITE_SETTINGS.advertHeadline,
    advertMessage: row?.advert_message ?? DEFAULT_SITE_SETTINGS.advertMessage,
    advertButtonText: row?.advert_button_text ?? DEFAULT_SITE_SETTINGS.advertButtonText,
    advertButtonUrl: row?.advert_button_url ?? DEFAULT_SITE_SETTINGS.advertButtonUrl
  };
}

function escapeCsv(value) {
  let text = String(value ?? "");
  if (/^[\t\r ]*[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function csvRow(values) {
  return values.map(escapeCsv).join(",");
}

async function writeAdminAudit(client, adminId, action, entityType, entityId, details) {
  await client.query(
    `INSERT INTO admin_audit_log (admin_id, action, entity_type, entity_id, details)
    VALUES ($1, $2, $3, $4, $5)`,
    [adminId, action, entityType, entityId, JSON.stringify(details)]
  );
}

function validateProductPayload(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ValidationError("Product details are required.");
  }
  const id = adminText(body.id, "Product ID", 30).toLowerCase();
  if (!PRODUCT_ID_PATTERN.test(id)) throw new ValidationError("Product ID must use lowercase letters, numbers, and hyphens.");
  const name = adminText(body.name, "Product name", 120);
  const description = adminText(body.description, "Product description", 500);
  const image = typeof body.image === "string" ? body.image : "";
  if (image && (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(image) || image.length > 2800000)) {
    throw new ValidationError("Upload a JPG, PNG, or WebP image smaller than 2 MB.");
  }
  const priceCents = amountToCents(body.price);
  if (priceCents === null || priceCents < 1 || priceCents > 999999999) {
    throw new ValidationError("Enter a valid product price in ZAR.");
  }
  const stockQuantity = body.stockQuantity;
  if (!Number.isSafeInteger(stockQuantity) || stockQuantity < 0 || stockQuantity > 1000000) {
    throw new ValidationError("Stock must be a whole number between 0 and 1,000,000.");
  }
  if (typeof body.active !== "boolean") throw new ValidationError("Product availability must be selected.");
  return { id, name, description, image, priceCents, stockQuantity, active: body.active };
}

async function reserveOrderInventory(client, items, { requireActive = true } = {}) {
  const productIds = items.map((item) => item.productId).sort();
  const result = await client.query(
    "SELECT id, stock_quantity, active FROM products WITH (UPDLOCK, ROWLOCK) WHERE id IN ($1) ORDER BY id",
    [productIds]
  );
  const byId = new Map(result.rows.map((product) => [product.id, product]));
  for (const item of items) {
    const product = byId.get(item.productId);
    if (!product || (requireActive && !product.active)) {
      throw new ValidationError(`"${item.name}" is no longer available.`);
    }
    if (product.stock_quantity < item.quantity) {
      throw new StockConflictError(`Only ${product.stock_quantity} of "${item.name}" are currently available.`);
    }
  }
  for (const item of items) {
    await client.query(
      "UPDATE products SET stock_quantity = stock_quantity - $2, updated_at = now() WHERE id = $1",
      [item.productId, item.quantity]
    );
  }
}

async function releaseOrderInventory(client, order) {
  if (!order.inventory_reserved) return;
  for (const item of order.items) {
    await client.query(
      "UPDATE products SET stock_quantity = stock_quantity + $2, updated_at = now() WHERE id = $1",
      [item.productId, item.quantity]
    );
  }
}

async function expireStaleOrders() {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const stale = await client.query(
      `SELECT TOP (100) id, items, inventory_reserved
       FROM orders WITH (UPDLOCK, ROWLOCK, READPAST)
       WHERE status = 'pending' AND inventory_reserved = 1
         AND COALESCE(payment_session_started_at, created_at) <= DATEADD(minute, -20, SYSUTCDATETIME())
       ORDER BY created_at
       `
    );
    for (const order of stale.rows) {
      await releaseOrderInventory(client, order);
      await client.query(
          `UPDATE orders SET status = 'failed', inventory_reserved = 0,
            ozow_status_message = 'Payment session expired', updated_at = SYSUTCDATETIME()
         WHERE id = $1`,
        [order.id]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back stale-order cleanup.", rollbackError);
    });
    throw error;
  } finally {
    client.release();
  }
}

class StockConflictError extends Error {}

async function createOrder(req, res, next) {
  let client;
  let transactionStarted = false;
  try {
    if (req.body?.termsAccepted !== true || req.body?.termsVersion !== TERMS_VERSION) {
      throw new ValidationError("Accept the current Terms and Conditions before placing your order.");
    }
    if (!config.ozowConfigured) {
      return res.status(503).json({ message: "Bank EFT checkout is unavailable until Ozow merchant credentials are configured." });
    }
    if (!req.is("application/json")) {
      return res.status(415).json({ message: "Checkout requests must use application/json." });
    }
    if (req.body?.paymentMethod !== "ozow_eft") {
      return res.status(400).json({ message: "Bank EFT through Ozow is the supported payment method." });
    }
    const suppliedIdempotencyKey = req.get("Idempotency-Key");
    if (typeof suppliedIdempotencyKey !== "string" || !UUID_PATTERN.test(suppliedIdempotencyKey)) {
      throw new ValidationError("A valid checkout idempotency key is required.");
    }
    const idempotencyKey = suppliedIdempotencyKey.toLowerCase();
    const deliveryAddress = validateDeliveryAddress(req.body.deliveryAddress);
    const fingerprint = createOrderFingerprint(req.body.items, deliveryAddress);
    if (!Array.isArray(req.body.items) || req.body.items.some((item) =>
      !item || typeof item.productId !== "string" || !PRODUCT_ID_PATTERN.test(item.productId))) {
      throw new ValidationError("Your bag contains an invalid product.");
    }
    const productIds = [...new Set(req.body.items.map((item) => item.productId))].sort();
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    await acquireTransactionLock(client, `order:${idempotencyKey}`);
    const previous = await client.query(
      "SELECT id, order_number, request_fingerprint FROM orders WHERE idempotency_key = $1",
      [idempotencyKey]
    );
    if (previous.rowCount) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      if (previous.rows[0].request_fingerprint !== fingerprint) {
        return res.status(409).json({
          message: "This checkout attempt was already used for different order details. Refresh checkout and try again."
        });
      }
      return res.status(200).json({
        orderId: previous.rows[0].id,
        orderNumber: previous.rows[0].order_number,
        paymentUrl: `/api/orders/${previous.rows[0].id}/pay`,
        replayed: true
      });
    }
    const siteSettingsResult = await client.query(
      `SELECT store_open, announcement_text, shipping_fee_cents, free_shipping_threshold_cents,
              advert_enabled, advert_media_type, advert_media, advert_media_items, advert_alt_text,
              advert_headline, advert_message, advert_button_text, advert_button_url
      FROM site_settings WITH (HOLDLOCK) WHERE id = 1`
    );
    const siteSettings = publicSiteSettings(siteSettingsResult.rows[0]);
    if (!siteSettings.storeOpen) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(503).json({ message: "The store is temporarily closed for new orders." });
    }
    const catalogResult = await client.query(
      "SELECT id, name, price_cents FROM products WITH (UPDLOCK, ROWLOCK) WHERE id IN ($1) AND active = 1 ORDER BY id",
      [productIds]
    );
    const catalog = Object.fromEntries(catalogResult.rows.map((product) => [
      product.id,
      { name: product.name, priceCents: product.price_cents }
    ]));
    const { items, subtotalCents, shippingCents, totalCents } = calculateOrder(req.body.items, catalog, siteSettings);
    await reserveOrderInventory(client, items);
    const id = crypto.randomUUID();
    const orderNumber = newOrderNumber();
    const inserted = await client.query(
      `INSERT INTO orders
        (id, order_number, items, delivery_address, subtotal_cents, shipping_cents, total_cents,
         idempotency_key, request_fingerprint, inventory_reserved, terms_accepted, terms_version, terms_accepted_at)
       OUTPUT inserted.id, inserted.order_number
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, 1, $10, SYSUTCDATETIME())`,
      [
        id, orderNumber, JSON.stringify(items), JSON.stringify(deliveryAddress),
        subtotalCents, shippingCents, totalCents, idempotencyKey, fingerprint, TERMS_VERSION
      ]
    );
    if (inserted.rowCount) {
      await client.query("COMMIT");
      transactionStarted = false;
      return res.status(201).json({
        orderId: id,
        orderNumber,
        paymentUrl: `/api/orders/${id}/pay`,
        replayed: false
      });
    }

    await client.query("ROLLBACK");
    transactionStarted = false;
    const existing = await pool.query(
      "SELECT id, order_number, request_fingerprint FROM orders WHERE idempotency_key = $1",
      [idempotencyKey]
    );
    if (!existing.rowCount) throw new Error("The checkout request could not be resolved after a duplicate submission.");
    if (existing.rows[0].request_fingerprint !== fingerprint) {
      return res.status(409).json({
        message: "This checkout attempt was already used for different order details. Refresh checkout and try again."
      });
    }
    return res.status(200).json({
      orderId: existing.rows[0].id,
      orderNumber: existing.rows[0].order_number,
      paymentUrl: `/api/orders/${existing.rows[0].id}/pay`,
      replayed: true
    });
  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch((rollbackError) => {
        console.error("Could not roll back order creation.", rollbackError);
      });
    }
    next(error);
  } finally {
    client?.release();
  }
}

function buildOzowRequest(order) {
  const fields = {
    SiteCode: config.ozowSiteCode,
    CountryCode: "ZA",
    CurrencyCode: "ZAR",
    Amount: centsToAmount(order.total_cents),
    TransactionReference: order.order_number,
    BankReference: order.order_number.slice(0, 20),
    Optional1: order.id,
    Optional2: "",
    Optional3: "",
    Optional4: "",
    Optional5: "",
    Customer: order.delivery_address.name,
    CancelUrl: paymentReturnUrl("/payments/failed", order.id),
    ErrorUrl: paymentReturnUrl("/payments/failed", order.id),
    SuccessUrl: paymentReturnUrl("/payments/success", order.id),
    NotifyUrl: new URL("/api/ozow/notify", `${config.publicBaseUrl}/`).toString(),
    IsTest: String(config.ozowIsTest)
  };
  for (const [field, max] of Object.entries({
    SiteCode: 50, CountryCode: 2, CurrencyCode: 3, Amount: 9, TransactionReference: 50,
    BankReference: 20, Optional1: 50, Optional2: 50, Optional3: 50, Optional4: 50, Optional5: 50,
    Customer: 100, CancelUrl: 150, ErrorUrl: 150, SuccessUrl: 150, NotifyUrl: 150
  })) {
    if (fields[field].length > max) throw new Error(`Ozow ${field} exceeds its documented field length.`);
  }
  fields.HashCheck = makeHash(ORDER_FIELDS.map((field) => fields[field]), config.ozowPrivateKey);
  return fields;
}

function renderOzowPost(fields, nonce) {
  const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
  const inputs = Object.entries(fields).map(([name, value]) =>
    `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`
  ).join("");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Redirecting to Ozow</title><body><p>Connecting securely to Ozow…</p><form id="ozow" method="post" action="https://pay.ozow.com">${inputs}<button type="submit">Continue to Ozow</button></form><script nonce="${nonce}">document.getElementById("ozow").submit()</script></body></html>`;
}

async function startPayment(req, res, next, { retry = false } = {}) {
  let client;
  try {
    if (!config.ozowConfigured) {
      return res.status(503).type("text").send("Ozow merchant credentials are not configured.");
    }
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query("SELECT * FROM orders WITH (UPDLOCK, ROWLOCK) WHERE id = $1", [req.params.id]);
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Order not found." });
    }
    const order = result.rows[0];
    if (order.status === "paid") {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "This order is already paid." });
    }
    if (retry && !["cancelled", "failed"].includes(order.status) && !paymentSessionExpired(order)) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "This order cannot be retried while its payment session is active or confirmed." });
    }
    if (!retry && order.payment_attempts > 0 && !paymentSessionExpired(order)) {
      await client.query("ROLLBACK");
      return res.status(409).type("text").send("An Ozow payment session was already started for this order.");
    }
    if (!order.inventory_reserved) await reserveOrderInventory(client, order.items);
    const fields = buildOzowRequest(order);
    await client.query(
      `UPDATE orders
       SET status = 'pending', inventory_reserved = true, payment_attempts = payment_attempts + 1,
           payment_session_started_at = now(), updated_at = now()
       WHERE id = $1`,
      [order.id]
    );
    await client.query("COMMIT");

    const nonce = crypto.randomBytes(18).toString("base64");
    res.setHeader("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; form-action https://pay.ozow.com; base-uri 'none'; frame-ancestors 'none'`);
    res.type("html").send(renderOzowPost(fields, nonce));
  } catch (error) {
    if (client) {
      await client.query("ROLLBACK").catch((rollbackError) => console.error("Could not roll back payment-session transaction.", rollbackError));
    }
    next(error);
  } finally {
    client?.release();
  }
}

async function verifyOzowTransaction(order, notification) {
  const url = new URL("/GetTransactionByReference", `${config.ozowApiBaseUrl}/`);
  url.searchParams.set("siteCode", config.ozowSiteCode);
  url.searchParams.set("transactionReference", order.order_number);
  url.searchParams.set("isTest", String(config.ozowIsTest));
  const response = await fetch(url, {
    headers: { ApiKey: config.ozowApiKey, Accept: "application/json" },
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) throw new Error(`Ozow transaction verification returned HTTP ${response.status}.`);
  const transactions = await response.json();
  if (!Array.isArray(transactions)) throw new Error("Ozow transaction verification returned an unexpected response.");
  return transactions.find((transaction) =>
    transaction.SiteCode === config.ozowSiteCode
    && transaction.TransactionReference === order.order_number
    && transaction.TransactionId === notification.TransactionId
    && transaction.CurrencyCode === "ZAR"
    && amountToCents(transaction.Amount) === order.total_cents
    && transaction.Status === notification.Status
  );
}

async function receiveOzowNotification(req, res, next) {
  try {
    if (!config.ozowConfigured) return res.status(503).send("Ozow merchant credentials are not configured.");
    const body = req.body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return res.status(400).send("Invalid notification.");
    }
    if (NOTIFICATION_FIELDS.some((field) => body[field] !== undefined && typeof body[field] !== "string")) {
      return res.status(400).send("Invalid notification fields.");
    }
    const expectedHash = makeHash(NOTIFICATION_FIELDS.map((field) => body[field] ?? ""), config.ozowPrivateKey);
    if (!equalHash(expectedHash, body.Hash)) return res.status(400).send("Invalid notification signature.");
    if (body.SiteCode !== config.ozowSiteCode || body.CurrencyCode !== "ZAR" || body.IsTest !== String(config.ozowIsTest)) {
      return res.status(400).send("Notification does not match this merchant site.");
    }
    const reference = body.TransactionReference?.trim();
    const transactionId = body.TransactionId?.trim();
    if (!reference || reference.length > 50 || !transactionId || transactionId.length > 50) {
      return res.status(400).send("Notification is missing its transaction reference or identifier.");
    }
    if (!["Complete", "Cancelled", "Error"].includes(body.Status)) {
      return res.status(400).send("Unsupported Ozow payment status.");
    }
    if (amountToCents(body.Amount) === null) return res.status(400).send("Invalid payment amount.");
    const result = await pool.query("SELECT * FROM orders WHERE order_number = $1", [reference]);
    if (!result.rowCount) return res.status(404).send("Order not found.");
    const order = result.rows[0];
    if (body.Optional1 !== order.id) return res.status(400).send("Payment order identifier does not match.");
    if (amountToCents(body.Amount) !== order.total_cents) {
      return res.status(400).send("Payment amount does not match the order.");
    }

    const verified = await verifyOzowTransaction(order, { ...body, TransactionId: transactionId });
    if (!verified) return res.status(409).send("Ozow transaction could not be verified.");

    const nextStatus = body.Status === "Complete" ? "paid"
      : body.Status === "Cancelled" ? "cancelled"
        : body.Status === "Error" ? "failed" : null;
    if (!nextStatus) return res.status(400).send("Unsupported Ozow payment status.");
    const client = await pool.connect();
    let shouldSendPaidEmail = false;
    try {
      await client.query("BEGIN");
      const current = await client.query(
        "SELECT status, items, inventory_reserved FROM orders WITH (UPDLOCK, ROWLOCK) WHERE id = $1",
        [order.id]
      );
      if (!current.rowCount) {
        await client.query("ROLLBACK");
        return res.status(404).send("Order not found.");
      }
      const currentOrder = current.rows[0];
      if (currentOrder.status === "paid" && nextStatus !== "paid") {
        await client.query("ROLLBACK");
        return res.status(409).send("A paid order cannot be changed to an unsuccessful status.");
      }
      let inventoryReview = false;
      if (nextStatus === "paid" && currentOrder.status !== "paid" && !currentOrder.inventory_reserved) {
        try {
          await reserveOrderInventory(client, currentOrder.items, { requireActive: false });
        } catch (error) {
          if (!(error instanceof StockConflictError)) throw error;
          inventoryReview = true;
          console.error(`Paid order ${order.order_number} needs inventory review.`);
        }
      } else if (nextStatus !== "paid") {
        await releaseOrderInventory(client, currentOrder);
      }
      await client.query(
        `UPDATE orders
         SET status = $2, inventory_reserved = false,
             fulfillment_status = CASE WHEN $5 THEN 'inventory_review' ELSE fulfillment_status END,
             ozow_transaction_id = $3, ozow_status_message = $4, updated_at = now()
         WHERE id = $1`,
        [order.id, nextStatus, transactionId, (body.StatusMessage || "").slice(0, 150), inventoryReview]
      );
      await client.query("COMMIT");
      shouldSendPaidEmail = nextStatus === "paid" && currentOrder.status !== "paid";
    } catch (error) {
      await client.query("ROLLBACK").catch((rollbackError) => {
        console.error("Could not roll back payment notification transaction.", rollbackError);
      });
      throw error;
    } finally {
      client.release();
    }
    if (shouldSendPaidEmail) {
      sendPaidOrderDeliveryEmail(order).catch((error) => {
        console.error(`Could not email delivery details for order ${order.order_number}.`, error);
      });
    }
    return res.status(200).send("OK");
  } catch (error) {
    next(error);
  }
}

function validateOrderId(value) {
  return typeof value === "string" && UUID_PATTERN.test(value);
}

function paymentSessionExpired(order) {
  return order.status === "pending"
    && order.payment_session_started_at
    && Date.now() - new Date(order.payment_session_started_at).getTime() >= PAYMENT_SESSION_TTL_MS;
}

app.get("/", (_req, res) => res.sendFile(path.join(ROOT, "index.html")));
app.get("/index.html", (_req, res) => res.sendFile(path.join(ROOT, "index.html")));
for (const file of allowedStaticFiles) {
  if (file === "index.html") continue;
  app.get(`/${file}`, (_req, res) => res.sendFile(path.join(ROOT, file)));
}

app.get("/healthz", (_req, res) => {
  res.json({ status: "ok" });
});

async function checkDatabaseReadiness(_req, res, next) {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ready" });
  } catch (error) {
    next(error);
  }
}

app.get("/readyz", checkDatabaseReadiness);
app.get("/api/health", checkDatabaseReadiness);

app.get("/admin", (_req, res) => res.redirect(302, "/admin.html"));
app.get("/api/terms", (_req, res) => {
  res.json({ version: TERMS_VERSION, effectiveDate: TERMS_EFFECTIVE_DATE });
});
app.get("/api/site-settings", async (_req, res, next) => {
  if (config.nodeEnv === "test") return res.json(publicSiteSettings(null));
  try {
    const result = await pool.query(
      `SELECT store_open, announcement_text, shipping_fee_cents, free_shipping_threshold_cents,
              advert_enabled, advert_media_type, advert_media, advert_media_items, advert_alt_text,
              advert_headline, advert_message, advert_button_text, advert_button_url
       FROM site_settings WHERE id = 1`
    );
    res.json(publicSiteSettings(result.rows[0]));
  } catch (error) {
    next(error);
  }
});

app.get("/api/products", async (_req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT id, name, description, image, price_cents, stock_quantity, active FROM products WHERE active = true ORDER BY name"
    );
    res.json({ products: result.rows.map(publicProduct) });
  } catch (error) {
    next(error);
  }
});

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: "Too many sign-in attempts. Please wait a few minutes and try again."
});
const signupLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { message: "Too many staff applications. Try again later." }
});
const signupCodeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { message: "Too many verification attempts. Try again later." }
});
app.use("/api/admin", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

app.get("/api/admin/session", optionalAdminSession, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT EXISTS (
         SELECT 1 FROM staff_admins
         WHERE active = true AND login_pin_hash IS NOT NULL
       ) AS has_staff`
    );
    res.json({
      authenticated: Boolean(req.adminUser),
      user: req.adminUser || null,
      passwordResetRequired: Boolean(req.adminUser?.passwordResetRequired),
      loginConfigured: result.rows[0].has_staff
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/setup", signupLimiter, requireSameOrigin, submitStaffAccessRequest);

async function submitStaffAccessRequest(req, res, next) {
  let client;
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Staff applications are unavailable. Configure ADMIN_SESSION_SECRET on the server." });
    }
    const mail = await getMailTransporter();
    if (!mail) return res.status(503).json({ message: "Staff applications require configured email delivery." });
    const displayName = adminText(req.body?.displayName, "Full name", 80);
    const email = adminText(req.body?.email, "Email address", 254).toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ValidationError("Enter a valid email address.");
    const cellNumber = adminText(req.body?.cellNumber, "Cell number", 30);
    if (!/^(?:\+27|0)\d{9}$/.test(cellNumber.replace(/[\s()-]/g, ""))) {
      throw new ValidationError("Enter a valid South African cell number.");
    }
    const age = Number(req.body?.age);
    if (!Number.isInteger(age) || age < 18 || age > 120) throw new ValidationError("Applicants must be at least 18 years old.");
    const idNumber = adminText(req.body?.idNumber, "South African ID number", 13);
    if (!isValidSouthAfricanIdNumber(idNumber)) throw new ValidationError("Enter a valid 13-digit South African ID number.");
    const requestedRole = normalizeStaffRole(req.body?.requestedRole);
    if (!["website_management", "delivery_management", "staff_management"].includes(requestedRole)) {
      throw new ValidationError("Select a valid requested staff position.");
    }
    const encryptedId = encryptSignupIdNumber(idNumber);
    const applicationId = crypto.randomUUID();
    const code = newEmailVerificationCode();
    const verificationHash = hashEmailVerificationCode(applicationId, email, code, config.adminSessionSecret);
    client = await pool.connect();
    await client.query("BEGIN");
    const existingStaff = await client.query(
      "SELECT 1 FROM staff_admins WHERE lower(email) = $1 AND active = true",
      [email]
    );
    if (existingStaff.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "An active staff account already uses this email." });
    }
    await client.query(
      `INSERT INTO admin_signups
         (id, display_name, email, cell_number, age, requested_role,
          id_number_ciphertext, id_number_iv, id_number_tag,
          email_verification_hash, verification_expires_at, verification_sent_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())`,
      [applicationId, displayName, email, cellNumber, age, requestedRole,
        encryptedId.ciphertext, encryptedId.iv, encryptedId.tag,
        verificationHash, new Date(Date.now() + 20 * 60 * 1000)]
    );
    await client.query("COMMIT");
    client.release();
    client = null;
    try {
      await mail.transporter.sendMail({
        from: mail.sender,
        to: email,
        subject: "Verify your Cannibus staff application",
        text: `Your email verification code is ${code}. It expires in 20 minutes. After verification, Top Management will review your application. This code is not an account password.`
      });
    } catch (error) {
      console.error("Could not send staff application verification email.", error);
      return res.status(202).json({
        applicationId,
        verificationSent: false,
        message: "Your application is saved, but the verification email could not be sent. Use the resend-code option to try again."
      });
    }
    res.status(202).json({ applicationId, message: "Verification code sent to your email address." });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    if (isUniqueConstraintViolation(error, "admin_signups_pending_email_idx")) {
      return res.status(409).json({ message: "An application for this email is already awaiting a decision." });
    }
    next(error);
  } finally {
    client?.release();
  }
}

app.post("/api/admin/access-request", signupLimiter, requireSameOrigin, submitStaffAccessRequest);
app.post("/api/admin/signup", signupLimiter, requireSameOrigin, submitStaffAccessRequest);

app.post("/api/admin/signup/:id/resend-code", signupCodeLimiter, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!UUID_PATTERN.test(req.params.id)) throw new ValidationError("Invalid application ID.");
    const mail = await getMailTransporter();
    if (!mail) return res.status(503).json({ message: "Email delivery is not configured." });
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      "SELECT email, status, verification_sent_at FROM admin_signups WITH (UPDLOCK, ROWLOCK) WHERE id = $1",
      [req.params.id]
    );
    if (!result.rowCount || result.rows[0].status !== "pending_email") {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "An email-verification application was not found." });
    }
    if (Date.now() - new Date(result.rows[0].verification_sent_at).getTime() < 60000) {
      await client.query("ROLLBACK");
      return res.status(429).json({ message: "Wait one minute before requesting another verification code." });
    }
    const code = newEmailVerificationCode();
    const verificationHash = hashEmailVerificationCode(req.params.id, result.rows[0].email, code, config.adminSessionSecret);
    await client.query(
      `UPDATE admin_signups SET email_verification_hash = $2,
         verification_expires_at = DATEADD(minute, 20, SYSUTCDATETIME()), verification_sent_at = SYSUTCDATETIME(),
         verification_attempts = 0, updated_at = now()
       WHERE id = $1`,
      [req.params.id, verificationHash]
    );
    await client.query("COMMIT");
    client.release();
    client = null;
    await mail.transporter.sendMail({
      from: mail.sender,
      to: result.rows[0].email,
      subject: "Your Cannibus verification code",
      text: `Your new email verification code is ${code}. It expires in 20 minutes. This code is not an account password.`
    });
    res.json({ sent: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/signup/:id/verify", signupCodeLimiter, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!UUID_PATTERN.test(req.params.id)) throw new ValidationError("Invalid application ID.");
    const code = adminText(req.body?.code, "Verification code", 6);
    if (!/^\d{6}$/.test(code)) throw new ValidationError("Enter the six-digit verification code.");
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT email, status, email_verification_hash, verification_expires_at, verification_attempts
      FROM admin_signups WITH (UPDLOCK, ROWLOCK) WHERE id = $1`,
      [req.params.id]
    );
    if (!result.rowCount || result.rows[0].status !== "pending_email") {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "An email-verification application was not found." });
    }
    const application = result.rows[0];
    if (application.verification_attempts >= 5) {
      await client.query("ROLLBACK");
      return res.status(429).json({ message: "Verification attempts are exhausted. Request a new code." });
    }
    if (!application.verification_expires_at || new Date(application.verification_expires_at) <= new Date()) {
      await client.query("UPDATE admin_signups SET email_verification_hash = NULL WHERE id = $1", [req.params.id]);
      await client.query("COMMIT");
      return res.status(410).json({ message: "This verification code expired. Request a new code." });
    }
    const expectedHash = hashEmailVerificationCode(req.params.id, application.email, code, config.adminSessionSecret);
    if (!matchesVerificationHash(String(application.email_verification_hash || "").trim(), expectedHash)) {
      const attempts = application.verification_attempts + 1;
      await client.query(
        `UPDATE admin_signups SET verification_attempts = $2,
           status = CASE WHEN $2 >= 5 THEN 'rejected' ELSE status END,
           id_number_ciphertext = CASE WHEN $2 >= 5 THEN NULL ELSE id_number_ciphertext END,
           id_number_iv = CASE WHEN $2 >= 5 THEN NULL ELSE id_number_iv END,
           id_number_tag = CASE WHEN $2 >= 5 THEN NULL ELSE id_number_tag END,
           email_verification_hash = CASE WHEN $2 >= 5 THEN NULL ELSE email_verification_hash END,
           updated_at = now()
         WHERE id = $1`,
        [req.params.id, attempts]
      );
      await client.query("COMMIT");
      return res.status(attempts >= 5 ? 429 : 400).json({
        message: attempts >= 5 ? "Verification attempts are exhausted. Start a new application." : "That verification code is incorrect."
      });
    }
    await client.query(
      `UPDATE admin_signups SET status = 'pending_review', email_verified_at = now(),
         email_verification_hash = NULL, verification_expires_at = NULL, updated_at = now()
       WHERE id = $1`,
      [req.params.id]
    );
    await client.query("COMMIT");
    res.json({ verified: true, message: "Email verified. Your application is now awaiting Top Management review." });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/admin/signup-requests", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, display_name, email, cell_number, age, requested_role,
              id_number_ciphertext, id_number_iv, id_number_tag, status,
              approved_role, approved_admin_id, credentials_sent_at,
              email_verified_at, created_at
       FROM admin_signups
       WHERE status = 'pending_review' OR (status = 'approved' AND credentials_sent_at IS NULL)
       ORDER BY created_at`
    );
    res.json({ applications: result.rows.map((application) => ({
      id: application.id,
      displayName: application.display_name,
      email: application.email,
      cellNumber: application.cell_number,
      age: application.age,
      requestedRole: application.requested_role,
      idNumber: application.id_number_ciphertext ? decryptSignupIdNumber(application) : null,
      status: application.status,
      approvedRole: application.approved_role,
      adminId: application.approved_admin_id,
      credentialsSent: Boolean(application.credentials_sent_at),
      emailVerifiedAt: application.email_verified_at,
      createdAt: application.created_at
    })) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/signup-requests/:id/decision", requireTopManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!UUID_PATTERN.test(req.params.id)) throw new ValidationError("Invalid application ID.");
    const decision = req.body?.decision;
    if (!['approve', 'reject'].includes(decision)) throw new ValidationError("Choose approve or reject.");
    if (decision === "approve") {
      if (!config.adminSessionSecret) {
        return res.status(503).json({ message: "Configure ADMIN_SESSION_SECRET before approving applications." });
      }
      const mail = await getMailTransporter();
      if (!mail) return res.status(503).json({ message: "Configure email delivery before issuing staff credentials." });
      const role = normalizeStaffRole(req.body?.role);
      if (!ADMIN_ROLES.includes(role)) throw new ValidationError("Choose a valid approved staff role.");

      client = await pool.connect();
      await client.query("BEGIN");
      const result = await client.query("SELECT * FROM admin_signups WITH (UPDLOCK, ROWLOCK) WHERE id = $1", [req.params.id]);
      if (!result.rowCount || result.rows[0].status !== "pending_review") {
        await client.query("ROLLBACK");
        return res.status(409).json({ message: "This application is no longer awaiting review." });
      }
      const application = result.rows[0];
      const existingStaff = await client.query(
        "SELECT 1 FROM staff_admins WHERE lower(email) = $1 AND active = true",
        [application.email]
      );
      if (existingStaff.rowCount) {
        await client.query("ROLLBACK");
        return res.status(409).json({ message: "An active staff account already uses this email." });
      }
      const adminId = newAdminId();
      const temporaryPassword = newAdminPin();
      const passwordHash = hashAdminPin(temporaryPassword, config.adminSessionSecret);
      await client.query(
        `INSERT INTO staff_admins
           (admin_id, display_name, role, email, cell_number, age, login_pin_hash, password_reset_required, active)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true, true)`,
        [adminId, application.display_name, role, application.email, application.cell_number, application.age, passwordHash]
      );
      await client.query(
        `UPDATE admin_signups SET status = 'approved', approved_role = $2,
           approved_admin_id = $3, credentials_sent_at = NULL,
           id_number_ciphertext = NULL, id_number_iv = NULL, id_number_tag = NULL,
           reviewed_by = $4, reviewed_at = now(), updated_at = now()
         WHERE id = $1`,
        [req.params.id, role, adminId, req.adminUser.adminId]
      );
      await writeAdminAudit(client, req.adminUser.adminId, "approve_staff_application", "admin_signup", req.params.id, {
        adminId, role
      });
      await client.query("COMMIT");
      client.release();
      client = null;
      try {
        await mail.transporter.sendMail({
          from: mail.sender,
          to: application.email,
          subject: "Your Cannibus staff account is approved",
          text: `Your staff application has been approved.\nADMIN-ID: ${adminId}\nTemporary password: ${temporaryPassword}\n\nSign in at ${config.publicBaseUrl}/admin.html. You will be required to set a new password at your first sign-in. Keep these credentials private.`
        });
      } catch (error) {
        console.error("Could not send approved staff credentials.", error);
        return res.status(202).json({
          approved: true,
          credentialsSent: false,
          message: "The account was approved, but the credential email failed. Use Resend credentials to issue a fresh temporary password."
        });
      }
      await pool.query("UPDATE admin_signups SET credentials_sent_at = now() WHERE id = $1", [req.params.id]);
      return res.status(201).json({ approved: true, credentialsSent: true, adminId });
    }

    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query("SELECT status FROM admin_signups WITH (UPDLOCK, ROWLOCK) WHERE id = $1", [req.params.id]);
    if (!result.rowCount || result.rows[0].status !== "pending_review") {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "This application is no longer awaiting review." });
    }
    await client.query(
      `UPDATE admin_signups SET status = 'rejected', approved_role = NULL,
         id_number_ciphertext = NULL, id_number_iv = NULL, id_number_tag = NULL,
         email_verification_hash = NULL, reviewed_by = $2, reviewed_at = now(), updated_at = now()
       WHERE id = $1`,
      [req.params.id, req.adminUser.adminId]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "reject_staff_application", "admin_signup", req.params.id, {});
    await client.query("COMMIT");
    res.json({ rejected: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    if (isUniqueConstraintViolation(error, "staff_admins_email_unique_idx")) {
      return res.status(409).json({ message: "An active staff account already uses this email." });
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/signup-requests/:id/resend-credentials", requireTopManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!UUID_PATTERN.test(req.params.id)) throw new ValidationError("Invalid application ID.");
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Configure ADMIN_SESSION_SECRET before issuing staff credentials." });
    }
    const mail = await getMailTransporter();
    if (!mail) return res.status(503).json({ message: "Configure email delivery before issuing staff credentials." });
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT s.email, s.status, s.approved_admin_id, a.display_name
      FROM admin_signups s WITH (UPDLOCK, ROWLOCK)
      JOIN staff_admins a WITH (UPDLOCK, ROWLOCK) ON a.admin_id = s.approved_admin_id
      WHERE s.id = $1`,
      [req.params.id]
    );
    if (!result.rowCount || result.rows[0].status !== "approved") {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "An approved application was not found." });
    }
    const application = result.rows[0];
    const temporaryPassword = newAdminPin();
    const passwordHash = hashAdminPin(temporaryPassword, config.adminSessionSecret);
    await client.query(
      `UPDATE staff_admins SET login_pin_hash = $2, password_reset_required = true, updated_at = now()
       WHERE admin_id = $1 AND active = true`,
      [application.approved_admin_id, passwordHash]
    );
    await client.query("DELETE FROM admin_sessions WHERE admin_id = $1", [application.approved_admin_id]);
    await client.query("DELETE FROM admin_login_challenges WHERE admin_id = $1", [application.approved_admin_id]);
    await client.query("UPDATE admin_signups SET credentials_sent_at = NULL WHERE id = $1", [req.params.id]);
    await writeAdminAudit(client, req.adminUser.adminId, "resend_staff_credentials", "staff", application.approved_admin_id, {});
    await client.query("COMMIT");
    client.release();
    client = null;
    try {
      await mail.transporter.sendMail({
        from: mail.sender,
        to: application.email,
        subject: "Your Cannibus temporary staff password",
        text: `Your ADMIN-ID is ${application.approved_admin_id}.\nTemporary password: ${temporaryPassword}\n\nSign in at ${config.publicBaseUrl}/admin.html. You will be required to set a new password at your first sign-in. Keep these credentials private.`
      });
    } catch (error) {
      console.error("Could not resend approved staff credentials.", error);
      return res.status(503).json({ message: "Credential email could not be sent. Retry after checking email delivery." });
    }
    await pool.query("UPDATE admin_signups SET credentials_sent_at = now() WHERE id = $1", [req.params.id]);
    res.json({ sent: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/login/pin", adminLoginLimiter, requireSameOrigin, async (req, res, next) => {
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Admin password verification is unavailable. Configure ADMIN_SESSION_SECRET on the server." });
    }
    const adminId = normalizeAdminId(req.body?.adminId);
    const suppliedPin = normalizeAdminPin(req.body?.pin);
    const result = isValidAdminId(adminId)
      ? await pool.query(
        "SELECT admin_id, display_name, role, login_pin_hash, password_reset_required FROM staff_admins WHERE admin_id = $1 AND active = true",
        [adminId]
      )
      : { rowCount: 0, rows: [] };
    const admin = result.rows[0];
    const pinMatches = admin?.login_pin_hash
      && verifyAdminPin(suppliedPin, admin.login_pin_hash, config.adminSessionSecret);
    if (!admin || !pinMatches) {
      return res.status(401).json({ message: "ADMIN-ID or password is incorrect." });
    }
    await createAdminSession(admin.admin_id, res);
    res.json({
      authenticated: true,
      user: {
        adminId: admin.admin_id,
        displayName: admin.display_name,
        role: admin.role,
        passwordResetRequired: admin.password_reset_required
      }
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/password/reset", requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    await loadAdminSession(req);
    if (!req.adminUser) return res.status(401).json({ message: "Sign in before changing your password." });
    if (!req.adminUser.passwordResetRequired) {
      return res.status(409).json({ message: "A temporary password reset is not required." });
    }
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Password changes are unavailable. Configure ADMIN_SESSION_SECRET on the server." });
    }
    const newPassword = requestAdminPin(req.body?.password);
    const passwordHash = hashAdminPin(newPassword, config.adminSessionSecret);
    const currentSessionHash = hashSessionToken(readCookie(req, adminSessionCookieName()));
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `UPDATE staff_admins SET login_pin_hash = $2, password_reset_required = false, updated_at = now()
       OUTPUT inserted.admin_id
       WHERE admin_id = $1 AND active = true AND password_reset_required = true
       `,
      [req.adminUser.adminId, passwordHash]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "This account no longer requires a password reset." });
    }
    await client.query(
      "DELETE FROM admin_sessions WHERE admin_id = $1 AND token_hash <> $2",
      [req.adminUser.adminId, currentSessionHash]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "complete_temporary_password_reset", "staff", req.adminUser.adminId, {});
    await client.query("COMMIT");
    res.json({ passwordReset: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    if (isUniqueConstraintViolation(error, "staff_admins_login_pin_hash_idx")) {
      return res.status(409).json({ message: "That password is already assigned. Choose a unique password." });
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/logout", requireAdmin, requireSameOrigin, async (req, res, next) => {
  try {
    const token = readCookie(req, adminSessionCookieName());
    await pool.query("DELETE FROM admin_sessions WHERE token_hash = $1", [hashSessionToken(token)]);
    res.setHeader("Set-Cookie", `${adminSessionCookieName()}=; ${cookieOptions("/", 0)}`);
    res.json({ authenticated: false });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/staff", requireStaffManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT admin_id, display_name, role, active,
         CASE WHEN NOT active THEN 'inactive'
              WHEN login_pin_hash IS NULL THEN 'credentials_missing'
              ELSE 'active' END AS status
       FROM staff_admins ORDER BY created_at`
    );
    res.json({
      staff: result.rows.map((member) => ({
        adminId: member.admin_id,
        displayName: member.display_name,
        role: member.role,
        active: member.active,
        status: member.status
      }))
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/staff", requireStaffManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Staff password verification is unavailable. Configure ADMIN_SESSION_SECRET on the server." });
    }
    const adminId = requestAdminId(req.body?.adminId);
    const displayName = adminText(req.body?.displayName, "Name", 80);
    const role = normalizeStaffRole(req.body?.role);
    if (!ADMIN_ROLES.includes(role)) throw new ValidationError("Enter a valid role: Website Management, Delivery Management, Staff Management, or Top Management.");
    if (role === "top_management" && req.adminUser.role !== "top_management") {
      return res.status(403).json({ message: "Only Top Management can create a Top Management account." });
    }
    const pin = requestAdminPin(req.body?.pin);
    const pinHash = hashAdminPin(pin, config.adminSessionSecret);
    client = await pool.connect();
    await client.query("BEGIN");
    const existingPin = await client.query(
      "SELECT 1 FROM staff_admins WHERE login_pin_hash = $1",
      [pinHash]
    );
    if (existingPin.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "That password is already assigned. Choose a unique password for each admin." });
    }
    const result = await client.query(
      `INSERT INTO staff_admins
         (admin_id, display_name, role, login_pin_hash)
       OUTPUT inserted.admin_id
       VALUES ($1, $2, $3, $4)`,
      [adminId, displayName, role, pinHash]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "create_staff", "staff", adminId, { role });
    await client.query("COMMIT");
    res.status(201).json({ adminId: result.rows[0].admin_id });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back staff account creation.", rollbackError);
    });
    if (isUniqueConstraintViolation(error, "staff_admins_login_pin_hash_idx")) {
      return res.status(409).json({ message: "That password is already assigned. Choose a unique password for each admin." });
    }
    if (isUniqueConstraintViolation(error, "PK_staff_admins")) {
      return res.status(409).json({ message: "That ADMIN-ID is already assigned. Choose a different ID." });
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/staff/:adminId/credentials", requireStaffManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Staff password verification is unavailable. Configure ADMIN_SESSION_SECRET on the server." });
    }
    const previousAdminId = requestAdminId(req.params.adminId);
    if (previousAdminId === req.adminUser.adminId) {
      return res.status(409).json({ message: "Ask another Top Management member to replace your credentials." });
    }
    const adminId = requestAdminId(req.body?.adminId);
    const pin = requestAdminPin(req.body?.pin);
    const pinHash = hashAdminPin(pin, config.adminSessionSecret);
    client = await pool.connect();
    await client.query("BEGIN");
    const current = await client.query(
      "SELECT admin_id, role FROM staff_admins WITH (UPDLOCK, ROWLOCK) WHERE admin_id = $1",
      [previousAdminId]
    );
    if (!current.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Active staff account not found." });
    }
    if (current.rows[0].role === "top_management" && req.adminUser.role !== "top_management") {
      await client.query("ROLLBACK");
      return res.status(403).json({ message: "Only Top Management can replace Top Management credentials." });
    }
    if (adminId !== previousAdminId) {
      const idInUse = await client.query("SELECT 1 FROM staff_admins WHERE admin_id = $1", [adminId]);
      if (idInUse.rowCount) {
        await client.query("ROLLBACK");
        return res.status(409).json({ message: "That ADMIN-ID is already assigned. Choose a different ID." });
      }
    }
    const pinInUse = await client.query(
      "SELECT 1 FROM staff_admins WHERE login_pin_hash = $1 AND admin_id <> $2",
      [pinHash, previousAdminId]
    );
    if (pinInUse.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "That password is already assigned. Choose a unique password for each admin." });
    }
    await client.query("DELETE FROM admin_sessions WHERE admin_id = $1", [previousAdminId]);
    await client.query("DELETE FROM admin_login_challenges WHERE admin_id = $1", [previousAdminId]);
    const result = await client.query(
      `UPDATE staff_admins SET admin_id = $2, login_pin_hash = $3, password_hash = NULL, active = true,
         reset_pin_hash = NULL, reset_expires_at = NULL,
         activation_pin_hash = NULL, activation_expires_at = NULL, updated_at = now()
       OUTPUT inserted.admin_id
       WHERE admin_id = $1
       `,
      [previousAdminId, adminId, pinHash]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "replace_credentials", "staff", adminId, {
      replacedAdminId: previousAdminId
    });
    await client.query("COMMIT");
    res.json({ adminId: result.rows[0].admin_id });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back admin password reset.", rollbackError);
    });
    if (isUniqueConstraintViolation(error, "staff_admins_login_pin_hash_idx")) {
      return res.status(409).json({ message: "That password is already assigned. Choose a unique password for each admin." });
    }
    if (isUniqueConstraintViolation(error, "PK_staff_admins")) {
      return res.status(409).json({ message: "That ADMIN-ID is already assigned. Choose a different ID." });
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/staff/:adminId/deactivate", requireStaffManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    const adminId = requestAdminId(req.params.adminId);
    if (adminId === req.adminUser.adminId) {
      return res.status(409).json({ message: "You cannot deactivate your own account." });
    }
    client = await pool.connect();
    await client.query("BEGIN");
    await acquireTransactionLock(client, "staff-management");
    const target = await client.query(
      "SELECT admin_id, role, active FROM staff_admins WITH (UPDLOCK, ROWLOCK) WHERE admin_id = $1",
      [adminId]
    );
    if (!target.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Staff account not found." });
    }
    if (!target.rows[0].active) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "This staff account is already inactive." });
    }
    if (target.rows[0].role === "top_management" && req.adminUser.role !== "top_management") {
      await client.query("ROLLBACK");
      return res.status(403).json({ message: "Only Top Management can deactivate a Top Management account." });
    }
    if (target.rows[0].role === "top_management") {
      const activeManagers = await client.query(
        "SELECT count(*)::int AS count FROM staff_admins WHERE active = true AND role = 'top_management'"
      );
      if (activeManagers.rows[0].count <= 1) {
        await client.query("ROLLBACK");
        return res.status(409).json({ message: "You cannot deactivate the last active Top Management account." });
      }
    }
    await client.query("DELETE FROM admin_sessions WHERE admin_id = $1", [adminId]);
    await client.query("DELETE FROM admin_login_challenges WHERE admin_id = $1", [adminId]);
    await client.query(
      `UPDATE staff_admins
       SET active = false, login_pin_hash = NULL, password_hash = NULL,
           reset_pin_hash = NULL, reset_expires_at = NULL,
           activation_pin_hash = NULL, activation_expires_at = NULL, updated_at = now()
       WHERE admin_id = $1`,
      [adminId]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "deactivate_staff", "staff", adminId, {
      role: target.rows[0].role
    });
    await client.query("COMMIT");
    res.json({ adminId, active: false });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back staff account deactivation.", rollbackError);
    });
    next(error);
  } finally {
    client?.release();
  }
});

app.delete("/api/admin/staff/:adminId", requireStaffManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    const adminId = requestAdminId(req.params.adminId);
    if (adminId === req.adminUser.adminId) {
      return res.status(409).json({ message: "You cannot remove your own account." });
    }
    client = await pool.connect();
    await client.query("BEGIN");
    const target = await client.query(
      "SELECT admin_id, role, active FROM staff_admins WITH (UPDLOCK, ROWLOCK) WHERE admin_id = $1",
      [adminId]
    );
    if (!target.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Staff account not found." });
    }
    if (target.rows[0].role === "top_management" && req.adminUser.role !== "top_management") {
      await client.query("ROLLBACK");
      return res.status(403).json({ message: "Only Top Management can remove a Top Management account." });
    }
    if (target.rows[0].role === "top_management") {
      const activeManagers = await client.query(
        "SELECT count(*)::int AS count FROM staff_admins WHERE active = true AND role = 'top_management'"
      );
      if (activeManagers.rows[0].count <= 1) {
        await client.query("ROLLBACK");
        return res.status(409).json({ message: "You cannot remove the last active Top Management account." });
      }
    }
    await client.query("DELETE FROM admin_sessions WHERE admin_id = $1", [adminId]);
    await client.query("DELETE FROM admin_login_challenges WHERE admin_id = $1", [adminId]);
    await client.query("DELETE FROM staff_admins WHERE admin_id = $1", [adminId]);
    await writeAdminAudit(client, req.adminUser.adminId, "remove_staff", "staff", adminId, {
      role: target.rows[0].role
    });
    await client.query("COMMIT");
    res.status(204).send();
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/admin/site-settings", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT store_open, announcement_text, shipping_fee_cents, free_shipping_threshold_cents,
              advert_enabled, advert_media_type, advert_media, advert_media_items, advert_alt_text,
              advert_headline, advert_message, advert_button_text, advert_button_url
       FROM site_settings WHERE id = 1`
    );
    res.json({ settings: publicSiteSettings(result.rows[0]) });
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/site-settings", requireTopManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    const input = req.body?.settings;
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new ValidationError("Website settings are required.");
    }
    if (typeof input.storeOpen !== "boolean") {
      throw new ValidationError("Choose whether the store is open for new orders.");
    }
    const announcement = adminText(input.announcement, "Store announcement", 240, { required: false });
    const shippingFeeCents = amountToCents(input.shippingFee);
    const freeShippingThresholdCents = amountToCents(input.freeShippingThreshold);
    if (shippingFeeCents === null || shippingFeeCents < 0 || shippingFeeCents > 999999999) {
      throw new ValidationError("Enter a valid delivery fee in ZAR.");
    }
    if (freeShippingThresholdCents === null || freeShippingThresholdCents < 0
      || freeShippingThresholdCents > 999999999) {
      throw new ValidationError("Enter a valid free-delivery threshold in ZAR.");
    }
    if (typeof input.advertEnabled !== "boolean") {
      throw new ValidationError("Choose whether the advert is visible.");
    }
    const advertMediaType = typeof input.advertMediaType === "string" ? input.advertMediaType : "";
    const advertMedia = typeof input.advertMedia === "string" ? input.advertMedia : "";
    let advertMediaItems = Array.isArray(input.advertMediaItems) ? input.advertMediaItems : null;
    if (!advertMediaItems) {
      advertMediaItems = advertMedia ? [{ type: advertMediaType === "video" ? "video" : "image", dataUrl: advertMedia }] : [];
    }
    const advertAltText = adminText(input.advertAltText, "Advert media description", 160, { required: false });
    if (advertMediaType && !["image", "video"].includes(advertMediaType)) {
      throw new ValidationError("Select a valid advert image or video.");
    }
    if (advertMedia && !/^data:(image\/(jpeg|png|webp)|video\/(mp4|webm));base64,[A-Za-z0-9+/=]+$/.test(advertMedia)) {
      throw new ValidationError("Advert media is not in a supported image or video format.");
    }
    let imageCount = 0;
    let videoCount = 0;
    advertMediaItems = advertMediaItems.map((item) => {
      if (!item || typeof item !== "object" || typeof item.dataUrl !== "string") {
        throw new ValidationError("Advert media items are invalid.");
      }
      const type = item.type === "video" ? "video" : item.type === "image" ? "image" : "";
      if (!type || !/^data:(image\/(jpeg|png|webp)|video\/(mp4|webm));base64,[A-Za-z0-9+/=]+$/.test(item.dataUrl)) {
        throw new ValidationError("Advert media is not in a supported image or video format.");
      }
      if (type === "image") imageCount += 1;
      if (type === "video") videoCount += 1;
      if (imageCount > 3) throw new ValidationError("Maximum 3 advert images are allowed.");
      if (videoCount > 3) throw new ValidationError("Maximum 3 advert videos are allowed.");
      const commaIndex = item.dataUrl.indexOf(",");
      const base64 = item.dataUrl.slice(commaIndex + 1);
      const decodedSize = Buffer.from(base64, "base64").length;
      if (decodedSize > 50 * 1024 * 1024) {
        throw new ValidationError("Each advert media item must be smaller than 50 MB.");
      }
      return { type, dataUrl: item.dataUrl };
    });
    const advertHeadline = adminText(input.advertHeadline, "Advert headline", 120, { required: false });
    const advertMessage = adminText(input.advertMessage, "Advert message", 300, { required: false });
    const advertButtonText = adminText(input.advertButtonText, "Advert button text", 40, { required: false });
    const advertButtonUrl = adminText(input.advertButtonUrl, "Advert button URL", 500, { required: false });
    if (advertButtonUrl) {
      try {
        const parsedUrl = new URL(advertButtonUrl, config.publicBaseUrl);
        if (parsedUrl.protocol === "https:") {
          // HTTPS links are allowed for external advert destinations.
        } else if (parsedUrl.protocol === "http:") {
          if (parsedUrl.origin !== config.publicBaseUrl) throw new Error("External HTTP URLs are not allowed.");
        } else {
          throw new Error("Unsupported URL protocol.");
        }
      } catch {
        throw new ValidationError("Enter a valid advert link using HTTPS or a relative store page.");
      }
    }

    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `IF EXISTS (SELECT 1 FROM site_settings WITH (UPDLOCK, HOLDLOCK) WHERE id = 1)
       BEGIN
         UPDATE site_settings SET store_open = $1, announcement_text = $2,
           shipping_fee_cents = $3, free_shipping_threshold_cents = $4,
           advert_enabled = $5, advert_media_type = $6, advert_media = $7,
           advert_media_items = $13, advert_alt_text = $8, advert_headline = $9,
           advert_message = $10, advert_button_text = $11, advert_button_url = $12,
           updated_at = SYSUTCDATETIME()
         WHERE id = 1;
       END
       ELSE
       BEGIN
         INSERT INTO site_settings
           (id, store_open, announcement_text, shipping_fee_cents, free_shipping_threshold_cents,
            advert_enabled, advert_media_type, advert_media, advert_media_items, advert_alt_text,
            advert_headline, advert_message, advert_button_text, advert_button_url, updated_at)
         VALUES (1, $1, $2, $3, $4, $5, $6, $7, $13, $8, $9, $10, $11, $12, SYSUTCDATETIME());
       END;
       SELECT store_open, announcement_text, shipping_fee_cents, free_shipping_threshold_cents,
              advert_enabled, advert_media_type, advert_media, advert_media_items, advert_alt_text,
              advert_headline, advert_message, advert_button_text, advert_button_url
       FROM site_settings WHERE id = 1;`,
      [input.storeOpen, announcement, shippingFeeCents, freeShippingThresholdCents,
        input.advertEnabled, advertMediaType, advertMediaItems[0]?.dataUrl || "", advertAltText,
        advertHeadline, advertMessage, advertButtonText, advertButtonUrl, JSON.stringify(advertMediaItems)]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "update_site_settings", "site_settings", "1", {
      storeOpen: input.storeOpen,
      announcement,
      shippingFeeCents,
      freeShippingThresholdCents,
      advertEnabled: input.advertEnabled,
      advertMediaType
    });
    await client.query("COMMIT");
    res.json({ saved: true, settings: publicSiteSettings(result.rows[0]) });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/admin/ozow-settings", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT site_code, private_key_ciphertext, api_key_ciphertext, is_test, api_base_url, updated_at FROM admin_ozow_settings WHERE id = 1"
    );
    if (!result.rowCount) {
      return res.json({ settings: {
        siteCode: config.ozowSiteCode,
        isTest: config.ozowIsTest,
        apiBaseUrl: config.ozowApiBaseUrl,
        privateKeyConfigured: Boolean(config.ozowPrivateKey),
        apiKeyConfigured: Boolean(config.ozowApiKey),
        configured: config.ozowConfigured,
        source: config.ozowConfigured ? "environment" : "unset"
      } });
    }
    const row = result.rows[0];
    res.json({ settings: {
      siteCode: row.site_code,
      isTest: row.is_test,
      apiBaseUrl: row.api_base_url,
      privateKeyConfigured: Boolean(row.private_key_ciphertext),
      apiKeyConfigured: Boolean(row.api_key_ciphertext),
      configured: true,
      source: "dashboard",
      updatedAt: row.updated_at
    } });
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/ozow-settings", requireTopManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Configure ADMIN_SESSION_SECRET before saving Ozow credentials." });
    }
    const input = req.body?.settings;
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new ValidationError("Ozow settings are required.");
    }
    const siteCode = adminText(input.siteCode, "Ozow site code", 100);
    const privateKey = typeof input.privateKey === "string" ? input.privateKey.trim() : "";
    const apiKey = typeof input.apiKey === "string" ? input.apiKey.trim() : "";
    if (!/^[A-Za-z0-9_-]+$/.test(siteCode)) throw new ValidationError("Enter a valid Ozow site code.");
    if (typeof input.isTest !== "boolean") throw new ValidationError("Select test or live payment mode.");
    let apiBaseUrl;
    try {
      apiBaseUrl = new URL(input.apiBaseUrl || "https://api.ozow.com").toString().replace(/\/$/, "");
    } catch {
      throw new ValidationError("Enter a valid Ozow API base URL.");
    }
    if (!["api.ozow.com", "stagingapi.ozow.com"].includes(new URL(apiBaseUrl).hostname)) {
      throw new ValidationError("Use the official Ozow API or staging API host.");
    }
    client = await pool.connect();
    await client.query("BEGIN");
    const current = await client.query("SELECT private_key_ciphertext, api_key_ciphertext FROM admin_ozow_settings WITH (UPDLOCK, HOLDLOCK) WHERE id = 1");
    const privateKeyCiphertext = privateKey
      ? encryptOzowSecret(privateKey)
      : current.rows[0]?.private_key_ciphertext || (config.ozowPrivateKey ? encryptOzowSecret(config.ozowPrivateKey) : null);
    const apiKeyCiphertext = apiKey
      ? encryptOzowSecret(apiKey)
      : current.rows[0]?.api_key_ciphertext || (config.ozowApiKey ? encryptOzowSecret(config.ozowApiKey) : null);
    if (!privateKeyCiphertext || !apiKeyCiphertext) {
      throw new ValidationError("Enter both the Ozow private key and API key before saving.");
    }
    await client.query(
      `IF EXISTS (SELECT 1 FROM admin_ozow_settings WITH (UPDLOCK, HOLDLOCK) WHERE id = 1)
       BEGIN
         UPDATE admin_ozow_settings SET site_code = $1, private_key_ciphertext = $2,
           api_key_ciphertext = $3, is_test = $4, api_base_url = $5,
           updated_at = SYSUTCDATETIME()
         WHERE id = 1;
       END
       ELSE
       BEGIN
         INSERT INTO admin_ozow_settings
           (id, site_code, private_key_ciphertext, api_key_ciphertext, is_test, api_base_url, updated_at)
         VALUES (1, $1, $2, $3, $4, $5, SYSUTCDATETIME());
       END;`,
      [siteCode, privateKeyCiphertext, apiKeyCiphertext, input.isTest, apiBaseUrl]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "update_ozow_settings", "ozow_settings", "1", {
      siteCode, isTest: input.isTest, apiBaseUrl
    });
    await client.query("COMMIT");
    config.ozowSiteCode = siteCode;
    config.ozowPrivateKey = privateKeyCiphertext ? (privateKey || decryptOzowSecret(privateKeyCiphertext)) : "";
    config.ozowApiKey = apiKeyCiphertext ? (apiKey || decryptOzowSecret(apiKeyCiphertext)) : "";
    config.ozowIsTest = input.isTest;
    config.ozowApiBaseUrl = apiBaseUrl;
    config.ozowConfigured = true;
    res.json({ saved: true, configured: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/admin/smtp-settings", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT host, port, secure, auth_enabled, username, sender, password_ciphertext, updated_at FROM admin_smtp_settings WHERE id = 1"
    );
    if (!result.rowCount) {
      return res.json({ settings: {
        host: config.smtpHost,
        port: config.smtpPort,
        secure: config.smtpSecure,
        auth: config.smtpAuth,
        username: config.smtpUser,
        sender: config.smtpFrom,
        passwordConfigured: Boolean(config.smtpPass),
        source: config.smtpHost ? "environment" : "unset"
      } });
    }
    const row = result.rows[0];
    res.json({ settings: {
      host: row.host,
      port: row.port,
      secure: row.secure,
      auth: row.auth_enabled,
      username: row.username,
      sender: row.sender,
      passwordConfigured: Boolean(row.password_ciphertext),
      source: "dashboard",
      updatedAt: row.updated_at
    } });
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/smtp-settings", requireTopManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!config.adminSessionSecret) {
      return res.status(503).json({ message: "Configure ADMIN_SESSION_SECRET before saving SMTP credentials." });
    }
    const input = req.body?.settings;
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new ValidationError("SMTP settings are required.");
    }
    const host = adminText(input.host, "SMTP host", 255);
    if (typeof input.auth !== "boolean") throw new ValidationError("Select whether SMTP authentication is enabled.");
    const authEnabled = input.auth;
    const username = typeof input.username === "string" ? adminText(input.username, "SMTP username", 254) : "";
    const sender = adminText(input.sender, "SMTP sender address", 254);
    const port = Number(input.port);
    if (!/^[a-z0-9.-]+$/i.test(host) || host.startsWith(".") || host.endsWith(".")) {
      throw new ValidationError("Enter a valid SMTP host name.");
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new ValidationError("SMTP port must be between 1 and 65535.");
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender)) {
      throw new ValidationError("Enter a valid SMTP sender email address.");
    }
    if (typeof input.secure !== "boolean") throw new ValidationError("Select whether SMTP uses implicit TLS.");
    const password = typeof input.password === "string" ? input.password : "";
    if (password.length > 500) throw new ValidationError("SMTP password is too long.");
    if (authEnabled && !username) throw new ValidationError("Enter an SMTP username when authentication is enabled.");
    client = await pool.connect();
    await client.query("BEGIN");
    const current = await client.query("SELECT password_ciphertext FROM admin_smtp_settings WITH (UPDLOCK, HOLDLOCK) WHERE id = 1");
    const passwordCiphertext = authEnabled
      ? (password
        ? encryptSmtpPassword(password)
        : current.rows[0]?.password_ciphertext || (config.smtpPass ? encryptSmtpPassword(config.smtpPass) : null))
      : (current.rows[0]?.password_ciphertext || null);
    if (authEnabled && !passwordCiphertext) {
      throw new ValidationError("Enter an SMTP password before saving for the first time.");
    }
    await client.query(
      `IF EXISTS (SELECT 1 FROM admin_smtp_settings WITH (UPDLOCK, HOLDLOCK) WHERE id = 1)
       BEGIN
         UPDATE admin_smtp_settings SET host = $1, port = $2, secure = $3,
           auth_enabled = $4, username = $5, password_ciphertext = $6,
           sender = $7, updated_at = SYSUTCDATETIME()
         WHERE id = 1;
       END
       ELSE
       BEGIN
         INSERT INTO admin_smtp_settings
           (id, host, port, secure, auth_enabled, username, password_ciphertext, sender, updated_at)
         VALUES (1, $1, $2, $3, $4, $5, $6, $7, SYSUTCDATETIME());
       END;`,
      [host, port, input.secure, authEnabled, username, passwordCiphertext || "", sender]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "update_smtp_settings", "smtp_settings", "1", {
      host, port, secure: input.secure, auth: authEnabled, username: authEnabled ? username : "", sender
    });
    await client.query("COMMIT");
    res.json({ saved: true, passwordConfigured: true });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/admin/smtp-settings/test", requireTopManagement, requireSameOrigin, async (_req, res, next) => {
  try {
    const mail = await getMailTransporter();
    if (!mail) return res.status(409).json({ message: "Save complete SMTP settings before testing the connection." });
    await mail.transporter.verify();
    res.json({ verified: true });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/system-health", requireTopManagement, async (_req, res, next) => {
  const startedAt = process.hrtime.bigint();
  try {
    await pool.query("SELECT 1");
    const databaseLatencyMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
    const memory = process.memoryUsage();
    res.json({
      status: "healthy",
      database: "connected",
      databaseLatencyMs: Math.round(databaseLatencyMs),
      uptimeSeconds: Math.round(process.uptime()),
      nodeVersion: process.version,
      memoryUsageMb: Math.round(memory.rss / 1024 / 1024),
      heapUsageMb: Math.round(memory.heapUsed / 1024 / 1024),
      checkedAt: new Date().toISOString()
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/metrics", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT
        SUM(CASE WHEN status = 'paid' AND created_at >= DATEADD(day, -30, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS paid_orders_30d,
        COALESCE(SUM(CASE WHEN status = 'paid' AND created_at >= DATEADD(day, -30, SYSUTCDATETIME()) THEN total_cents ELSE 0 END), 0) AS revenue_cents_30d,
        SUM(CASE WHEN status = 'paid' AND created_at >= CONVERT(date, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS paid_orders_today,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_payments,
        SUM(CASE WHEN status = 'returned' THEN 1 ELSE 0 END) AS returned_orders,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status IN ('awaiting_fulfillment', 'processing', 'inventory_review') THEN 1 ELSE 0 END) AS to_fulfill,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'inventory_review' THEN 1 ELSE 0 END) AS inventory_reviews,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'awaiting_fulfillment' THEN 1 ELSE 0 END) AS delivery_awaiting,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'processing' THEN 1 ELSE 0 END) AS delivery_processing,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'shipped' THEN 1 ELSE 0 END) AS delivery_shipped,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'delivered' THEN 1 ELSE 0 END) AS delivery_delivered,
        SUM(CASE WHEN status = 'paid' AND fulfillment_status = 'inventory_review' THEN 1 ELSE 0 END) AS delivery_review
       FROM orders`
    );
    const metrics = result.rows[0];
    res.json({
      paidOrders30d: metrics.paid_orders_30d,
      revenue30d: Number(metrics.revenue_cents_30d) / 100,
      paidOrdersToday: metrics.paid_orders_today,
      pendingPayments: metrics.pending_payments,
      returnedOrders: metrics.returned_orders,
      toFulfill: metrics.to_fulfill,
      inventoryReviews: metrics.inventory_reviews,
      deliveryStats: {
        awaiting: metrics.delivery_awaiting,
        processing: metrics.delivery_processing,
        shipped: metrics.delivery_shipped,
        delivered: metrics.delivery_delivered,
        inventoryReview: metrics.delivery_review
      }
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/activity", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT admin_id, admin_email, action, entity_type, entity_id, details, created_at
       FROM admin_audit_log ORDER BY created_at DESC LIMIT 50`
    );
    res.json({
      activity: result.rows.map((entry) => ({
        adminId: entry.admin_id || entry.admin_email,
        action: entry.action,
        entityType: entry.entity_type,
        entityId: entry.entity_id,
        details: entry.details,
        createdAt: entry.created_at
      }))
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/orders", requireDeliveryManagement, async (req, res, next) => {
  try {
    const pageValue = Number(req.query.page || 1);
    const pageSize = 25;
    if (!Number.isSafeInteger(pageValue) || pageValue < 1 || pageValue > 10000) {
      throw new ValidationError("Order page number is invalid.");
    }
    const where = [];
    const values = [];
    const paymentStatus = req.query.status;
    if (paymentStatus !== undefined) {
      if (!["pending", "paid", "cancelled", "failed", "returned"].includes(paymentStatus)) {
        throw new ValidationError("Select a valid payment status.");
      }
      if (req.adminUser.role === "delivery_management" && paymentStatus !== "paid") {
        throw new ValidationError("Delivery Management can only view paid orders.");
      }
      values.push(paymentStatus);
      where.push(`status = $${values.length}`);
    }
    if (req.adminUser.role === "delivery_management" && paymentStatus === undefined) {
      where.push("status = 'paid'");
    }
    const fulfillmentStatus = req.query.fulfillment;
    if (fulfillmentStatus !== undefined) {
      if (!FULFILLMENT_STATUSES.has(fulfillmentStatus)) {
        throw new ValidationError("Select a valid fulfillment status.");
      }
      values.push(fulfillmentStatus);
      where.push(`fulfillment_status = $${values.length}`);
    }
    if (req.query.q !== undefined) {
      const search = adminText(req.query.q, "Search", 100, { required: false });
      if (search) {
        values.push(`%${search}%`);
        where.push(`(order_number LIKE $${values.length} OR JSON_VALUE(delivery_address, '$.email') LIKE $${values.length}
          OR JSON_VALUE(delivery_address, '$.name') LIKE $${values.length})`);
      }
    }
    const predicate = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const countResult = await pool.query(`SELECT count(*)::int AS count FROM orders ${predicate}`, values);
    const pageValues = [...values, pageSize, (pageValue - 1) * pageSize];
    const result = await pool.query(
      `SELECT id, order_number, status, fulfillment_status, tracking_reference, items,
              delivery_address, total_cents, currency, created_at, updated_at
       FROM orders ${predicate}
       ORDER BY created_at DESC
      OFFSET $${pageValues.length} ROWS FETCH NEXT $${pageValues.length - 1} ROWS ONLY`,
      pageValues
    );
    res.json({
      orders: result.rows.map((order) => ({
        id: order.id,
        orderNumber: order.order_number,
        status: order.status,
        fulfillmentStatus: order.fulfillment_status,
        trackingReference: order.tracking_reference,
        items: order.items,
        deliveryAddress: order.delivery_address,
        total: Number(order.total_cents) / 100,
        currency: order.currency,
        createdAt: order.created_at,
        updatedAt: order.updated_at
      })),
      page: pageValue,
      pageSize,
      total: countResult.rows[0].count
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/orders/export.csv", requireTopManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT order_number, status, fulfillment_status, total_cents, currency,
              delivery_address, items, tracking_reference, created_at
       FROM orders ORDER BY created_at DESC LIMIT 10000`
    );
    const lines = [
      csvRow(["Order", "Payment status", "Fulfillment", "Total", "Currency", "Customer", "Email", "Phone",
        "Address", "City", "Province", "Postal code", "Items", "Tracking", "Created"])
    ];
    for (const order of result.rows) {
      const address = order.delivery_address;
      const items = order.items.map((item) => `${item.quantity} x ${item.name}`).join("; ");
      lines.push(csvRow([
        order.order_number, order.status, order.fulfillment_status, centsToAmount(Number(order.total_cents)),
        order.currency, address.name, address.email, address.phone,
        [address.address, address.address2].filter(Boolean).join(", "),
        address.city, address.province, address.postalCode, items, order.tracking_reference, order.created_at.toISOString()
      ]));
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="field-found-orders.csv"');
    res.send(`\uFEFF${lines.join("\r\n")}`);
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/orders/:id/return", requireDeliveryManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!validateOrderId(req.params.id)) throw new ValidationError("Invalid order id.");
    client = await pool.connect();
    await client.query("BEGIN");
    const current = await client.query(
      "SELECT status, items FROM orders WITH (UPDLOCK, ROWLOCK) WHERE id = $1",
      [req.params.id]
    );
    if (!current.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Order not found." });
    }
    if (current.rows[0].status !== "paid") {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "Only paid orders can be marked as returned." });
    }
    for (const item of current.rows[0].items || []) {
      if (item?.productId && Number.isSafeInteger(item.quantity) && item.quantity > 0) {
        await client.query(
          "UPDATE products SET stock_quantity = stock_quantity + $2, updated_at = now() WHERE id = $1",
          [item.productId, item.quantity]
        );
      }
    }
    const result = await client.query(
      `UPDATE orders SET status = 'returned', inventory_reserved = false, updated_at = now()
       OUTPUT inserted.id, inserted.status, inserted.updated_at
       WHERE id = $1`,
      [req.params.id]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "mark_returned", "order", req.params.id, {});
    await client.query("COMMIT");
    res.json({ id: result.rows[0].id, status: result.rows[0].status, updatedAt: result.rows[0].updated_at });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(error);
  } finally {
    client?.release();
  }
});

app.patch("/api/admin/orders/:id", requireDeliveryManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!validateOrderId(req.params.id)) throw new ValidationError("Invalid order id.");
    const fulfillmentStatus = req.body?.fulfillmentStatus;
    if (!FULFILLMENT_STATUSES.has(fulfillmentStatus) || fulfillmentStatus === "inventory_review") {
      throw new ValidationError("Select a valid fulfillment status.");
    }
    const trackingReference = adminText(req.body.trackingReference, "Tracking reference", 100, { required: false });
    client = await pool.connect();
    await client.query("BEGIN");
    const current = await client.query("SELECT status FROM orders WITH (UPDLOCK, ROWLOCK) WHERE id = $1", [req.params.id]);
    if (!current.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Order not found." });
    }
    if (current.rows[0].status !== "paid") {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "Only paid orders can be prepared for delivery." });
    }
    const result = await client.query(
      `UPDATE orders SET fulfillment_status = $2, tracking_reference = NULLIF($3, ''),
         updated_at = now()
       OUTPUT inserted.id, inserted.fulfillment_status, inserted.tracking_reference, inserted.updated_at
       WHERE id = $1
       `,
      [req.params.id, fulfillmentStatus, trackingReference]
    );
    await writeAdminAudit(client, req.adminUser.adminId, "update_fulfillment", "order", req.params.id, {
      fulfillmentStatus,
      trackingReference
    });
    await client.query("COMMIT");
    res.json({
      id: result.rows[0].id,
      fulfillmentStatus: result.rows[0].fulfillment_status,
      trackingReference: result.rows[0].tracking_reference,
      updatedAt: result.rows[0].updated_at
    });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back order update.", rollbackError);
    });
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/admin/products", requireWebsiteManagement, async (_req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT id, name, description, image, price_cents, stock_quantity, active, updated_at FROM products ORDER BY name"
    );
    res.json({ products: result.rows.map((product) => ({ ...publicProduct(product), updatedAt: product.updated_at })) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/products", requireWebsiteManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    const product = validateProductPayload(req.body);
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `INSERT INTO products (id, name, description, image, price_cents, stock_quantity, active)
        OUTPUT inserted.id, inserted.name, inserted.description, inserted.image, inserted.price_cents,
          inserted.stock_quantity, inserted.active, inserted.updated_at
        SELECT $1, $2, $3, $4, $5, $6, $7
        WHERE NOT EXISTS (SELECT 1 FROM products WITH (UPDLOCK, HOLDLOCK) WHERE id = $1)`,
      [product.id, product.name, product.description, product.image, product.priceCents,
        product.stockQuantity, product.active]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "That product ID is already in use." });
    }
    await writeAdminAudit(client, req.adminUser.adminId, "create_product", "product", product.id, {
      priceCents: product.priceCents,
      stockQuantity: product.stockQuantity,
      active: product.active
    });
    await client.query("COMMIT");
    res.status(201).json({ product: { ...publicProduct(result.rows[0]), updatedAt: result.rows[0].updated_at } });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back product creation.", rollbackError);
    });
    next(error);
  } finally {
    client?.release();
  }
});

app.patch("/api/admin/products/:id", requireWebsiteManagement, requireSameOrigin, async (req, res, next) => {
  let client;
  try {
    if (!PRODUCT_ID_PATTERN.test(req.params.id)) throw new ValidationError("Invalid product ID.");
    const product = validateProductPayload({ ...req.body, id: req.params.id });
    client = await pool.connect();
    await client.query("BEGIN");
    const result = await client.query(
      `UPDATE products
       SET name = $2, description = $3, image = $4, price_cents = $5,
           stock_quantity = $6, active = $7, updated_at = now()
      OUTPUT inserted.id, inserted.name, inserted.description, inserted.image, inserted.price_cents,
        inserted.stock_quantity, inserted.active, inserted.updated_at
       WHERE id = $1
      `,
      [product.id, product.name, product.description, product.image, product.priceCents,
        product.stockQuantity, product.active]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Product not found." });
    }
    await writeAdminAudit(client, req.adminUser.adminId, "update_product", "product", product.id, {
      priceCents: product.priceCents,
      stockQuantity: product.stockQuantity,
      active: product.active
    });
    await client.query("COMMIT");
    res.json({ product: { ...publicProduct(result.rows[0]), updatedAt: result.rows[0].updated_at } });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch((rollbackError) => {
      console.error("Could not roll back product update.", rollbackError);
    });
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/orders", orderLimiter, createOrder);
app.get("/api/orders/:id/pay", async (req, res, next) => {
  if (!validateOrderId(req.params.id)) return res.status(400).json({ message: "Invalid order id." });
  return startPayment(req, res, next, { retry: req.query.retry === "1" });
});
app.post("/api/orders/:id/payment-session", orderLimiter, async (req, res, next) => {
  if (!validateOrderId(req.params.id)) return res.status(400).json({ message: "Invalid order id." });
  if (!config.ozowConfigured) {
    return res.status(503).json({ message: "Bank EFT checkout is unavailable until Ozow merchant credentials are configured." });
  }
  try {
    const result = await pool.query(
      "SELECT status, payment_session_started_at FROM orders WHERE id = $1",
      [req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ message: "Order not found." });
    const order = result.rows[0];
    if (!["cancelled", "failed"].includes(order.status) && !paymentSessionExpired(order)) {
      return res.status(409).json({ message: "This order cannot be retried while its payment session is active or confirmed." });
    }
    return res.json({ paymentUrl: `/api/orders/${req.params.id}/pay?retry=1`, orderId: req.params.id });
  } catch (error) {
    next(error);
  }
});
app.get("/api/orders/:id", async (req, res, next) => {
  if (!validateOrderId(req.params.id)) return res.status(400).json({ message: "Invalid order id." });
  try {
    const result = await pool.query(
      `SELECT id, order_number, status, fulfillment_status, tracking_reference,
              total_cents, currency, created_at
       FROM orders WHERE id = $1`,
      [req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ message: "Order not found." });
    const order = result.rows[0];
    res.json({
      orderId: order.id,
      orderNumber: order.order_number,
      status: order.status,
      fulfillmentStatus: order.fulfillment_status,
      trackingReference: order.tracking_reference,
      total: centsToAmount(order.total_cents),
      currency: order.currency,
      createdAt: order.created_at
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/ozow/notify", receiveOzowNotification);
app.all("/payments/success", (req, res) => {
  const orderId = typeof req.query.orderId === "string" ? req.query.orderId : req.body?.orderId;
  if (!validateOrderId(orderId)) return res.redirect(303, "/payment-success.html");
  res.redirect(303, `/payment-success.html?orderId=${encodeURIComponent(orderId)}`);
});
app.all("/payments/failed", (req, res) => {
  const orderId = typeof req.query.orderId === "string" ? req.query.orderId : req.body?.orderId;
  if (!validateOrderId(orderId)) return res.redirect(303, "/payment-failed.html");
  res.redirect(303, `/payment-failed.html?orderId=${encodeURIComponent(orderId)}`);
});

app.use((req, res) => {
  if (req.path.startsWith("/api/")) return res.status(404).json({ message: "API endpoint not found." });
  res.status(404).type("text").send("Page not found.");
});

app.use((error, _req, res, _next) => {
  console.error("Request failed.", error);
  if (res.headersSent) return;
  if (error instanceof ValidationError) {
    return res.status(400).json({ message: error.message });
  }
  if (error instanceof StockConflictError) {
    return res.status(409).json({ message: error.message });
  }
  if (error.type === "entity.too.large") {
    return res.status(413).json({ message: "Request body is too large." });
  }
  if (error instanceof SyntaxError && "body" in error) {
    return res.status(400).json({ message: "Request body must contain valid JSON." });
  }
  const unavailableCodes = new Set([
    "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ETIMEOUT", "ESOCKET",
    "ECONNCLOSED", "ENOTOPEN", "EHOSTUNREACH"
  ]);
  if ((typeof error.code === "string" && error.code.startsWith("08"))
    || unavailableCodes.has(error.code)) {
    return res.status(503).json({ message: "The order service is temporarily unavailable. Please try again shortly." });
  }
  res.status(500).json({ message: "The server could not complete this request. Please try again later." });
});

let httpServer;
let staleOrderTimer;
const testMode = config.nodeEnv === "test";
try {
  if (!testMode) {
    await retryDatabaseOperation(initializeDatabase, "SQL Server database initialization");
    await loadStoredOzowSettings();
    if (!config.ozowConfigured) {
      console.warn("Ozow merchant credentials are not configured; checkout is disabled.");
    }
  }
  const pfxPath = testMode ? "" : process.env.HTTPS_PFX_PATH?.trim();
  if (pfxPath) {
    const pfx = await fs.readFile(path.resolve(ROOT, pfxPath));
    httpServer = https.createServer({
      pfx,
      passphrase: process.env.HTTPS_PFX_PASSPHRASE?.trim() || undefined
    }, app).listen(config.port, () => {
      console.log(`Cannibus HTTPS server listening on port ${config.port} (${config.nodeEnv}).`);
    });
  } else {
    const onListening = () => console.log(`Cannibus server listening on port ${config.port} (${config.nodeEnv}).`);
    httpServer = testMode
      ? app.listen(config.port, "127.0.0.1", onListening)
      : app.listen(config.port, onListening);
  }
  httpServer.requestTimeout = 30000;
  if (!testMode) {
    void expireStaleOrders().catch((error) => console.error("Could not release expired order inventory.", error));
    staleOrderTimer = setInterval(() => {
      void expireStaleOrders().catch((error) => console.error("Could not release expired order inventory.", error));
    }, 60000);
    const databaseHealthTimer = setInterval(() => {
      void retryDatabaseOperation(() => pool.query("SELECT 1"), "SQL Server health check");
    }, 10000);
    databaseHealthTimer.unref();
    staleOrderTimer.unref();
  }
} catch (error) {
  console.error("The store backend could not start.", error);
  await pool.end();
  process.exitCode = 1;
}

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}; shutting down gracefully.`);
  const forceExit = setTimeout(() => {
    console.error("Graceful shutdown timed out.");
    process.exit(1);
  }, 15000);
  forceExit.unref();
  if (staleOrderTimer) clearInterval(staleOrderTimer);
  if (!httpServer) {
    await pool.end();
    clearTimeout(forceExit);
    return;
  }
  httpServer.close(async (error) => {
    if (error) {
      console.error("HTTP server did not close cleanly.", error);
      process.exitCode = 1;
    }
    try {
      await pool.end();
    } catch (poolError) {
      console.error("Database pool did not close cleanly.", poolError);
      process.exitCode = 1;
    }
    clearTimeout(forceExit);
  });
  httpServer.closeIdleConnections?.();
}

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => void shutdown(signal));
}
