import crypto from "node:crypto";

export const ADMIN_ROLES = Object.freeze([
  "website_management",
  "delivery_management",
  "staff_management",
  "top_management"
]);

export function normalizeAdminId(value) {
  return typeof value === "string" ? value.trim().toUpperCase() : "";
}

export function normalizeAdminPin(value) {
  return typeof value === "string" ? value : "";
}

export function isValidAdminId(value) {
  return /^[A-Z0-9][A-Z0-9._@-]{5,39}$/.test(value);
}

export function isValidAdminPin(value) {
  return typeof value === "string"
    && value.length >= 12
    && /[A-Z]/.test(value)
    && /[a-z]/.test(value)
    && /[0-9]/.test(value)
    && /[!@#$%^&*]/.test(value);
}

export function newAdminId() {
  return `ADM-${crypto.randomBytes(10).toString("hex").toUpperCase()}`;
}

export function newAdminPin() {
  const groups = [
    "ABCDEFGHJKLMNPQRSTUVWXYZ",
    "abcdefghijkmnopqrstuvwxyz",
    "0123456789",
    "!@#$%^&*"
  ];
  const characters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789!@#$%^&*";
  const randomCharacter = (source) => source[crypto.randomInt(source.length)];
  const required = groups.map(randomCharacter);
  while (required.length < 12) required.push(randomCharacter(characters));
  for (let index = required.length - 1; index > 0; index -= 1) {
    const swapIndex = crypto.randomInt(index + 1);
    [required[index], required[swapIndex]] = [required[swapIndex], required[index]];
  }
  return required.join("");
}

export function newEmailVerificationCode() {
  return String(crypto.randomInt(100000, 1000000));
}

export function hashEmailVerificationCode(signupId, email, code, secret) {
  return crypto.createHmac("sha256", secret)
    .update(`${signupId}\0${email}\0${code}`)
    .digest("hex");
}

export function isValidSouthAfricanIdNumber(value) {
  if (typeof value !== "string" || !/^\d{13}$/.test(value)) return false;
  const digits = [...value].map(Number);
  const oddSum = digits.slice(0, 12).filter((_, index) => index % 2 === 0)
    .reduce((sum, digit) => sum + digit, 0);
  const doubledEvenDigits = String(Number(digits.slice(0, 12).filter((_, index) => index % 2 === 1).join("")) * 2);
  const evenSum = [...doubledEvenDigits].reduce((sum, digit) => sum + Number(digit), 0);
  return (10 - (oddSum + evenSum) % 10) % 10 === digits[12];
}

export function hashAdminPin(pin, secret) {
  return crypto.createHmac("sha256", secret).update(pin).digest("hex");
}

export function verifyAdminPin(pin, expectedHash, secret) {
  if (typeof pin !== "string" || pin.length === 0
    || typeof expectedHash !== "string" || !/^[a-f0-9]{64}$/i.test(expectedHash)) return false;
  const expected = Buffer.from(expectedHash, "hex");
  const supplied = Buffer.from(hashAdminPin(pin, secret), "hex");
  return crypto.timingSafeEqual(expected, supplied);
}
