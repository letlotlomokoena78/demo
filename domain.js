import crypto from "node:crypto";

export const CATALOG = Object.freeze({
  mug: { name: "Sunday stoneware", priceCents: 3400 },
  planter: { name: "Little leaf planter", priceCents: 2800 },
  candle: { name: "Evening glow candle", priceCents: 2200 },
  tote: { name: "Market day tote", priceCents: 2600 }
});
export const DEFAULT_SHIPPING_SETTINGS = Object.freeze({
  shippingFeeCents: 6000,
  freeShippingThresholdCents: 75000
});

const SOUTH_AFRICAN_PROVINCES = new Set([
  "Eastern Cape", "Free State", "Gauteng", "KwaZulu-Natal", "Limpopo",
  "Mpumalanga", "Northern Cape", "North West", "Western Cape"
]);

export class ValidationError extends Error {}

export function centsToAmount(cents) {
  return (cents / 100).toFixed(2);
}

export function amountToCents(value) {
  const amount = typeof value === "number" && Number.isFinite(value) ? value.toFixed(2) : value;
  if (typeof amount !== "string" || !/^\d{1,7}(?:\.\d{1,2})?$/.test(amount)) return null;
  const [whole, fraction = ""] = amount.split(".");
  const cents = Number(whole) * 100 + Number(fraction.padEnd(2, "0"));
  return Number.isSafeInteger(cents) ? cents : null;
}

export function makeHash(fields, secret) {
  const source = `${fields.map((field) => String(field ?? "")).join("")}${secret}`.toLowerCase();
  return crypto.createHash("sha512").update(source, "utf8").digest("hex");
}

export function equalHash(expected, supplied) {
  if (typeof supplied !== "string" || !/^[a-f\d]{128}$/i.test(supplied)) return false;
  const expectedBuffer = Buffer.from(expected, "hex");
  const suppliedBuffer = Buffer.from(supplied, "hex");
  return expectedBuffer.length === suppliedBuffer.length
    && crypto.timingSafeEqual(expectedBuffer, suppliedBuffer);
}

function asString(value, maxLength, field, { required = true } = {}) {
  if (typeof value !== "string") {
    if (!required && (value === undefined || value === null)) return "";
    throw new ValidationError(`${field} is required.`);
  }
  const normalized = value.trim();
  if (required && !normalized) throw new ValidationError(`${field} is required.`);
  if (normalized.length > maxLength) throw new ValidationError(`${field} is too long.`);
  return normalized;
}

export function validateDeliveryAddress(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ValidationError("A valid delivery address is required.");
  }
  const name = asString(value.name, 100, "Full name");
  const email = asString(value.email, 254, "Email address").toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new ValidationError("Enter a valid email address.");
  }
  const phone = asString(value.phone, 30, "Mobile number");
  if (!/^(?:\+27|0)\d{9}$/.test(phone.replace(/[\s()-]/g, ""))) {
    throw new ValidationError("Enter a valid South African phone number.");
  }
  const address = asString(value.address, 150, "Street address");
  const address2 = asString(value.address2, 100, "Apartment or unit", { required: false });
  const city = asString(value.city, 100, "City or suburb");
  const province = asString(value.province, 50, "Province");
  if (!SOUTH_AFRICAN_PROVINCES.has(province)) {
    throw new ValidationError("Select a valid South African province.");
  }
  const postalCode = asString(value.postalCode, 16, "Postal code");
  if (!/^\d{4}$/.test(postalCode)) {
    throw new ValidationError("Enter a valid four-digit South African postal code.");
  }
  return { name, email, phone, address, address2, city, province, postalCode, country: "South Africa" };
}

export function calculateOrder(items, catalog = CATALOG, shippingSettings = DEFAULT_SHIPPING_SETTINGS) {
  if (!Array.isArray(items) || items.length === 0 || items.length > 20) {
    throw new ValidationError("Your bag must contain between 1 and 20 different products.");
  }
  const merged = new Map();
  for (const item of items) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new ValidationError("Invalid product in bag.");
    }
    const { productId, quantity } = item;
    if (typeof productId !== "string" || !Object.hasOwn(catalog, productId)) {
      throw new ValidationError("Your bag contains an unavailable product. Please refresh the shop.");
    }
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
      throw new ValidationError("Product quantities must be whole numbers from 1 to 99.");
    }
    const combined = (merged.get(productId) || 0) + quantity;
    if (combined > 99) throw new ValidationError("You can order up to 99 of each product.");
    merged.set(productId, combined);
  }
  const normalizedItems = [...merged]
    .sort(([productA], [productB]) => productA.localeCompare(productB))
    .map(([productId, quantity]) => ({
      productId,
      name: catalog[productId].name,
      quantity,
      unitPriceCents: catalog[productId].priceCents
    }));
  const subtotalCents = normalizedItems.reduce((sum, item) => sum + item.unitPriceCents * item.quantity, 0);
  const shippingCents = subtotalCents >= shippingSettings.freeShippingThresholdCents
    ? 0 : shippingSettings.shippingFeeCents;
  return { items: normalizedItems, subtotalCents, shippingCents, totalCents: subtotalCents + shippingCents };
}

export function createOrderFingerprint(items, deliveryAddress) {
  if (!Array.isArray(items)) throw new ValidationError("Your bag must contain products.");
  const quantities = new Map();
  for (const item of items) {
    if (!item || typeof item.productId !== "string" || !Number.isInteger(item.quantity)
      || item.quantity < 1 || item.quantity > 99) {
      throw new ValidationError("Your bag contains an invalid product quantity.");
    }
    const quantity = (quantities.get(item.productId) || 0) + item.quantity;
    if (quantity > 99) throw new ValidationError("You can order up to 99 of each product.");
    quantities.set(item.productId, quantity);
  }
  const normalizedItems = [...quantities]
    .sort(([productA], [productB]) => productA.localeCompare(productB))
    .map(([productId, quantity]) => ({ productId, quantity }));
  return crypto.createHash("sha256")
    .update(JSON.stringify({ items: normalizedItems, deliveryAddress }), "utf8")
    .digest("hex");
}
