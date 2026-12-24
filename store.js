(() => {
  let products = {};
  const cartKey = "field-found-cart-v1";
  const money = new Intl.NumberFormat("en-ZA", { style: "currency", currency: "ZAR" });
  let siteSettings = {
    storeOpen: true,
    paymentConfigured: false,
    announcement: "Thoughtful goods, delivered across South Africa",
    shippingFeeCents: 6000,
    freeShippingThresholdCents: 75000
  };

  function htmlEscape(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[character]);
  }

  async function loadProducts() {
    const result = await requestJSON("/api/products", {
      headers: { "Accept": "application/json" }
    }, "We couldn't load the product catalog. Please refresh the page.");
    if (!Array.isArray(result.products)) throw new Error("The product catalog returned an invalid response.");
    const catalog = {};
    for (const product of result.products) {
      if (!product || typeof product.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,29}$/.test(product.id)
        || typeof product.name !== "string" || typeof product.description !== "string"
        || !Number.isSafeInteger(product.priceCents) || product.priceCents < 1
        || !Number.isSafeInteger(product.stock) || product.stock < 0 || product.active !== true) {
        throw new Error("The product catalog returned invalid product details.");
      }
      catalog[product.id] = {
        name: product.name,
        description: product.description,
        image: typeof product.image === "string" ? product.image : "",
        price: product.priceCents / 100,
        stock: product.stock
      };
    }
    products = catalog;
    return products;
  }

  async function loadSiteSettings() {
    const result = await requestJSON("/api/site-settings", {
      headers: { "Accept": "application/json" }
    }, "We couldn't load store settings. Please refresh the page.");
    if (typeof result.storeOpen !== "boolean" || typeof result.paymentConfigured !== "boolean"
      || typeof result.announcement !== "string"
      || !Number.isSafeInteger(result.shippingFeeCents) || result.shippingFeeCents < 0
      || !Number.isSafeInteger(result.freeShippingThresholdCents) || result.freeShippingThresholdCents < 0) {
      throw new Error("The store settings returned invalid details. Please refresh the page.");
    }
    siteSettings = result;
    return siteSettings;
  }

  function readCart() {
    const stored = localStorage.getItem(cartKey);
    if (!stored) return {};

    try {
      const parsed = JSON.parse(stored);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Cart data must be an object.");
      }
      return Object.fromEntries(
        Object.entries(parsed).filter(([id, quantity]) =>
          Object.hasOwn(products, id) && Number.isInteger(quantity) && quantity > 0 && quantity <= 99
        )
      );
    } catch (error) {
      console.error("Could not read the saved cart; clearing it.", error);
      try { localStorage.removeItem(cartKey); } catch {}
      return {};
    }
  }

  function saveCart(cart) {
    try {
      localStorage.setItem(cartKey, JSON.stringify(cart));
    } catch (error) {
      console.error("Could not save the cart.", error);
      throw new Error("Your browser could not save the bag. Enable local storage and try again.");
    }
  }

  function clearCart() {
    localStorage.removeItem(cartKey);
  }

  function itemCount(cart) {
    return Object.values(cart).reduce((sum, quantity) => sum + quantity, 0);
  }

  function subtotal(cart) {
    return Object.entries(cart).reduce((sum, [id, quantity]) => sum + products[id].price * quantity, 0);
  }

  function shipping(cart) {
    const totalCents = Math.round(subtotal(cart) * 100);
    return totalCents === 0 || totalCents >= siteSettings.freeShippingThresholdCents
      ? 0 : siteSettings.shippingFeeCents / 100;
  }

  function freeShippingMessage() {
    return siteSettings.freeShippingThresholdCents === 0
      ? "Free delivery on all orders"
      : `Free delivery from ${money.format(siteSettings.freeShippingThresholdCents / 100)}`;
  }

  function cartTotal(cart) {
    return subtotal(cart) + shipping(cart);
  }

  function addToCart(cart, id, amount = 1) {
    if (!Object.hasOwn(products, id) || !Number.isInteger(amount)) {
      throw new Error("That product or quantity is not valid.");
    }
    const next = (cart[id] || 0) + amount;
    if (next <= 0) delete cart[id];
    else if (next > 99) throw new Error("You can add up to 99 of each item.");
    else if (next > products[id].stock) throw new Error(`Only ${products[id].stock} of this item are currently available.`);
    else cart[id] = next;
    saveCart(cart);
  }

  async function requestJSON(url, options, failureMessage) {
    let response;
    try {
      response = await fetch(url, options);
    } catch (error) {
      console.error("Could not reach the order service.", error);
      throw new Error("The server-side order and Ozow payment service is unavailable. Please try again later.");
    }

    let result;
    try {
      result = await response.json();
    } catch (error) {
      console.error("The order service returned invalid JSON.", error);
      if (!response.ok) throw new Error(failureMessage);
      throw new Error("The order service returned an invalid response. Please contact the store.");
    }
    if (!response.ok) {
      if (typeof result.message === "string" && result.message) throw new Error(result.message);
      throw new Error(failureMessage);
    }
    return result;
  }

  async function createOrder(items, deliveryAddress, idempotencyKey, termsAccepted, termsVersion) {
    if (typeof idempotencyKey !== "string") {
      throw new Error("A secure checkout attempt could not be created. Please reload checkout and try again.");
    }
    const result = await requestJSON("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Idempotency-Key": idempotencyKey
      },
      body: JSON.stringify({ items, deliveryAddress, paymentMethod: "ozow_eft", termsAccepted, termsVersion })
    }, "We couldn't create your order. Please try again.");
    if (!result.orderId || !result.paymentUrl) {
      throw new Error("The checkout service returned an incomplete payment session. Please contact the store.");
    }
    return { ...result, paymentUrl: safePaymentUrl(result.paymentUrl) };
  }

  function safePaymentUrl(value) {
    let paymentUrl;
    try {
      paymentUrl = new URL(value, window.location.origin);
    } catch {
      throw new Error("The checkout service returned an invalid payment link.");
    }
    const localHttp = paymentUrl.protocol === "http:"
      && ["localhost", "127.0.0.1"].includes(paymentUrl.hostname);
    if (paymentUrl.origin !== window.location.origin || (paymentUrl.protocol !== "https:" && !localHttp)) {
      throw new Error("The checkout service returned an insecure payment link.");
    }
    return paymentUrl.toString();
  }

  async function getTerms() {
    const result = await requestJSON("/api/terms", {
      headers: { "Accept": "application/json" }
    }, "We couldn't load the Terms and Conditions. Please refresh the page.");
    if (typeof result.version !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(result.version)
      || typeof result.effectiveDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(result.effectiveDate)) {
      throw new Error("The Terms and Conditions returned invalid details. Please refresh the page.");
    }
    return result;
  }

  async function getOrder(orderId) {
    return requestJSON(`/api/orders/${encodeURIComponent(orderId)}`, {
      headers: { "Accept": "application/json" }
    }, "We couldn't check this order. Please try again shortly.");
  }

  async function retryPayment(orderId) {
    const result = await requestJSON(`/api/orders/${encodeURIComponent(orderId)}/payment-session`, {
      method: "POST",
      headers: { "Accept": "application/json" }
    }, "We couldn't start another payment attempt.");
    if (!result.paymentUrl) throw new Error("The checkout service did not return a payment link.");
    return { ...result, paymentUrl: safePaymentUrl(result.paymentUrl) };
  }

  window.Storefront = {
    get products() { return products; },
    get siteSettings() { return siteSettings; },
    money, htmlEscape, loadProducts, loadSiteSettings, freeShippingMessage, readCart, saveCart, clearCart,
    itemCount, subtotal, shipping, cartTotal,
    addToCart, createOrder, getTerms, getOrder, retryPayment
  };
})();
