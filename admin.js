(() => {
  const $ = (selector) => document.querySelector(selector);
  const money = new Intl.NumberFormat("en-ZA", { style: "currency", currency: "ZAR" });
  const orderPageSize = 25;
  const roleLabels = {
    website_management: "Website Management",
    delivery_management: "Delivery Management",
    staff_management: "Staff Management",
    top_management: "Top Management"
  };
  let orderPage = 1;
  let orderTotal = 0;
  let currentUser = null;
  let pendingApplicationId = null;
  let products = [];
  let loginConfigured = true;

  function setMessage(element, text, isError = false) {
    element.textContent = text;
    element.classList.toggle("error", isError);
  }

  const PASSWORD_ERROR = "Password must be at least 12 characters and include uppercase, lowercase, number and symbol.";

  function isValidPassword(value) {
    return typeof value === "string"
      && value.length >= 12
      && /[A-Z]/.test(value)
      && /[a-z]/.test(value)
      && /[0-9]/.test(value)
      && /[!@#$%^&*]/.test(value);
  }

  function validatePasswordField(input, errorElement) {
    const valid = isValidPassword(input.value);
    input.setCustomValidity(valid ? "" : PASSWORD_ERROR);
    errorElement.textContent = valid ? "" : PASSWORD_ERROR;
    errorElement.classList.toggle("error", !valid);
    return valid;
  }

  async function api(url, options = {}) {
    let response;
    try {
      response = await fetch(url, {
        ...options,
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          ...(options.body ? { "Content-Type": "application/json" } : {}),
          ...options.headers
        }
      });
    } catch (error) {
      console.error("Could not reach the admin service.", error);
      throw new Error("The admin service is unavailable. Check your connection and try again.");
    }

    const contentType = response.headers.get("content-type") || "";
    const result = contentType.includes("application/json") ? await response.json() : {};
    if (!response.ok) {
      const isCredentialStep = url.startsWith("/api/admin/login/");
      if (response.status === 401 && !isCredentialStep) showLogin();
      throw new Error(typeof result.message === "string" ? result.message : "The request could not be completed.");
    }
    return result;
  }

  function showLogin() {
    $("#dashboard").hidden = true;
    $("#admin-menu").hidden = true;
    $("#menu-toggle").hidden = true;
    document.body.classList.remove("menu-open");
    $(".admin-main").classList.remove("dashboard-shell");
    $("#password-reset-panel").hidden = true;
    $("#account-bar").hidden = true;
    $("#login-panel").hidden = false;
    $("#login-title").textContent = "Sign in to your store";
    $("#login-pin-form").hidden = false;
    $("#login-pin-form").reset();
  }

  function showPasswordReset(user) {
    currentUser = user;
    $("#dashboard").hidden = true;
    $("#admin-menu").hidden = true;
    $("#menu-toggle").hidden = true;
    document.body.classList.remove("menu-open");
    $(".admin-main").classList.remove("dashboard-shell");
    $("#login-panel").hidden = true;
    $("#password-reset-panel").hidden = false;
    $("#account-bar").hidden = false;
    $("#staff-account").textContent = `${user.adminId} · ${user.displayName} · ${roleLabels[user.role]}`;
    $("#password-reset-form").reset();
    setMessage($("#password-reset-message"), "");
  }

  async function showDashboard(user) {
    currentUser = user;
    $("#login-pin-form").reset();
    $("#password-reset-panel").hidden = true;
    $("#login-panel").hidden = true;
    $("#dashboard").hidden = false;
    $("#admin-menu").hidden = false;
    $("#menu-toggle").hidden = false;
    document.body.classList.remove("menu-open");
    $(".admin-main").classList.remove("dashboard-shell");
    $("#sidebar-user-name").textContent = user.displayName || user.adminId;
    $("#sidebar-user-role").textContent = roleLabels[user.role];
    $("#account-bar").hidden = false;
    $("#staff-account").textContent = `${user.adminId} · ${user.displayName} · ${roleLabels[user.role]}`;
    $("#dashboard-title").textContent = user.role === "top_management"
      ? "Admin Dashboard"
      : user.role === "staff_management"
        ? "Staff dashboard"
        : `${roleLabels[user.role]} dashboard`;
    $("#dashboard-intro").textContent = {
      website_management: "Manage the products and available stock shown in your store.",
      delivery_management: "Review paid orders and keep delivery progress and tracking up to date.",
      staff_management: "Create, replace, deactivate, and remove staff accounts.",
      top_management: "Oversee store performance, products, delivery, and staff access."
    }[user.role];

    const isTop = user.role === "top_management";
    const canManageProducts = isTop || user.role === "website_management";
    const canManageDelivery = isTop || user.role === "delivery_management";
    const canManageStaff = isTop || user.role === "staff_management";
    $("#site-settings-panel").hidden = !isTop;
    $("#metrics-panel").hidden = !isTop;
    $("#delivery-stats-panel").hidden = !isTop;
    $("#system-health-panel").hidden = !isTop;
    $("#orders-panel").hidden = !canManageDelivery;
    $("#products-panel").hidden = !canManageProducts;
    $("#activity-panel").hidden = !isTop;
    $("#staff-panel").hidden = !canManageStaff;
    $("#top-management-access").hidden = user.role !== "staff_management";
    $("#staff-role-top-management").hidden = user.role !== "top_management";
    if (user.role !== "top_management" && $("#staff-role").value === "top_management") {
      $("#staff-role").value = "";
    }
    $("#smtp-panel").hidden = !isTop;
    $("#ozow-panel").hidden = !isTop;
    $("#export-orders").hidden = !isTop;
    $("#payment-filter").closest("label").hidden = user.role === "delivery_management";

    const tasks = [];
    if (isTop) tasks.push(loadMetrics(), loadDeliveryStats(), loadSystemHealth(), loadActivity(), loadSiteSettings(), loadApplications());
    if (canManageStaff) tasks.push(loadStaff());
    if (canManageDelivery) tasks.push(loadOrders());
    if (isTop) tasks.push(loadSmtpSettings(), loadOzowSettings());
    if (canManageProducts) tasks.push(loadProducts());
    await Promise.all(tasks);
  }

  function showCredentialResult(kind, result) {
    const panel = $("#staff-credential");
    panel.replaceChildren();
    const heading = document.createElement("strong");
    heading.textContent = `ADMIN-ID ${result.adminId} · ${kind}`;
    const pin = document.createElement("code");
    pin.textContent = result.loginPin;
    const instructions = document.createElement("p");
    instructions.textContent = "Write down both credentials and give them directly to the verified staff member through a private channel. The PIN will not be shown again.";
    panel.append(heading, pin, instructions);
    panel.hidden = false;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function cell(row, value, className = "") {
    const td = document.createElement("td");
    td.textContent = value == null ? "" : String(value);
    if (className) td.className = className;
    row.append(td);
    return td;
  }

  function readProductImage(file) {
    if (!["image/jpeg", "image/png", "image/webp"].includes(file.type)) {
      throw new Error("Select a JPG, PNG, or WebP image.");
    }
    if (file.size > 2 * 1024 * 1024) {
      throw new Error("The product image must be smaller than 2 MB.");
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(new Error("The product image could not be read."));
      reader.readAsDataURL(file);
    });
  }

  function htmlEscape(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" })[character]);
  }

  function pill(value, label) {
    const element = document.createElement("span");
    element.className = `status-pill status-${value}`;
    element.textContent = label;
    return element;
  }

  function formatStatus(value) {
    return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
  }

  async function loadMetrics() {
    const metrics = await api("/api/admin/metrics");
    $("#metric-revenue").textContent = money.format(metrics.revenue30d);
    $("#metric-orders").textContent = metrics.paidOrders30d;
    $("#metric-today").textContent = metrics.paidOrdersToday;
    $("#metric-fulfil").textContent = metrics.toFulfill;
    $("#metric-pending").textContent = metrics.pendingPayments;
    $("#metric-returned").textContent = metrics.returnedOrders;
    $("#metric-review").textContent = metrics.inventoryReviews;
    $("#inventory-review-card").hidden = metrics.inventoryReviews === 0;
  }

  async function loadDeliveryStats() {
    try {
      const metrics = await api("/api/admin/metrics");
      $("#delivery-awaiting").textContent = metrics.deliveryStats.awaiting;
      $("#delivery-processing").textContent = metrics.deliveryStats.processing;
      $("#delivery-shipped").textContent = metrics.deliveryStats.shipped;
      $("#delivery-delivered").textContent = metrics.deliveryStats.delivered;
      $("#delivery-review").textContent = metrics.deliveryStats.inventoryReview;
    } catch (error) {
      setMessage($("#system-health-message"), error.message, true);
    }
  }

  function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return days > 0 ? `${days}d ${hours}h ${minutes}m` : `${hours}h ${minutes}m`;
  }

  async function loadSystemHealth() {
    const message = $("#system-health-message");
    setMessage(message, "");
    try {
      const health = await api("/api/admin/system-health");
      $("#health-status").textContent = formatStatus(health.status);
      $("#health-database").textContent = formatStatus(health.database);
      $("#health-db-latency").textContent = `${health.databaseLatencyMs} ms`;
      $("#health-uptime").textContent = formatUptime(health.uptimeSeconds);
      $("#health-memory").textContent = `${health.memoryUsageMb} MB RSS · ${health.heapUsageMb} MB heap`;
      $("#health-runtime").textContent = health.nodeVersion;
      setMessage(message, `Last checked ${new Date(health.checkedAt).toLocaleTimeString("en-ZA")}`);
    } catch (error) {
      $("#health-status").textContent = "Unavailable";
      $("#health-database").textContent = "Unavailable";
      setMessage(message, error.message, true);
    }
  }

  async function loadOzowSettings() {
    try {
      const { settings } = await api("/api/admin/ozow-settings");
      $("#ozow-site-code").value = settings.siteCode || "";
      $("#ozow-api-base-url").value = settings.apiBaseUrl || "https://api.ozow.com";
      $("#ozow-is-test").checked = settings.isTest !== false;
      $("#ozow-private-key").value = "";
      $("#ozow-api-key").value = "";
      $("#ozow-credential-status").textContent = settings.configured
        ? `Configured (${settings.source})${settings.updatedAt ? ` · updated ${new Date(settings.updatedAt).toLocaleDateString("en-ZA")}` : ""}`
        : "Ozow credentials are not configured.";
    } catch (error) {
      setMessage($("#ozow-message"), error.message, true);
    }
  }

  async function loadSmtpSettings() {
    try {
      const { settings } = await api("/api/admin/smtp-settings");
      $("#smtp-host").value = settings.host || "";
      $("#smtp-port").value = settings.port || 587;
      $("#smtp-secure").checked = settings.secure === true;
      $("#smtp-auth").checked = settings.auth !== false;
      $("#smtp-user").disabled = settings.auth === false;
      $("#smtp-pass").disabled = settings.auth === false;
      $("#smtp-user").value = settings.username || "";
      $("#smtp-pass").value = "";
      $("#smtp-from").value = settings.sender || "";
      $("#smtp-password-status").textContent = settings.passwordConfigured
        ? `Password saved (${settings.source}).`
        : "No SMTP password saved.";
    } catch (error) {
      setMessage($("#smtp-message"), error.message, true);
    }
  }

  function readAdvertMedia(file) {
    if (!["image/jpeg", "image/png", "image/webp", "video/mp4", "video/webm"].includes(file.type)) {
      throw new Error("Select a JPG, PNG, WebP, MP4 or WebM advert.");
    }
    if (file.size > 50 * 1024 * 1024) {
      throw new Error("Advert media must be smaller than 50 MB.");
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve({ dataUrl: reader.result, mediaType: file.type.startsWith("video/") ? "video" : "image" });
      reader.onerror = () => reject(new Error("The advert media could not be read."));
      reader.readAsDataURL(file);
    });
  }

  async function loadSiteSettings() {
    try {
      const { settings } = await api("/api/admin/site-settings");
      $("#site-store-open").checked = settings.storeOpen;
      $("#site-announcement").value = settings.announcement;
      $("#advert-enabled").checked = settings.advertEnabled === true;
      $("#advert-alt-text").value = settings.advertAltText || "";
      renderAdvertMedia(settings.advertMediaItems || []);
      $("#advert-headline").value = settings.advertHeadline || "";
      $("#advert-message").value = settings.advertMessage || "";
      $("#advert-button-text").value = settings.advertButtonText || "";
      $("#advert-button-url").value = settings.advertButtonUrl || "";
      $("#site-shipping-fee").value = (settings.shippingFeeCents / 100).toFixed(2);
      $("#site-free-shipping-threshold").value = (settings.freeShippingThresholdCents / 100).toFixed(2);
    } catch (error) {
      setMessage($("#site-settings-message"), error.message, true);
    }
  }

  async function loadOrders() {
    const message = $("#orders-message");
    setMessage(message, "");
    const params = new URLSearchParams({ page: String(orderPage) });
    const q = $("#order-search").value.trim();
    const status = $("#payment-filter").value;
    const fulfillment = $("#fulfillment-filter").value;
    if (q) params.set("q", q);
    if (status) params.set("status", status);
    if (fulfillment) params.set("fulfillment", fulfillment);
    try {
      const result = await api(`/api/admin/orders?${params}`);
      orderTotal = result.total;
      const body = $("#orders-table");
      body.replaceChildren();
      for (const order of result.orders) {
        const row = document.createElement("tr");
        const orderCell = cell(row, order.orderNumber);
        const itemCount = order.items.reduce((sum, item) => sum + item.quantity, 0);
        const itemLabel = document.createElement("span");
        itemLabel.className = "subtext";
        itemLabel.textContent = `${itemCount} item${itemCount === 1 ? "" : "s"}`;
        orderCell.append(itemLabel);
        const customerCell = cell(row, order.deliveryAddress.name);
        const email = document.createElement("span");
        email.className = "subtext";
        email.textContent = order.deliveryAddress.email;
        customerCell.append(email);
        const paymentCell = document.createElement("td");
        paymentCell.append(pill(order.status, formatStatus(order.status)));
        row.append(paymentCell);
        const deliveryCell = document.createElement("td");
        deliveryCell.append(pill(order.fulfillmentStatus, formatStatus(order.fulfillmentStatus)));
        row.append(deliveryCell);
        cell(row, money.format(order.total));
        cell(row, new Date(order.createdAt).toLocaleString("en-ZA"));
        const actionCell = document.createElement("td");
        const viewButton = document.createElement("button");
        viewButton.className = "button button-secondary";
        viewButton.type = "button";
        viewButton.textContent = "Details";
        viewButton.addEventListener("click", () => openOrder(order));
        actionCell.append(viewButton);
        row.append(actionCell);
        body.append(row);
      }
      if (!result.orders.length) {
        const row = document.createElement("tr");
        const empty = cell(row, "No orders match these filters.");
        empty.colSpan = 7;
        body.append(row);
      }
      const pageCount = Math.max(1, Math.ceil(orderTotal / orderPageSize));
      $("#page-label").textContent = `Page ${orderPage} of ${pageCount} · ${orderTotal} orders`;
      $("#previous-page").disabled = orderPage <= 1;
      $("#next-page").disabled = orderPage >= pageCount;
    } catch (error) {
      setMessage(message, error.message, true);
    }
  }

  function addDetail(parent, title, values) {
    const section = document.createElement("section");
    section.className = "detail-card";
    const heading = document.createElement("h3");
    heading.textContent = title;
    section.append(heading);
    for (const value of values) {
      const line = document.createElement("p");
      line.textContent = value;
      section.append(line);
    }
    parent.append(section);
  }

  function openOrder(order) {
    $("#dialog-order-number").textContent = order.orderNumber;
    const details = $("#order-details");
    details.replaceChildren();
    const address = order.deliveryAddress;
    addDetail(details, "Customer", [
      address.name, address.email, address.phone,
      [address.address, address.address2].filter(Boolean).join(", "),
      `${address.city}, ${address.province} ${address.postalCode}`
    ]);
    addDetail(details, "Order items", order.items.map((item) =>
      `${item.quantity} × ${item.name} · ${money.format(item.unitPriceCents * item.quantity / 100)}`
    ));
    addDetail(details, "Payment", [
      `${formatStatus(order.status)} · ${money.format(order.total)}`,
      `Placed ${new Date(order.createdAt).toLocaleString("en-ZA")}`
    ]);
    $("#fulfillment-order-id").value = order.id;
    $("#fulfillment-status").value = order.fulfillmentStatus;
    $("#tracking-reference").value = order.trackingReference || "";
    $("#fulfillment-form").hidden = order.status !== "paid";
    setMessage($("#fulfillment-message"), order.status === "paid" ? "" : "Delivery updates are available after Ozow confirms payment.");
    $("#order-dialog").showModal();
  }

  async function loadProducts() {
    const message = $("#products-message");
    setMessage(message, "");
    try {
      const result = await api("/api/admin/products");
      products = result.products;
      const body = $("#products-table");
      body.replaceChildren();
      for (const product of products) {
        const row = document.createElement("tr");
        const name = cell(row, product.name);
        if (/^data:image\/(?:jpeg|png|webp);base64,/i.test(product.image)) {
          const image = document.createElement("img");
          image.src = product.image;
          image.alt = "";
          image.className = "admin-product-thumbnail";
          name.prepend(image);
        }
        const id = document.createElement("span");
        id.className = "subtext";
        id.textContent = product.id;
        name.append(id);
        cell(row, money.format(product.price));
        const stockCell = document.createElement("td");
        const stockLevel = product.stock <= 0 ? "out_of_stock" : product.stock <= 5 ? "low_stock" : "in_stock";
        const stockLabel = product.stock <= 0 ? "Out of stock" : product.stock <= 5 ? `Low · ${product.stock}` : `In stock · ${product.stock}`;
        stockCell.append(pill(stockLevel, stockLabel));
        row.append(stockCell);
        const activeCell = document.createElement("td");
        activeCell.append(pill(product.active ? "active" : "inactive", product.active ? "Listed" : "Hidden"));
        row.append(activeCell);
        const actionCell = document.createElement("td");
        const editButton = document.createElement("button");
        editButton.className = "button button-secondary";
        editButton.type = "button";
        editButton.textContent = "Edit";
        editButton.addEventListener("click", () => editProduct(product));
        actionCell.append(editButton);
        row.append(actionCell);
        body.append(row);
      }
      if (!products.length) {
        const row = document.createElement("tr");
        const empty = cell(row, "No products have been added.");
        empty.colSpan = 5;
        body.append(row);
      }
    } catch (error) {
      setMessage(message, error.message, true);
    }
  }

  async function loadActivity() {
    const message = $("#activity-message");
    setMessage(message, "");
    try {
      const result = await api("/api/admin/activity");
      const list = $("#activity-list");
      list.replaceChildren();
      for (const entry of result.activity) {
        const row = document.createElement("li");
        const summary = document.createElement("span");
        const details = entry.details;
        if (entry.action === "update_fulfillment") {
          summary.textContent = `${entry.adminId} updated order ${entry.entityId} to ${formatStatus(details.fulfillmentStatus)}${details.trackingReference ? ` · tracking ${details.trackingReference}` : ""}.`;
        } else if (entry.action === "create_staff") {
          summary.textContent = `${entry.adminId} created ${formatStatus(details.role)} account ${entry.entityId}.`;
        } else if (entry.action === "replace_credentials") {
          summary.textContent = `${entry.adminId} issued new credentials for ${entry.entityId}.`;
        } else if (entry.action === "remove_staff") {
          summary.textContent = `${entry.adminId} permanently removed staff account ${entry.entityId}.`;
        } else if (entry.action === "deactivate_staff") {
          summary.textContent = `${entry.adminId} deregistered staff account ${entry.entityId}.`;
        } else if (entry.action === "mark_returned") {
          summary.textContent = `${entry.adminId} marked order ${entry.entityId} as returned and restocked it.`;
        } else if (entry.action === "set_password") {
          summary.textContent = `${entry.adminId} completed a password sign-in step (legacy).`;
        } else {
          summary.textContent = `${entry.adminId} ${entry.action === "create_product" ? "added" : "updated"} product ${entry.entityId} · ${money.format(details.priceCents / 100)} · stock ${details.stockQuantity}.`;
        }
        const timestamp = document.createElement("span");
        timestamp.textContent = new Date(entry.createdAt).toLocaleString("en-ZA");
        row.append(summary, timestamp);
        list.append(row);
      }
      if (!result.activity.length) {
        const empty = document.createElement("li");
        empty.textContent = "Admin changes will appear here.";
        list.append(empty);
      }
    } catch (error) {
      setMessage(message, error.message, true);
    }
  }

  async function loadStaff() {
    const message = $("#staff-message");
    setMessage(message, "");
    try {
      const result = await api("/api/admin/staff");
      const body = $("#staff-table");
      body.replaceChildren();
      for (const member of result.staff) {
        const row = document.createElement("tr");
        cell(row, member.adminId);
        cell(row, member.displayName);
        cell(row, roleLabels[member.role]);
        cell(row, formatStatus(member.status));
        const actionCell = document.createElement("td");
        if (member.role === "top_management" && currentUser.role !== "top_management") {
          actionCell.textContent = "Top Management only";
        } else if (member.adminId !== currentUser.adminId) {
          const actions = document.createElement("div");
          actions.className = "staff-actions";
          const credentialsButton = document.createElement("button");
          credentialsButton.className = "button button-secondary";
          credentialsButton.type = "button";
          credentialsButton.textContent = member.active ? "Replace ID and PIN" : "Reactivate with new credentials";
          credentialsButton.addEventListener("click", () => {
            $("#credentials-previous-id").value = member.adminId;
            $("#credentials-admin-id").value = member.adminId;
            $("#credentials-pin").value = "";
            $("#staff-credentials-form").dataset.reactivating = String(!member.active);
            $("#credentials-dialog-title").textContent = `${member.active ? "Replace credentials for" : "Reactivate"} ${member.displayName}`;
            setMessage($("#credentials-message"), "");
            $("#staff-credentials-dialog").showModal();
          });
          actions.append(credentialsButton);
          if (member.active) {
            const deactivateButton = document.createElement("button");
            deactivateButton.className = "button button-secondary";
            deactivateButton.type = "button";
            deactivateButton.textContent = "Deregister";
            deactivateButton.addEventListener("click", async () => {
              if (!window.confirm(`Deactivate ${member.displayName}? This immediately revokes their access and requires new credentials to reactivate the account.`)) {
                return;
              }
              deactivateButton.disabled = true;
              setMessage(message, "");
              try {
                await api(`/api/admin/staff/${encodeURIComponent(member.adminId)}/deactivate`, { method: "POST" });
                await Promise.all([loadStaff(), loadActivity()]);
                setMessage(message, `${member.displayName}'s account is deregistered. Access is revoked and audit history is retained.`);
              } catch (error) {
                setMessage(message, error.message, true);
                deactivateButton.disabled = false;
              }
            });
            actions.append(deactivateButton);
            const removeButton = document.createElement("button");
            removeButton.className = "button button-secondary";
            removeButton.type = "button";
            removeButton.textContent = "Remove permanently";
            removeButton.addEventListener("click", async () => {
              if (!window.confirm(`Permanently remove ${member.displayName}? This also revokes their access and cannot be undone.`)) return;
              removeButton.disabled = true;
              try {
                await api(`/api/admin/staff/${encodeURIComponent(member.adminId)}`, { method: "DELETE" });
                await Promise.all([loadStaff(), loadActivity()]);
                setMessage(message, `${member.displayName}'s account was permanently removed.`);
              } catch (error) {
                setMessage(message, error.message, true);
                removeButton.disabled = false;
              }
            });
            actions.append(removeButton);
          }
          actionCell.append(actions);
        } else if (member.adminId === currentUser.adminId) {
          actionCell.textContent = "Ask another Top Management member to reset your credentials";
        } else {
          actionCell.textContent = "Contact Top Management";
        }
        row.append(actionCell);
        body.append(row);
      }
      if (!result.staff.length) {
        const row = document.createElement("tr");
        const empty = cell(row, "No staff accounts have been created.");
        empty.colSpan = 5;
        body.append(row);
      }
    } catch (error) {
      setMessage(message, error.message, true);
    }
  }

  async function loadApplications() {
    const section = $("#staff-applications-section");
    const body = $("#staff-applications-table");
    section.hidden = false;
    body.replaceChildren();
    try {
      const result = await api("/api/admin/signup-requests");
      if (!result.applications.length) {
        const row = document.createElement("tr");
        const empty = cell(row, "No admin access requests await review.");
        empty.colSpan = 5;
        body.append(row);
        return;
      }
      for (const application of result.applications) {
        const row = document.createElement("tr");
        cell(row, application.displayName);
        cell(row, application.email);
        cell(row, roleLabels[application.requestedRole] || application.requestedRole);
        cell(row, formatStatus(application.status));
        const actions = document.createElement("td");
        if (application.status === "pending_review") {
          const role = document.createElement("select");
          role.className = "application-role";
          role.setAttribute("aria-label", `Approved role for ${application.displayName}`);
          for (const value of ["website_management", "delivery_management", "staff_management", "top_management"]) {
            const option = document.createElement("option");
            option.value = value;
            option.textContent = roleLabels[value];
            option.selected = value === application.requestedRole;
            role.append(option);
          }
          const approve = document.createElement("button");
          approve.className = "button";
          approve.type = "button";
          approve.textContent = "Approve";
          approve.addEventListener("click", async () => {
            approve.disabled = true;
            try {
              await api(`/api/admin/signup-requests/${encodeURIComponent(application.id)}/decision`, {
                method: "POST",
                body: JSON.stringify({ decision: "approve", role: role.value })
              });
              setMessage($("#staff-message"), `Approved ${application.displayName}. Credentials were sent by email.`);
              await Promise.all([loadApplications(), loadStaff(), loadActivity()]);
            } catch (error) {
              setMessage($("#staff-message"), error.message, true);
              approve.disabled = false;
            }
          });
          const reject = document.createElement("button");
          reject.className = "button button-secondary";
          reject.type = "button";
          reject.textContent = "Reject";
          reject.addEventListener("click", async () => {
            if (!window.confirm(`Reject ${application.displayName}'s admin access request?`)) return;
            try {
              await api(`/api/admin/signup-requests/${encodeURIComponent(application.id)}/decision`, {
                method: "POST",
                body: JSON.stringify({ decision: "reject" })
              });
              setMessage($("#staff-message"), `Rejected ${application.displayName}'s request.`);
              await Promise.all([loadApplications(), loadActivity()]);
            } catch (error) {
              setMessage($("#staff-message"), error.message, true);
            }
          });
          actions.append(role, approve, reject);
        } else {
          actions.textContent = application.credentialsSent ? "Credentials sent" : "Credential email pending";
        }
        row.append(actions);
        body.append(row);
      }
    } catch (error) {
      setMessage($("#staff-message"), error.message, true);
    }
  }

  function editProduct(product) {
    const form = $("#product-form");
    form.reset();
    form.dataset.mode = "edit";
    form.dataset.originalId = product.id;
    $("#product-dialog-title").textContent = "Edit product";
    $("#product-id").value = product.id;
    $("#product-id").readOnly = true;
    $("#product-name").value = product.name;
    $("#product-description").value = product.description;
    $("#product-form").dataset.image = product.image;
    if (product.image) {
      $("#product-image-preview").src = product.image;
      $("#product-image-preview").hidden = false;
    } else {
      $("#product-image-preview").hidden = true;
    }
    $("#product-price").value = product.price.toFixed(2);
    $("#product-stock").value = product.stock;
    $("#product-active").checked = product.active;
    setMessage($("#product-form-message"), "");
    $("#product-dialog").showModal();
  }

  $("#order-filters").addEventListener("submit", (event) => {
    event.preventDefault();
    orderPage = 1;
    void loadOrders();
  });
  $("#previous-page").addEventListener("click", () => {
    if (orderPage > 1) {
      orderPage -= 1;
      void loadOrders();
    }
  });
  $("#next-page").addEventListener("click", () => {
    if (orderPage * orderPageSize < orderTotal) {
      orderPage += 1;
      void loadOrders();
    }
  });

  $("#fulfillment-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      await api(`/api/admin/orders/${encodeURIComponent($("#fulfillment-order-id").value)}`, {
        method: "PATCH",
        body: JSON.stringify({
          fulfillmentStatus: $("#fulfillment-status").value,
          trackingReference: $("#tracking-reference").value
        })
      });
      setMessage($("#fulfillment-message"), "Delivery update saved.");
      const refresh = [loadOrders()];
      if (currentUser.role === "top_management") refresh.push(loadMetrics(), loadActivity());
      await Promise.all(refresh);
    } catch (error) {
      setMessage($("#fulfillment-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  function getAdvertMediaItems() {
    return JSON.parse($("#advert-media-preview").dataset.mediaItems || "[]");
  }

  function renderAdvertMedia(items) {
    const preview = $("#advert-media-preview");
    preview.replaceChildren();
    preview.dataset.mediaItems = JSON.stringify(items);
    preview.hidden = items.length === 0;
    $("#clear-advert-media").hidden = items.length === 0;

    items.forEach((item, index) => {
      const frame = document.createElement("div");
      frame.className = "advert-media-item";
      const media = item.type === "video" ? document.createElement("video") : document.createElement("img");
      media.src = item.dataUrl;
      if (media.tagName === "VIDEO") {
        media.controls = true;
        media.muted = true;
        media.loop = true;
      } else {
        media.alt = $("#advert-alt-text").value || `Advert image ${index + 1}`;
      }
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button-secondary";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => {
        renderAdvertMedia(getAdvertMediaItems().filter((_, itemIndex) => itemIndex !== index));
      });
      frame.append(media, remove);
      preview.append(frame);
    });
  }

  $("#clear-advert-media").addEventListener("click", () => {
    $("#advert-media").value = "";
    renderAdvertMedia([]);
  });

  $("#advert-media").addEventListener("change", async (event) => {
    const files = [...(event.currentTarget.files || [])];
    if (!files.length) return;
    try {
      let items = getAdvertMediaItems();
      for (const file of files) {
        const media = await readAdvertMedia(file);
        const imageCount = items.filter((item) => item.type === "image").length;
        const videoCount = items.filter((item) => item.type === "video").length;
        if (media.mediaType === "image" && imageCount >= 3) throw new Error("Maximum 3 advert images are allowed.");
        if (media.mediaType === "video" && videoCount >= 3) throw new Error("Maximum 3 advert videos are allowed.");
        items = [...items, media];
      }
      renderAdvertMedia(items);
    } catch (error) {
      setMessage($("#site-settings-message"), error.message, true);
    } finally {
      event.currentTarget.value = "";
    }
  });

  $("#site-settings-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#site-settings-message"), "");
    try {
      await api("/api/admin/site-settings", {
        method: "PUT",
        body: JSON.stringify({ settings: {
          storeOpen: $("#site-store-open").checked,
          announcement: $("#site-announcement").value,
          advertEnabled: $("#advert-enabled").checked,
          advertMediaItems: getAdvertMediaItems(),
          advertMediaType: getAdvertMediaItems()[0]?.type || "",
          advertMedia: getAdvertMediaItems()[0]?.dataUrl || "",
          advertAltText: $("#advert-alt-text").value,
          advertHeadline: $("#advert-headline").value,
          advertMessage: $("#advert-message").value,
          advertButtonText: $("#advert-button-text").value,
          advertButtonUrl: $("#advert-button-url").value,
          shippingFee: $("#site-shipping-fee").value,
          freeShippingThreshold: $("#site-free-shipping-threshold").value
        } })
      });
      setMessage($("#site-settings-message"), "Website settings saved.");
      await loadSiteSettings();
    } catch (error) {
      setMessage($("#site-settings-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#ozow-settings-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#ozow-message"), "");
    try {
      await api("/api/admin/ozow-settings", {
        method: "PUT",
        body: JSON.stringify({ settings: {
          siteCode: $("#ozow-site-code").value,
          privateKey: $("#ozow-private-key").value,
          apiKey: $("#ozow-api-key").value,
          isTest: $("#ozow-is-test").checked,
          apiBaseUrl: $("#ozow-api-base-url").value
        } })
      });
      $("#ozow-private-key").value = "";
      $("#ozow-api-key").value = "";
      setMessage($("#ozow-message"), "Ozow settings saved and activated securely.");
      await loadOzowSettings();
    } catch (error) {
      setMessage($("#ozow-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#smtp-settings-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#smtp-message"), "");
    try {
      await api("/api/admin/smtp-settings", {
        method: "PUT",
        body: JSON.stringify({ settings: {
          host: $("#smtp-host").value,
          port: Number($("#smtp-port").value),
          secure: $("#smtp-secure").checked,
          auth: $("#smtp-auth").checked,
          username: $("#smtp-user").value,
          password: $("#smtp-pass").value,
          sender: $("#smtp-from").value
        } })
      });
      $("#smtp-pass").value = "";
      setMessage($("#smtp-message"), "SMTP settings saved securely.");
      await loadSmtpSettings();
    } catch (error) {
      setMessage($("#smtp-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#smtp-auth").addEventListener("change", (event) => {
    $("#smtp-user").disabled = !event.currentTarget.checked;
    $("#smtp-pass").disabled = !event.currentTarget.checked;
  });

  $("#smtp-test-button").addEventListener("click", async () => {
    const button = $("#smtp-test-button");
    button.disabled = true;
    setMessage($("#smtp-message"), "Testing SMTP connection…");
    try {
      await api("/api/admin/smtp-settings/test", { method: "POST" });
      setMessage($("#smtp-message"), "SMTP connection verified.");
    } catch (error) {
      setMessage($("#smtp-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#product-image").addEventListener("change", () => {
    const file = $("#product-image").files?.[0];
    if (!file) return;
    try {
      readProductImage(file).then((dataUrl) => {
        $("#product-image-preview").src = dataUrl;
        $("#product-image-preview").hidden = false;
        $("#product-form").dataset.image = dataUrl;
      }).catch((error) => setMessage($("#product-form-message"), error.message, true));
    } catch (error) {
      setMessage($("#product-form-message"), error.message, true);
    }
  });

  $("#mark-returned-button").addEventListener("click", async () => {
    const orderId = $("#fulfillment-order-id").value;
    if (!orderId || !window.confirm("Mark this paid order as returned and restock its items?")) return;
    const button = $("#mark-returned-button");
    button.disabled = true;
    try {
      await api(`/api/admin/orders/${encodeURIComponent(orderId)}/return`, { method: "POST" });
      setMessage($("#fulfillment-message"), "Order marked as returned and items restocked.");
      const refresh = [loadOrders()];
      if (currentUser.role === "top_management") refresh.push(loadMetrics(), loadActivity());
      await Promise.all(refresh);
    } catch (error) {
      setMessage($("#fulfillment-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#add-product-button").addEventListener("click", () => {
    const form = $("#product-form");
    form.reset();
    form.dataset.mode = "create";
    delete form.dataset.originalId;
    $("#product-dialog-title").textContent = "Add product";
    $("#product-id").readOnly = false;
    $("#product-stock").value = "0";
    delete form.dataset.image;
    $("#product-image-preview").hidden = true;
    $("#product-active").checked = true;
    setMessage($("#product-form-message"), "");
    $("#product-dialog").showModal();
  });

  $("#product-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    const payload = {
      id: $("#product-id").value,
      name: $("#product-name").value,
      description: $("#product-description").value,
      image: $("#product-image").files?.[0]
        ? await readProductImage($("#product-image").files[0])
        : form.dataset.image || "",
      price: $("#product-price").value,
      stockQuantity: Number($("#product-stock").value),
      active: $("#product-active").checked
    };
    try {
      const editing = form.dataset.mode === "edit";
      const id = editing ? form.dataset.originalId : payload.id;
      await api(`/api/admin/products${editing ? `/${encodeURIComponent(id)}` : ""}`, {
        method: editing ? "PATCH" : "POST",
        body: JSON.stringify(payload)
      });
      $("#product-dialog").close();
      setMessage($("#products-message"), editing ? "Product updated." : "Product added.");
      const refresh = [loadProducts()];
      if (currentUser.role === "top_management") refresh.push(loadActivity());
      await Promise.all(refresh);
    } catch (error) {
      setMessage($("#product-form-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#top-management-access").addEventListener("click", async () => {
    try {
      await api("/api/admin/logout", { method: "POST" });
      showLogin();
      $("#login-title").textContent = "Top Management sign in";
      setMessage($("#login-message"), "Sign in with a Top Management ADMIN-ID and password.");
    } catch (error) {
      setMessage($("#staff-message"), error.message, true);
    }
  });

  $("#logout-button").addEventListener("click", async () => {
    try {
      await api("/api/admin/logout", { method: "POST" });
      showLogin();
      setMessage($("#login-message"), "You have been signed out.");
    } catch (error) {
      setMessage($("#account-message"), `Could not sign out: ${error.message}`, true);
    }
  });

  $("#staff-pin").addEventListener("input", () => {
    validatePasswordField($("#staff-pin"), $("#staff-password-error"));
  });

  $("#credentials-pin").addEventListener("input", () => {
    validatePasswordField($("#credentials-pin"), $("#credentials-password-error"));
  });

  $("#admin-access-request-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#admin-request-message"), "");
    try {
      const data = new FormData(event.currentTarget);
      const result = await api("/api/admin/setup", {
        method: "POST",
        body: JSON.stringify({
          displayName: data.get("displayName"),
          email: data.get("email"),
          cellNumber: data.get("cellNumber"),
          age: Number(data.get("age")),
          idNumber: data.get("idNumber"),
          requestedRole: data.get("requestedRole")
        })
      });
      pendingApplicationId = result.applicationId;
      $("#admin-verification-form").hidden = false;
      setMessage($("#admin-request-message"), result.message || "Verification code sent.");
    } catch (error) {
      setMessage($("#admin-request-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#admin-verification-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pendingApplicationId) {
      setMessage($("#admin-request-message"), "Submit an access request first.", true);
      return;
    }
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const result = await api(`/api/admin/signup/${encodeURIComponent(pendingApplicationId)}/verify`, {
        method: "POST",
        body: JSON.stringify({ code: $("#request-code").value })
      });
      setMessage($("#admin-request-message"), result.message);
      $("#admin-verification-form").hidden = true;
    } catch (error) {
      setMessage($("#admin-request-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#resend-request-code").addEventListener("click", async () => {
    if (!pendingApplicationId) return;
    const button = $("#resend-request-code");
    button.disabled = true;
    try {
      await api(`/api/admin/signup/${encodeURIComponent(pendingApplicationId)}/resend-code`, { method: "POST" });
      setMessage($("#admin-request-message"), "A new verification code was sent.");
    } catch (error) {
      setMessage($("#admin-request-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#login-pin-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#login-message"), "");
    try {
      const result = await api("/api/admin/login/pin", {
        method: "POST",
        body: JSON.stringify({
          adminId: $("#login-admin-id").value,
          pin: $("#login-pin").value
        })
      });
      if (result.user.passwordResetRequired) showPasswordReset(result.user);
      else await showDashboard(result.user);
    } catch (error) {
      setMessage($("#login-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#new-admin-password").addEventListener("input", () => {
    validatePasswordField($("#new-admin-password"), $("#new-admin-password-error"));
  });

  $("#password-reset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const password = $("#new-admin-password");
    if (!validatePasswordField(password, $("#new-admin-password-error"))) {
      password.focus();
      return;
    }
    if (password.value !== $("#confirm-admin-password").value) {
      setMessage($("#password-reset-message"), "The passwords do not match.", true);
      $("#confirm-admin-password").focus();
      return;
    }
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#password-reset-message"), "");
    try {
      await api("/api/admin/password/reset", {
        method: "POST",
        body: JSON.stringify({ password: password.value })
      });
      form.reset();
      setMessage($("#account-message"), "Temporary password replaced successfully.");
      await showDashboard({ ...currentUser, passwordResetRequired: false });
    } catch (error) {
      setMessage($("#password-reset-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#reset-logout-button").addEventListener("click", () => $("#logout-button").click());
  $("#refresh-delivery-stats").addEventListener("click", () => void loadDeliveryStats());
  $("#refresh-system-health").addEventListener("click", () => void loadSystemHealth());
  setInterval(() => {
    if (currentUser?.role === "top_management") void Promise.all([loadDeliveryStats(), loadSystemHealth()]);
  }, 60000);

  $("#staff-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!validatePasswordField($("#staff-pin"), $("#staff-password-error"))) {
      $("#staff-pin").focus();
      return;
    }
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    setMessage($("#staff-message"), "");
    $("#staff-credential").hidden = true;
    try {
      const result = await api("/api/admin/staff", {
        method: "POST",
        body: JSON.stringify({
          adminId: $("#staff-admin-id").value,
          pin: $("#staff-pin").value,
          displayName: $("#staff-name").value,
          role: $("#staff-role").value
        })
      });
      event.currentTarget.reset();
      setMessage($("#staff-message"), `Admin ${result.adminId} created. Give them the ADMIN-ID and password you entered privately.`);
      await Promise.all([loadStaff(), loadActivity()]);
    } catch (error) {
      setMessage($("#staff-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $("#staff-credentials-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!validatePasswordField($("#credentials-pin"), $("#credentials-password-error"))) {
      $("#credentials-pin").focus();
      return;
    }
    const form = event.currentTarget;
    const button = form.querySelector("button[type=submit]");
    const reactivating = form.dataset.reactivating === "true";
    const confirmation = reactivating
      ? "Reactivate this account with the new ADMIN-ID and PIN?"
      : "Replace this staff member’s ADMIN-ID and PIN? Their old credentials and active sessions will stop working immediately.";
    if (!window.confirm(confirmation)) {
      return;
    }
    button.disabled = true;
    setMessage($("#credentials-message"), "");
    try {
      const previousId = $("#credentials-previous-id").value;
      const result = await api(`/api/admin/staff/${encodeURIComponent(previousId)}/credentials`, {
        method: "POST",
        body: JSON.stringify({
          adminId: $("#credentials-admin-id").value,
          pin: $("#credentials-pin").value
        })
      });
      form.reset();
      delete form.dataset.reactivating;
      $("#staff-credentials-dialog").close();
      const action = reactivating ? "Account reactivated" : "Credentials replaced";
      setMessage($("#staff-message"), `${action} for ${result.adminId}. Give the ADMIN-ID and password to the verified staff member privately.`);
      await Promise.all([loadStaff(), loadActivity()]);
    } catch (error) {
      setMessage($("#credentials-message"), error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  document.querySelectorAll("[data-close]").forEach((button) => {
    button.addEventListener("click", () => document.getElementById(button.dataset.close).close());
  });

  const menuToggle = $("#menu-toggle");
  const closeMenu = () => {
    document.body.classList.remove("menu-open");
    menuToggle.setAttribute("aria-expanded", "false");
  };
  menuToggle.addEventListener("click", () => {
    const isOpen = document.body.classList.toggle("menu-open");
    menuToggle.setAttribute("aria-expanded", String(isOpen));
  });
  document.querySelectorAll(".admin-nav .nav-item").forEach((link) => {
    link.addEventListener("click", () => {
      document.querySelectorAll(".admin-nav .nav-item").forEach((item) => item.classList.remove("active"));
      link.classList.add("active");
      closeMenu();
    });
  });
  document.querySelectorAll("dialog.admin-dialog").forEach((dialog) => {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenu();
  });
  document.addEventListener("click", (event) => {
    if (document.body.classList.contains("menu-open")
      && !event.target.closest("#admin-menu")
      && !event.target.closest("#menu-toggle")) closeMenu();
  });

  async function start() {
    try {
      const session = await api("/api/admin/session");
      if (!session.authenticated) {
        showLogin();
        $("#login-pin-form").hidden = !session.loginConfigured;
        $("#credential-help").hidden = !session.loginConfigured;
        if (!session.loginConfigured) {
          setMessage($("#login-message"), "No active administrator account is configured. Accounts must be issued through an existing Top Management account.", true);
        }
        return;
      }
        if (session.passwordResetRequired || session.user?.passwordResetRequired) {
          showPasswordReset(session.user);
        } else {
          await showDashboard(session.user);
        }
    } catch (error) {
      showLogin();
      setMessage($("#login-message"), error.message, true);
    }
  }

  void start();
})();
