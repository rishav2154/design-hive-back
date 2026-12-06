// WhatsApp Cloud API
const whatsappSupport = (() => {
  const axios = require("axios");

  class WhatsAppError extends Error {
    constructor(message, details = {}) {
      super(message);
      this.name = "WhatsAppError";
      this.status = details.status;
      this.code = details.code;
      this.timedOut = Boolean(details.timedOut);
      this.unknownDelivery = Boolean(details.unknownDelivery);
      this.reason = details.reason;
      this.hint = details.hint;
    }
  }

  function positiveInteger(value, fallback, maximum = 2147483647) {
    const number = Number(value);
    return Number.isSafeInteger(number) && number > 0 && number <= maximum
      ? number
      : fallback;
  }

  function normalizePhone(phone, defaultCountryCode = "") {
    if (typeof phone !== "string") return null;

    const input = phone.trim();
    if (input.length > 32 || !/^\+?[\d ()-]+$/.test(input)) return null;

    const international = input.startsWith("+");
    let digits = input.replace(/[ ()-]/g, "").replace(/^\+/, "");

    // Local numbers may be entered as 9876543210 or 09876543210.
    if (!international && digits.length === 11 && digits.startsWith("0")) {
      digits = digits.slice(1);
    }

    // Bare ten-digit numbers use an explicitly configured country code.
    if (!international && digits.length === 10) {
      const countryCode = String(defaultCountryCode).trim();
      if (!/^[1-9]\d{0,2}$/.test(countryCode)) return null;
      digits = countryCode + digits;
    }

    return /^[1-9]\d{7,14}$/.test(digits) ? digits : null;
  }

  function getWhatsAppConfig(env = process.env) {
    return {
      accessToken: (env.WHATSAPP_ACCESS_TOKEN || "").trim(),
      phoneNumberId: (env.WHATSAPP_PHONE_NUMBER_ID || "").trim(),
      apiVersion: (env.WHATSAPP_API_VERSION || "").trim(),
      timeout: positiveInteger(env.WHATSAPP_REQUEST_TIMEOUT_MS, 10000, 60000)
    };
  }

  function isWhatsAppConfigured(config) {
    return Boolean(
      config.accessToken &&
      /^[1-9]\d+$/.test(config.phoneNumberId) &&
      /^v\d+\.\d+$/.test(config.apiVersion)
    );
  }

  function isTemplateName(value) {
    return typeof value === "string" && /^[a-z0-9_]+$/.test(value);
  }

  function isTemplateLanguage(value) {
    return typeof value === "string" && /^[a-z]{2,3}(?:_[A-Z]{2})?$/.test(value);
  }

  function extractWhatsAppError(err) {
    const timedOut = err?.code === "ECONNABORTED" || err?.code === "ETIMEDOUT";
    const unknownDelivery = timedOut || !err?.response;
    const details = {
      status: typeof err?.response?.status === "number"
        ? err.response.status : undefined,
      code: typeof err?.response?.data?.error?.code === "number"
        ? err.response.data.error.code : undefined,
      timedOut
    };
    Object.defineProperty(details, "unknownDelivery", {
      value: unknownDelivery,
      enumerable: false
    });
    return details;
  }

  function createWhatsAppClient({
    http = axios,
    env = process.env,
    logger = console
  } = {}) {
    const config = getWhatsAppConfig(env);

    async function sendTemplate({
      to,
      templateName,
      language = "en_US",
      components = []
    }) {
      const phone = normalizePhone(to, env.WHATSAPP_DEFAULT_COUNTRY_CODE || "");
      if (!isWhatsAppConfigured(config)) {
        throw new WhatsAppError("WhatsApp Cloud API is not configured");
      }
      if (!phone || !isTemplateName(templateName) ||
          !isTemplateLanguage(language) || !Array.isArray(components)) {
        throw new WhatsAppError("Invalid WhatsApp template request");
      }

      try {
        const response = await http.post(
          `https://graph.facebook.com/${config.apiVersion}/${config.phoneNumberId}/messages`,
          {
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: phone,
            type: "template",
            template: {
              name: templateName,
              language: { code: language },
              components
            }
          },
          {
            headers: {
              Authorization: `Bearer ${config.accessToken}`,
              "Content-Type": "application/json"
            },
            timeout: config.timeout,
            maxRedirects: 0
          }
        );

        const messageId = response?.data?.messages?.[0]?.id;
        if (!(response?.status >= 200 && response.status < 300) ||
            typeof messageId !== "string" || !messageId.trim()) {
          throw new WhatsAppError("WhatsApp did not accept the template message", {
            status: response?.status
          });
        }

        return { messageId: messageId.trim() };
      } catch (err) {
        if (err instanceof WhatsAppError) throw err;

        const details = extractWhatsAppError(err);
        if (details.code === 132001) {
          details.reason = "template_not_found";
          details.templateName = templateName;
          details.language = language;
          details.hint = "Use the exact approved template name and language from the sending number's WhatsApp Business Account.";
        }
        logger.error("WhatsApp Cloud API request failed", details);
        throw new WhatsAppError("WhatsApp Cloud API request failed", details);
      }
    }

    return {
      sendTemplate,
      isConfigured: () => isWhatsAppConfigured(config),
      isTemplateValid: (templateName, language = "en_US") =>
        isTemplateName(templateName) && isTemplateLanguage(language)
    };
  }

  return {
    WhatsAppError,
    positiveInteger,
    normalizePhone,
    getWhatsAppConfig,
    isWhatsAppConfigured,
    createWhatsAppClient
  };
})();

// Phone verification
const otpSupport = (() => {
  const axios = require("axios");
  const bcrypt = require("bcryptjs");
  const crypto = require("crypto");
  const { v4: uuidv4 } = require("uuid");
  const { rateLimit, ipKeyGenerator } = require("express-rate-limit");

  const {
    WhatsAppError,
    positiveInteger,
    normalizePhone,
    createWhatsAppClient
  } = whatsappSupport;

  function createOtpHandlers({
    db,
    http = axios,
    env = process.env,
    now = Date.now,
    logger = console
  }) {
    const expiryMinutes = positiveInteger(
      env.OTP_EXPIRY_MINUTES,
      5,
      1440
    );

    const resendCooldown = positiveInteger(
      env.OTP_RESEND_COOLDOWN,
      60
    );

    const defaultCountryCode =
      env.WHATSAPP_DEFAULT_COUNTRY_CODE || "";

    const templateName =
      (env.WHATSAPP_TEMPLATE_NAME || "").trim();

    const language =
      (env.WHATSAPP_TEMPLATE_LANGUAGE || "en_US").trim();

    const whatsapp = createWhatsAppClient({
      http,
      env,
      logger
    });

    // SEND OTP
    async function sendOtp(req, res) {
      try {
        const cleanPhone = normalizePhone(
          req.body?.phone,
          defaultCountryCode
        );

        if (!cleanPhone) {
          return res.status(400).json({
            message: "A valid phone number with country code is required"
          });
        }

        if (
          !whatsapp.isConfigured() ||
          !whatsapp.isTemplateValid(templateName, language)
        ) {
          logger.error(
            "WhatsApp OTP configuration is missing or invalid"
          );

          return res.status(503).json({
            message: "WhatsApp OTP is not configured"
          });
        }

        // Check resend cooldown
        const [[existing]] = await db.query(
          `SELECT created_at
         FROM phone_otps
         WHERE phone = ?
         ORDER BY created_at DESC
         LIMIT 1`,
          [cleanPhone]
        );

        if (existing) {
          const diff =
            (now() - new Date(existing.created_at).getTime()) / 1000;

          if (diff < resendCooldown) {
            const wait = Math.ceil(resendCooldown - diff);

            res.setHeader("Retry-After", String(wait));

            return res.status(429).json({
              message: `Wait ${wait} seconds before requesting again`
            });
          }
        }

        // Generate secure six-digit OTP
        const otp = crypto.randomInt(100000, 1000000).toString();

        // Hash OTP before database storage
        const hashedOtp = await bcrypt.hash(otp, 10);

        const expiresAt = new Date(
          now() + expiryMinutes * 60 * 1000
        );

        const id = uuidv4();

        // Remove previous OTP
        await db.query(
          "DELETE FROM phone_otps WHERE phone = ?",
          [cleanPhone]
        );

        // Store new OTP
        await db.query(
          `INSERT INTO phone_otps
         (id, phone, otp, expires_at, is_verified)
         VALUES (?, ?, ?, ?, 0)`,
          [id, cleanPhone, hashedOtp, expiresAt]
        );

        // Send OTP through WhatsApp
        try {
          await whatsapp.sendTemplate({
            to: cleanPhone,
            templateName,
            language,
            components: [
              {
                type: "body",
                parameters: [
                  {
                    type: "text",
                    text: otp
                  }
                ]
              },
              {
                type: "button",
                sub_type: "url",
                index: "0",
                parameters: [
                  {
                    type: "text",
                    text: otp
                  }
                ]
              }
            ]
          });
        } catch (err) {
          // Delete only this OTP attempt
          try {
            await db.query(
              "DELETE FROM phone_otps WHERE id = ?",
              [id]
            );
          } catch {
            logger.error(
              "Failed to remove an undelivered WhatsApp OTP"
            );
          }

          if (!(err instanceof WhatsAppError)) {
            logger.error("WhatsApp OTP submission failed");
          }

          return res.status(502).json({
            message: "Unable to send WhatsApp OTP. Please try again."
          });
        }

        return res.json({
          success: true,
          message: "OTP submitted to WhatsApp"
        });

      } catch (err) {
        logger.error("Send OTP operation failed");

        return res.status(500).json({
          message: "Server error"
        });
      }
    }

    // VERIFY OTP
    async function verifyOtp(req, res) {
      try {
        const cleanPhone = normalizePhone(
          req.body?.phone,
          defaultCountryCode
        );

        if (!cleanPhone) {
          return res.status(400).json({
            message: "A valid phone number with country code is required"
          });
        }

        const otp = req.body?.otp;

        if (
          typeof otp !== "string" ||
          !/^\d{6}$/.test(otp.trim())
        ) {
          return res.status(400).json({
            message: "A six-digit OTP is required"
          });
        }

        // Fetch latest unverified OTP
        const [[record]] = await db.query(
          `SELECT id, otp, expires_at
         FROM phone_otps
         WHERE phone = ?
         AND is_verified = 0
         ORDER BY created_at DESC
         LIMIT 1`,
          [cleanPhone]
        );

        if (!record) {
          return res.status(400).json({
            message: "Invalid OTP"
          });
        }

        // Check expiration
        const expiresAt = new Date(
          record.expires_at
        ).getTime();

        if (
          !Number.isFinite(expiresAt) ||
          expiresAt <= now()
        ) {
          return res.status(400).json({
            message: "OTP expired"
          });
        }

        // Compare hashed OTP
        const isMatch = await bcrypt.compare(
          otp.trim(),
          record.otp
        );

        if (!isMatch) {
          return res.status(400).json({
            message: "Invalid OTP"
          });
        }

        // Mark OTP as verified
        const [result] = await db.query(
          `UPDATE phone_otps
         SET is_verified = 1
         WHERE id = ?
         AND is_verified = 0
         AND expires_at > ?`,
          [record.id, new Date(now())]
        );

        if (result.affectedRows !== 1) {
          return res.status(400).json({
            message: "Invalid or expired OTP"
          });
        }

        return res.json({
          success: true,
          message: "Phone verified"
        });

      } catch (err) {
        logger.error("Verify OTP operation failed");

        return res.status(500).json({
          message: "Server error"
        });
      }
    }

    return {
      sendOtp,
      verifyOtp
    };
  }

  // REGISTER OTP ROUTES
  function registerOtpRoutes(app, options) {
    const env = options.env || process.env;

    const {
      sendOtp,
      verifyOtp
    } = createOtpHandlers(options);

    const common = {
      windowMs:
        positiveInteger(
          env.OTP_RATE_LIMIT_WINDOW_MINUTES,
          15,
          1440
        ) * 60 * 1000,

      standardHeaders: "draft-7",
      legacyHeaders: false
    };

    // Send OTP rate limit
    const sendLimit = rateLimit({
      ...common,

      limit: positiveInteger(
        env.OTP_SEND_MAX_REQUESTS,
        5
      ),

      message: {
        message: "Too many OTP requests. Please try again later."
      }
    });

    // Verification IP rate limit
    const verifyIpLimit = rateLimit({
      ...common,

      limit: positiveInteger(
        env.OTP_VERIFY_IP_MAX_ATTEMPTS,
        20
      ),

      skipSuccessfulRequests: true,

      message: {
        message: "Too many verification attempts. Please try again later."
      }
    });

    // Verification phone rate limit
    const verifyPhoneLimit = rateLimit({
      ...common,

      limit: positiveInteger(
        env.OTP_VERIFY_MAX_ATTEMPTS,
        5
      ),

      skipSuccessfulRequests: true,

      keyGenerator: (req) =>
        normalizePhone(
          req.body?.phone,
          env.WHATSAPP_DEFAULT_COUNTRY_CODE || ""
        ) || ipKeyGenerator(req.ip),

      message: {
        message: "Too many verification attempts. Please try again later."
      }
    });

    app.post(
      "/api/send-otp",
      sendLimit,
      sendOtp
    );

    app.post(
      "/api/verify-otp",
      verifyIpLimit,
      verifyPhoneLimit,
      verifyOtp
    );
  }

  return {
    normalizePhone,
    createOtpHandlers,
    registerOtpRoutes
  };
})();

// Order notifications
const notificationSupport = (() => {
  const crypto = require("crypto");
  const { v4: uuidv4 } = require("uuid");
  const {
    WhatsAppError,
    positiveInteger,
    normalizePhone,
    createWhatsAppClient
  } = whatsappSupport;

  const ADMIN_KIND = "admin_order";
  const CUSTOMER_KIND = "customer_confirmation";

  function enabled(value) {
    return String(value || "").trim().toLowerCase() === "true";
  }

  function workerErrorDetails(err) {
    const details = {};
    // Never log raw database messages or SQL: they can contain order data.
    if (typeof err?.code === "string" &&
        /^(?:ER_[A-Z0-9_]{1,64}|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN)$/.test(err.code)) {
      details.code = err.code;
    }
    if (Number.isSafeInteger(err?.errno)) details.errno = err.errno;
    if (details.code === "ER_NO_SUCH_TABLE") {
      details.hint = "Apply migrations/20261112_create_whatsapp_notification_outbox.sql to the configured database before starting the worker.";
    } else if (details.code === "ER_BAD_FIELD_ERROR") {
      details.hint = "Check the outbox schema against migrations/20261112_create_whatsapp_notification_outbox.sql.";
    }
    return details;
  }

  function cleanText(value, fallback = "Not provided") {
    if (value === null || value === undefined) return fallback;
    const text = String(value).replace(/\s+/g, " ").trim();
    return text || fallback;
  }

  function parseAddress(value) {
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
    if (typeof value !== "string" || !value.trim()) return {};
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed : {};
    } catch {
      return {};
    }
  }

  function formatAddress(value) {
    const address = parseAddress(value);
    return [
      address.address_line1,
      address.address_line2,
      address.city,
      address.state,
      address.pincode
    ]
      .map((part) => cleanText(part, ""))
      .filter(Boolean)
      .join(", ") || "Not provided";
  }

  function formatMoney(value, currency = "INR") {
    const number = Number(value);
    const amount = Number.isFinite(number) ? number.toFixed(2) : "0.00";
    return `${currency} ${amount}`;
  }

  function formatItems(items, currency = "INR") {
    if (!Array.isArray(items) || !items.length) return "No items";
    return items.map((item) => {
      const name = cleanText(item.product_name || item.name, "Product");
      const quantity = Number.isFinite(Number(item.quantity))
        ? Number(item.quantity) : 0;
      return `${name} x ${quantity} @ ${formatMoney(item.price, currency)}`;
    }).join("; ");
  }

  function formatOrderDate(value, timeZone = "UTC") {
    const date = value instanceof Date ? value : new Date(value);
    if (!Number.isFinite(date.getTime())) return "Not provided";
    try {
      return new Intl.DateTimeFormat("en-GB", {
        timeZone,
        dateStyle: "medium",
        timeStyle: "short",
        hour12: true
      }).format(date);
    } catch {
      return date.toISOString();
    }
  }

  function textParameter(text) {
    return { type: "text", text: cleanText(text) };
  }

  function buildAdminComponents(payload, env = process.env) {
    const address = parseAddress(payload.address);
    const currency = (env.WHATSAPP_ORDER_CURRENCY || "INR").trim() || "INR";
    const timeZone = (env.WHATSAPP_ORDER_TIMEZONE || "UTC").trim() || "UTC";
    return [{
      type: "body",
      parameters: [
        textParameter(payload.order_id),
        textParameter(formatOrderDate(payload.created_at, timeZone)),
        textParameter(address.full_name || payload.customer_name),
        textParameter(address.phone || payload.customer_phone),
        textParameter(payload.customer_email),
        textParameter(formatItems(payload.items, currency)),
        textParameter(formatMoney(payload.final_amount, currency)),
        textParameter(`${cleanText(payload.payment_method)} / ${cleanText(payload.payment_status)}`),
        textParameter(formatAddress(address))
      ]
    }];
  }

  function buildCustomerComponents(payload, env = process.env) {
    const currency = (env.WHATSAPP_ORDER_CURRENCY || "INR").trim() || "INR";
    return [{
      type: "body",
      parameters: [
        textParameter(payload.order_id),
        textParameter(formatItems(payload.items, currency)),
        textParameter(formatMoney(payload.final_amount, currency)),
        textParameter(`${cleanText(payload.payment_method)} / ${cleanText(payload.payment_status)}`),
        textParameter(formatAddress(payload.address))
      ]
    }];
  }

  function createDedupeKey({ kind, orderId, paymentMethod, paymentId, recipient }) {
    const orderKey = paymentMethod === "online" && paymentId
      ? `payment:${paymentId}`
      : `order:${orderId}`;
    return crypto
      .createHash("sha256")
      .update(`${kind}|${orderKey}|${recipient}`)
      .digest("hex");
  }

  function createOrderNotificationService({
    db,
    whatsapp = createWhatsAppClient(),
    env = process.env,
    logger = console,
    now = () => new Date()
  }) {
    const defaultCountryCode = env.WHATSAPP_DEFAULT_COUNTRY_CODE || "";
    const adminPhone = normalizePhone(env.WHATSAPP_ADMIN_PHONE || "", defaultCountryCode);
    const adminTemplate = (env.WHATSAPP_ADMIN_ORDER_TEMPLATE_NAME || "").trim();
    const adminLanguage = (env.WHATSAPP_ADMIN_ORDER_TEMPLATE_LANGUAGE || "en_US").trim();
    const customerEnabled = enabled(env.WHATSAPP_CUSTOMER_CONFIRMATION_ENABLED);
    const customerTemplate = (env.WHATSAPP_CUSTOMER_ORDER_TEMPLATE_NAME || "").trim();
    const customerLanguage = (env.WHATSAPP_CUSTOMER_ORDER_TEMPLATE_LANGUAGE || "en_US").trim();
    const intervalMs = positiveInteger(env.WHATSAPP_NOTIFICATION_POLL_INTERVAL_MS, 15000, 3600000);
    const claimTimeoutMinutes = positiveInteger(env.WHATSAPP_NOTIFICATION_CLAIM_TIMEOUT_MINUTES, 10, 1440);
    const batchSize = positiveInteger(env.WHATSAPP_NOTIFICATION_BATCH_SIZE, 10, 100);
    let timer = null;
    let processing = false;

    function adminConfigured() {
      return Boolean(
        adminPhone &&
        whatsapp.isConfigured() &&
        whatsapp.isTemplateValid(adminTemplate, adminLanguage)
      );
    }

    function customerConfigured() {
      return Boolean(
        customerEnabled &&
        whatsapp.isConfigured() &&
        whatsapp.isTemplateValid(customerTemplate, customerLanguage)
      );
    }

    async function enqueueForOrder(connection, order) {
      if (!adminConfigured()) {
        logger.error("WhatsApp admin order notification is not configured");
        return { adminQueued: false, customerQueued: false };
      }

      const payload = {
        order_id: order.id,
        created_at: order.created_at || now().toISOString(),
        customer_name: order.customer_name,
        customer_phone: order.customer_phone,
        customer_email: order.customer_email,
        items: order.items,
        final_amount: order.final_amount,
        payment_method: order.payment_method,
        payment_status: order.payment_status,
        address: parseAddress(order.address)
      };

      const events = [{
        id: uuidv4(),
        kind: ADMIN_KIND,
        recipient: adminPhone,
        templateName: adminTemplate,
        language: adminLanguage
      }];

      const customerPhone = normalizePhone(order.customer_phone || "", defaultCountryCode);
      if (customerConfigured() && order.customer_whatsapp_consent === true && customerPhone) {
        events.push({
          id: uuidv4(),
          kind: CUSTOMER_KIND,
          recipient: customerPhone,
          templateName: customerTemplate,
          language: customerLanguage
        });
      }

      let adminQueued = false;
      let customerQueued = false;
      for (const event of events) {
        const dedupeKey = createDedupeKey({
          kind: event.kind,
          orderId: order.id,
          paymentMethod: order.payment_method,
          paymentId: order.payment_id,
          recipient: event.recipient
        });
        const [result] = await connection.query(
          `INSERT IGNORE INTO whatsapp_notification_outbox
         (id, order_id, notification_kind, recipient, template_name,
          template_language, dedupe_key, payload, status, available_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NOW())`,
          [
            event.id,
            order.id,
            event.kind,
            event.recipient,
            event.templateName,
            event.language,
            dedupeKey,
            JSON.stringify(payload)
          ]
        );
        if (event.kind === ADMIN_KIND) adminQueued = result.affectedRows === 1;
        if (event.kind === CUSTOMER_KIND) customerQueued = result.affectedRows === 1;
      }

      return { adminQueued, customerQueued };
    }

    async function markStaleClaimsUnknown() {
      await db.query(
        `UPDATE whatsapp_notification_outbox
       SET status = 'unknown',
           last_error_code = 'stale_claim',
           updated_at = NOW()
       WHERE status = 'processing'
       AND claimed_at < DATE_SUB(NOW(), INTERVAL ? MINUTE)`,
        [claimTimeoutMinutes]
      );
    }

    async function claimNext() {
      const claimToken = uuidv4();
      const [result] = await db.query(
        `UPDATE whatsapp_notification_outbox
       SET status = 'processing',
           claim_token = ?,
           claimed_at = NOW(),
           attempt_count = attempt_count + 1,
           updated_at = NOW()
       WHERE status = 'pending'
       AND available_at <= NOW()
       ORDER BY created_at
       LIMIT 1`,
        [claimToken]
      );
      if (result.affectedRows !== 1) return null;

      const [[event]] = await db.query(
        `SELECT id, order_id, notification_kind, recipient,
              template_name, template_language, payload
       FROM whatsapp_notification_outbox
       WHERE claim_token = ? AND status = 'processing'
       LIMIT 1`,
        [claimToken]
      );
      return event || null;
    }

    async function complete(event, status, values = {}) {
      await db.query(
        `UPDATE whatsapp_notification_outbox
       SET status = ?,
           meta_message_id = ?,
           last_error_code = ?,
           sent_at = CASE WHEN ? = 'sent' THEN NOW() ELSE sent_at END,
           claim_token = NULL,
           updated_at = NOW()
       WHERE id = ? AND status = 'processing'`,
        [status, values.messageId || null, values.errorCode || null, status, event.id]
      );
    }

    async function processEvent(event) {
      let result;
      try {
        const payload = parseAddress(event.payload);
        const components = event.notification_kind === ADMIN_KIND
          ? buildAdminComponents(payload, env)
          : buildCustomerComponents(payload, env);
        result = await whatsapp.sendTemplate({
          to: event.recipient,
          templateName: event.template_name,
          language: event.template_language,
          components
        });
      } catch (err) {
        const unknown = err instanceof WhatsAppError && err.unknownDelivery;
        const code = err instanceof WhatsAppError && err.code !== undefined
          ? String(err.code)
          : unknown ? "delivery_unknown" : "send_failed";
        try {
          await complete(event, unknown ? "unknown" : "failed", { errorCode: code });
        } catch (updateError) {
          logger.error("Failed to update WhatsApp notification status", {
            notificationId: event.id,
            ...workerErrorDetails(updateError)
          });
        }
        logger.error("WhatsApp order notification failed", {
          notificationId: event.id,
          status: unknown ? "unknown" : "failed",
          providerCode: err instanceof WhatsAppError ? err.code : undefined
        });
        return;
      }

      try {
        await complete(event, "sent", { messageId: result.messageId });
      } catch (err) {
        // Leave the claim in processing. The stale-claim pass will mark it
        // unknown instead of risking a duplicate after Meta accepted it.
        logger.error("Failed to record accepted WhatsApp notification", {
          notificationId: event.id,
          ...workerErrorDetails(err)
        });
      }
    }

    async function processPending() {
      if (processing || !adminConfigured()) return;
      processing = true;
      try {
        await markStaleClaimsUnknown();
        for (let index = 0; index < batchSize; index += 1) {
          const event = await claimNext();
          if (!event) break;
          await processEvent(event);
        }
      } catch (err) {
        logger.error("WhatsApp notification worker failed", workerErrorDetails(err));
      } finally {
        processing = false;
      }
    }

    function kick() {
      setImmediate(() => {
        processPending().catch((err) => {
          logger.error("WhatsApp notification worker failed", workerErrorDetails(err));
        });
      });
    }

    function start() {
      if (timer) return;
      kick();
      timer = setInterval(kick, intervalMs);
      timer.unref?.();
    }

    function stop() {
      if (timer) clearInterval(timer);
      timer = null;
    }

    return {
      enqueueForOrder,
      processPending,
      kick,
      start,
      stop,
      isConfigured: adminConfigured
    };
  }

  return {
    ADMIN_KIND,
    CUSTOMER_KIND,
    parseAddress,
    formatAddress,
    formatItems,
    formatMoney,
    buildAdminComponents,
    buildCustomerComponents,
    createDedupeKey,
    createOrderNotificationService
  };
})();

// WhatsApp webhooks
const webhookSupport = (() => {
  const express = require("express");
  const crypto = require("node:crypto");

  const WEBHOOK_PATH = "/api/whatsapp/webhook";

  function sameToken(actual, expected) {
    if (typeof actual !== "string") return false;
    const received = Buffer.from(actual);
    const configured = Buffer.from(expected);
    return received.length === configured.length &&
      crypto.timingSafeEqual(received, configured);
  }

  function registerWhatsAppWebhookRoutes(app, {
    env = process.env,
    logger = console
  } = {}) {
    const verifyToken = (env.WHATSAPP_VERIFY_TOKEN || "").trim();
    const appSecret = (env.WHATSAPP_APP_SECRET || "").trim();

    app.get(WEBHOOK_PATH, (req, res) => {
      if (!verifyToken) {
        return res.status(503).json({ message: "WhatsApp webhook is not configured" });
      }
      if (req.query["hub.mode"] !== "subscribe" ||
          !sameToken(req.query["hub.verify_token"], verifyToken)) {
        return res.status(403).json({ message: "Webhook verification failed" });
      }
      const challenge = req.query["hub.challenge"];
      if (typeof challenge !== "string" || !/^\d{1,128}$/.test(challenge)) {
        return res.status(400).json({ message: "Invalid webhook challenge" });
      }
      return res.status(200).type("text/plain").send(challenge);
    });

    // Register before the application's JSON parser: Meta signs the raw bytes.
    app.post(WEBHOOK_PATH,
      express.raw({ type: "application/json", limit: "1mb", inflate: false }),
      (req, res) => {
        if (!appSecret) {
          return res.status(503).json({ message: "WhatsApp webhook is not configured" });
        }
        const signature = req.get("x-hub-signature-256");
        if (!Buffer.isBuffer(req.body) ||
            typeof signature !== "string" || !/^sha256=[a-f\d]{64}$/i.test(signature)) {
          return res.status(403).json({ message: "Invalid webhook signature" });
        }
        const expected = crypto.createHmac("sha256", appSecret).update(req.body).digest();
        const received = Buffer.from(signature.slice(7), "hex");
        if (!crypto.timingSafeEqual(received, expected)) {
          return res.status(403).json({ message: "Invalid webhook signature" });
        }

        let event;
        try {
          event = JSON.parse(req.body.toString("utf8"));
        } catch {
          return res.status(400).json({ message: "Invalid webhook payload" });
        }
        if (event?.object !== "whatsapp_business_account" || !Array.isArray(event.entry)) {
          return res.status(400).json({ message: "Invalid webhook payload" });
        }

        // Acknowledge authenticated events and log counts, without message content,
        // recipient numbers, tokens or the complete provider payload.
        let messages = 0;
        let statuses = 0;
        for (const entry of event.entry) {
          if (!Array.isArray(entry?.changes)) continue;
          for (const change of entry.changes) {
            if (change?.field !== "messages") continue;
            if (Array.isArray(change.value?.messages)) messages += change.value.messages.length;
            if (Array.isArray(change.value?.statuses)) statuses += change.value.statuses.length;
          }
        }
        logger.info("WhatsApp webhook received", { messages, statuses });
        return res.sendStatus(200);
      },
      (err, req, res, next) => {
        if (err.type === "entity.too.large") {
          return res.status(413).json({ message: "Webhook payload is too large" });
        }
        if (err.status === 415) {
          return res.status(415).json({ message: "Unsupported webhook encoding" });
        }
        return next(err);
      }
    );
  }

  return { WEBHOOK_PATH, registerWhatsAppWebhookRoutes };
})();

// Product combos
const comboSupport = (() => {
  const normalizeCategory = (value) =>
    String(value || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");

  const isComboCategory = (value) =>
    ["combo", "combos", "gift-combo", "gift-combos"].includes(normalizeCategory(value));

  const isPhoneCoverCategory = (value) =>
    ["phone-cover", "phone-covers", "phone-case", "phone-cases"].includes(normalizeCategory(value));

  // Phone covers need a model selection. Combo contents are fixed when the product is saved.
  const canBundleProduct = (product) =>
    product && !isComboCategory(product.category) && !isPhoneCoverCategory(product.category);

  const getComboItems = (product) => {
    if (!isComboCategory(product.category) || !product.combo_items) return [];

    const items = typeof product.combo_items === "string"
      ? JSON.parse(product.combo_items)
      : product.combo_items;
    return Array.isArray(items) ? items : [];
  };

  const loadComboProducts = async (database, items, lock = false) => {
    if (items.length === 0) return new Map();

    const productIds = items.map((item) => item.product_id);
    const [products] = await database.query(
      `SELECT id, name, category, stock, is_active
     FROM products WHERE id IN (?) ORDER BY id${lock ? " FOR UPDATE" : ""}`,
      [productIds]
    );
    return new Map(products.map((product) => [product.id, product]));
  };

  const describeCombo = (items, productsById) => {
    let stock = Infinity;
    const contents = items.map((item) => {
      const product = productsById.get(item.product_id);
      const available = canBundleProduct(product) && Boolean(product.is_active);
      const units = available ? Math.max(0, Number(product.stock) || 0) : 0;
      stock = Math.min(stock, Math.floor(units / item.quantity));
      return { ...item, name: available ? product.name : null };
    });

    return items.length ? { stock, combo_items: contents } : {};
  };

  const validateCombo = async (database, { category, combo_items, price }, comboId) => {
    if (combo_items === undefined) return {};
    if (!isComboCategory(category) || !Array.isArray(combo_items)) {
      return { error: "Choose the Combos category and add products to the combo." };
    }
    if (!Number.isFinite(Number(price)) || Number(price) <= 0) {
      return { error: "Enter a positive price for the combo." };
    }

    const items = [];
    const includedIds = new Set();
    for (const entry of combo_items) {
      const productId = typeof entry?.product_id === "string" ? entry.product_id.trim() : "";
      if (!productId || !Number.isSafeInteger(entry.quantity) || entry.quantity < 1) {
        return { error: "Enter a whole-number quantity of at least one for each product." };
      }
      if (productId === comboId || includedIds.has(productId)) {
        return { error: "Choose each included product once and set its quantity." };
      }
      includedIds.add(productId);
      items.push({ product_id: productId, quantity: entry.quantity });
    }
    if (items.reduce((total, item) => total + item.quantity, 0) < 2) {
      return { error: "Add at least two units to the combo." };
    }

    const products = await loadComboProducts(database, items);
    if (items.some((item) => !canBundleProduct(products.get(item.product_id)))) {
      return { error: "Choose existing products that can be sold as fixed combo items." };
    }

    return { items };
  };

  return {
    describeCombo,
    getComboItems,
    isComboCategory,
    isPhoneCoverCategory,
    loadComboProducts,
    validateCombo,
  };
})();

// Storefront products
const storefrontProductSupport = (() => {
  const { describeCombo, getComboItems, loadComboProducts } = comboSupport;

  const readJson = (value, fallback) => {
    if (typeof value !== 'string') return value ?? fallback;
    try {
      return JSON.parse(value) ?? fallback;
    } catch {
      return fallback;
    }
  };

  const productImages = (p) => {
    if (!p.images) return p.image_url ? [p.image_url] : ['/placeholder.svg'];
    const images = readJson(p.images, []);
    return Array.isArray(images) ? images : [];
  };

  const serializeProduct = (p, comboItems, comboProducts, imageVariants) => {
    const images = productImages(p);
    return {
      id: p.id,
      name: p.name,
      description: p.description,
      price: Number(p.price),
      original_price: Number(p.original_price) || null,
      category: p.category,
      stock: p.stock,
      tags: readJson(p.tags || null, []),
      images,
      customization_options: readJson(p.customization_options || null, {
        canAddText: false,
        canAddImage: false,
      }),
      ...describeCombo(comboItems, comboProducts),
      ...imageVariants?.(images),
    };
  };

  function parseProductPage({ limit, offset }) {
    if (limit === undefined && offset === undefined) return null;
    const valid = (value, min, max) => typeof value === 'string' && /^\d+$/.test(value) &&
      Number(value) >= min && Number(value) <= max;
    if (!valid(limit, 1, 100) || !valid(offset ?? '0', 0, 1_000_000)) {
      throw new RangeError('Provide a limit from 1 to 100 and an offset from 0 to 1000000.');
    }
    return [Number(limit), Number(offset ?? 0)];
  }

  async function listProducts(db, page, imageVariants) {
    const [rows] = await db.query(
      `SELECT * FROM products
     WHERE is_active = 1 ORDER BY created_at DESC, id DESC${page ? ' LIMIT ? OFFSET ?' : ''}`,
      page ?? [],
    );
    const combos = rows.map(getComboItems);
    // Paginated combos can reference products outside the selected page.
    const componentIds = new Set(combos.flat().map((item) => item.product_id));
    const comboProducts = page
      ? await loadComboProducts(db, Array.from(componentIds, (product_id) => ({ product_id })))
      : new Map(rows.map((product) => [product.id, product]));

    return rows.map((p, index) => serializeProduct(p, combos[index], comboProducts, imageVariants));
  }

  async function getProduct(db, id, imageVariants) {
    const [[row]] = await db.query(
      'SELECT * FROM products WHERE id = ? AND is_active = 1',
      [id],
    );
    if (!row) return null;

    const combo = getComboItems(row);
    return serializeProduct(row, combo, await loadComboProducts(db, combo), imageVariants);
  }

  return { getProduct, listProducts, parseProductPage, productImages };
})();

// Product image variants
const imageVariantSupport = (() => {
  const fs = require('node:fs');
  const path = require('node:path');

  const manifestPath = path.join(__dirname, '.product-image-variants.json');
  const variantDirectory = path.join(__dirname, 'uploads', 'product-variants');

  function localProductImage(value) {
    if (typeof value !== 'string' || !value.trim()) return null;
    const mediaOrigin = process.env.PRODUCT_MEDIA_ORIGIN || 'http://api.thedesignhive.tech';
    try {
      const url = new URL(value, mediaOrigin);
      const localHosts = [new URL(mediaOrigin).hostname, 'localhost', '127.0.0.1', '[::1]'];
      if (!['http:', 'https:'].includes(url.protocol) || !localHosts.includes(url.hostname)) return null;
      return /^\/uploads\/([a-z0-9_-]+\.(?:jpe?g|png|webp))$/i.exec(url.pathname)?.[1] ?? null;
    } catch {
      return null;
    }
  }

  function loadPublicImageVariants() {
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') console.warn('Product image variant manifest unavailable:', error.code || error.name);
      return () => undefined;
    }

    return (images) => {
      const imageVariants = Object.fromEntries(images.flatMap((image) => {
        const file = localProductImage(image);
        const variants = file && manifest?.[file];
        return Array.isArray(variants) && variants.length > 0 ? [[image, variants]] : [];
      }));
      return Object.keys(imageVariants).length > 0 ? { image_variants: imageVariants } : undefined;
    };
  }

  return { loadPublicImageVariants, localProductImage, manifestPath, variantDirectory };
})();

// Phone-cover administration
const phoneCoverAdminSupport = (() => {
  const { Router } = require("express");
  const { v4: uuidv4 } = require("uuid");

  class CatalogRequestError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  function route(handler, failure = "Server error") {
    return async (req, res) => {
      try {
        await handler(req, res);
      } catch (error) {
        if (error instanceof CatalogRequestError) {
          return res.status(error.status).json({ message: error.message });
        }
        console.error(failure, error.code || error.name);
        res.status(500).json({ message: failure });
      }
    };
  }

  async function transaction(db, work) {
    const connection = await db.getConnection();
    try {
      await connection.beginTransaction();
      try {
        await work(connection);
        await connection.commit();
      } catch (error) {
        await connection.rollback();
        throw error;
      }
    } finally {
      connection.release();
    }
  }

  const trim = (value) => typeof value === "string" ? value.trim() : "";
  const slug = (value) => String(value || "").normalize("NFKC").trim().toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  const optionalNumber = (value) => {
    if (value === "" || value == null) return null;
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
  };

  function listedFields(body, name) {
    return {
      name,
      slug: slug(body.slug || name),
      is_active: body.is_active === false ? 0 : 1,
      sort_order: Number(body.sort_order) || 0,
    };
  }

  function brandFields(body) {
    const name = trim(body.name);
    if (!name) throw new CatalogRequestError(400, "Brand name is required");
    return {
      ...listedFields(body, name),
      description: trim(body.description) || null,
      logo_url: trim(body.logo_url) || null,
    };
  }

  function modelFields(body) {
    const name = trim(body.name);
    const brandId = trim(body.brand_id);
    if (!name || !brandId) throw new CatalogRequestError(400, "Brand and model name are required");
    return {
      ...listedFields(body, name),
      brand_id: brandId,
      image_url: trim(body.image_url) || null,
      release_year: Number(body.release_year) || null,
    };
  }

  function coverTypeFields(body) {
    const name = trim(body.name);
    const price = Number(body.price);
    if (!name || !Number.isFinite(price)) {
      throw new CatalogRequestError(400, "Name and a valid price are required");
    }
    return {
      ...listedFields(body, name),
      price,
      description: body.description || null,
      image_url: trim(body.image_url) || null,
    };
  }

  function productFields(body) {
    const name = String(body.name || "").trim();
    const price = Number(body.price);
    if (!name || !Number.isFinite(price) || price < 0) {
      throw new CatalogRequestError(400, "Name and a valid price are required");
    }
    return {
      name,
      price,
      description: body.description || null,
      original_price: body.original_price || null,
      category: "phone-cover",
      images: JSON.stringify(Array.isArray(body.images) ? body.images : []),
      stock: Math.max(0, Math.floor(Number(body.stock) || 0)),
      tags: JSON.stringify(Array.isArray(body.tags) ? body.tags : []),
      is_active: body.is_active === false ? 0 : 1,
      customization_options: JSON.stringify({ canAddImage: true, ...body.customization_options }),
    };
  }

  function catalogFields(body) {
    return {
      cover_type_id: body.cover_type_id || null,
      preview_image_url: body.preview_image_url || null,
      requires_image: body.requires_image === false ? 0 : 1,
      is_featured: body.is_featured === true ? 1 : 0,
      sort_order: Number(body.sort_order) || 0,
      customizer_config: JSON.stringify(body.customizer_config || {}),
    };
  }

  async function replaceProductModels(connection, productId, models) {
    const rows = [];
    const seen = new Set();
    for (const candidate of Array.isArray(models) ? models : []) {
      const source = typeof candidate === "string" ? { model_id: candidate } : candidate || {};
      const modelId = String(source.model_id || source.id || "").trim();
      if (!modelId || seen.has(modelId)) continue;
      seen.add(modelId);
      const stock = optionalNumber(source.stock_override);
      rows.push([
        uuidv4(), productId, modelId, String(source.sku || "").trim() || null,
        optionalNumber(source.price_override),
        stock === null ? null : Math.max(0, Math.floor(stock)),
        source.is_active === false ? 0 : 1,
      ]);
    }

    await connection.query("DELETE FROM phone_cover_product_models WHERE product_id = ?", [productId]);
    if (rows.length) {
      await connection.query(
        `INSERT INTO phone_cover_product_models
       (id, product_id, model_id, sku, price_override, stock_override, is_active) VALUES ?`,
        [rows],
      );
    }
  }

  function createPhoneCoverAdminRouter({ db, readProducts, readSettings, defaultSettings }) {
    const router = Router();

    const read = (sql, params = () => []) => route(async (req, res) => {
      const [rows] = await db.query(sql, params(req));
      res.json(rows);
    });

    const save = (table, fields, label, created = (row) => row) => route(async (req, res) => {
      const values = fields(req.body || {});
      const { id } = req.params;
      if (id) {
        const [result] = await db.query(`UPDATE ${table} SET ? WHERE id = ?`, [values, id]);
        if (!result.affectedRows) throw new CatalogRequestError(404, `${label} not found`);
        return res.json({ success: true });
      }

      const row = { id: uuidv4(), ...values };
      await db.query(`INSERT INTO ${table} SET ?`, [row]);
      res.json(created(row));
    });

    const remove = (...statements) => route(async (req, res) => {
      await transaction(db, async (connection) => {
        for (const sql of statements) await connection.query(sql, [req.params.id]);
      });
      res.json({ success: true });
    });

    const saveBrand = save("phone_brands", brandFields, "Brand");
    router.get("/brands", read("SELECT * FROM phone_brands ORDER BY name"));
    router.post("/brands", saveBrand);
    router.put("/brands/:id", saveBrand);
    router.delete("/brands/:id", remove(
      "DELETE FROM model_cover_types WHERE model_id IN (SELECT id FROM phone_models WHERE brand_id = ?)",
      "DELETE FROM phone_models WHERE brand_id = ?",
      "DELETE FROM phone_brands WHERE id = ?",
    ));

    const saveModel = save("phone_models", modelFields, "Model", ({ id, brand_id, name }) => ({ id, brand_id, name }));
    router.get("/models", read(`
    SELECT m.*, b.name AS brand_name FROM phone_models m
    LEFT JOIN phone_brands b ON b.id = m.brand_id ORDER BY b.name, m.name
  `));
    router.post("/models", saveModel);
    router.put("/models/:id", saveModel);
    router.delete("/models/:id", remove(
      "DELETE FROM model_cover_types WHERE model_id = ?",
      "DELETE FROM phone_models WHERE id = ?",
    ));

    const saveCoverType = save(
      "cover_types", coverTypeFields, "Cover type", ({ id, name, description, price }) => ({ id, name, description, price }),
    );
    router.get("/cover-types", read("SELECT * FROM cover_types ORDER BY name"));
    router.post("/cover-types", saveCoverType);
    router.put("/cover-types/:id", saveCoverType);
    router.delete("/cover-types/:id", remove(
      "DELETE FROM model_cover_types WHERE cover_type_id = ?",
      "DELETE FROM cover_types WHERE id = ?",
    ));

    router.get("/models/:modelId/cover-types", route(async (req, res) => {
      const [rows] = await db.query(
        "SELECT cover_type_id FROM model_cover_types WHERE model_id = ?", [req.params.modelId],
      );
      res.json(rows.map(({ cover_type_id }) => cover_type_id));
    }));

    router.put("/models/:modelId/cover-types", route(async (req, res) => {
      const { modelId } = req.params;
      const { coverTypeIds } = req.body || {};
      const rows = Array.isArray(coverTypeIds)
        ? coverTypeIds.map((coverTypeId) => [uuidv4(), modelId, coverTypeId])
        : [];
      await transaction(db, async (connection) => {
        await connection.query("DELETE FROM model_cover_types WHERE model_id = ?", [modelId]);
        if (rows.length) {
          await connection.query("INSERT INTO model_cover_types (id, model_id, cover_type_id) VALUES ?", [rows]);
        }
      });
      res.json({ success: true });
    }));

    router.get("/products", route(async (_req, res) => {
      res.json(await readProducts());
    }, "Failed to load phone-cover products"));

    const saveProduct = async (req, res) => {
      const body = req.body || {};
      const product = productFields(body);
      const catalog = catalogFields(body);
      const creating = !req.params.productId;
      const productId = req.params.productId || uuidv4();

      await transaction(db, async (connection) => {
        if (creating) {
          await connection.query("INSERT INTO products SET ?", [{ id: productId, ...product }]);
        } else {
          const [result] = await connection.query(
            "UPDATE products SET ? WHERE id = ?", [{ ...product, combo_items: null }, productId],
          );
          if (!result.affectedRows) throw new CatalogRequestError(404, "Product not found");
        }
        await connection.query(
          "INSERT INTO phone_cover_products SET ? ON DUPLICATE KEY UPDATE ?",
          [{ product_id: productId, ...catalog }, catalog],
        );
        await replaceProductModels(connection, productId, body.models || body.model_ids);
      });

      if (creating) return res.status(201).json({ id: productId, message: "Phone-cover product created" });
      res.json({ success: true });
    };

    router.post("/products", route(saveProduct, "Failed to create phone-cover product"));
    router.put("/products/:productId", route(saveProduct, "Failed to update phone-cover product"));
    router.delete("/products/:productId", route(async (req, res) => {
      const { productId } = req.params;
      await transaction(db, async (connection) => {
        const [result] = await connection.query("UPDATE products SET is_active = 0 WHERE id = ?", [productId]);
        if (!result.affectedRows) throw new CatalogRequestError(404, "Product not found");
        await connection.query("UPDATE phone_cover_product_models SET is_active = 0 WHERE product_id = ?", [productId]);
      });
      res.json({ success: true, message: "Product archived" });
    }, "Failed to archive phone-cover product"));

    router.get("/products/:productId/models", route(async (req, res) => {
      const [rows] = await db.query(
        `SELECT model_id, sku, price_override, stock_override, is_active
       FROM phone_cover_product_models WHERE product_id = ? ORDER BY created_at`,
        [req.params.productId],
      );
      res.json(rows);
    }, "Failed to load product compatibility"));

    router.put("/products/:productId/models", route(async (req, res) => {
      const body = req.body || {};
      await transaction(db, (connection) =>
        replaceProductModels(connection, req.params.productId, body.models || body.model_ids));
      res.json({ success: true });
    }, "Failed to update product compatibility"));

    router.get("/settings", route(async (_req, res) => {
      res.json(await readSettings());
    }, "Failed to load phone-cover settings"));

    router.put("/settings", route(async (req, res) => {
      const settings = { ...defaultSettings, ...req.body };
      const size = (field) => Math.max(1, Math.floor(Number(settings[field]) || defaultSettings[field]));
      const values = {
        hero_badge: String(settings.hero_badge || "").trim(),
        hero_title: String(settings.hero_title || "").trim(),
        hero_description: String(settings.hero_description || "").trim(),
        instructions_title: String(settings.instructions_title || "").trim(),
        instructions_text: String(settings.instructions_text || "").trim(),
        max_upload_mb: size("max_upload_mb"),
        min_image_width: size("min_image_width"),
        min_image_height: size("min_image_height"),
        is_enabled: settings.is_enabled === false ? 0 : 1,
      };
      await db.query("INSERT INTO phone_cover_page_settings SET ? ON DUPLICATE KEY UPDATE ?", [{ id: 1, ...values }, values]);
      res.json({ success: true });
    }, "Failed to update phone-cover settings"));

    return router;
  }

  return { createPhoneCoverAdminRouter };
})();

// Order invoices
const invoiceSupport = (() => {
  const COMPANY = {
    name: "The Design Hive Pvt. Ltd.",
    address: "Vinod General Store, Sanjay Gandhi Transport Nagar",
    gst: "07ETIPK3926C1ZR",
    email: "support@thedesignhive.in",
  };

  const currency = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 0,
    maximumFractionDigits: 2,
  });
  const issueDate = new Intl.DateTimeFormat("en-IN", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "Asia/Kolkata",
  });
  const htmlEntities = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => htmlEntities[character]);
  const money = (amount) => currency.format(amount);

  function asRecord(value) {
    try {
      const record = typeof value === "string" ? JSON.parse(value) : value;
      return record && typeof record === "object" && !Array.isArray(record) ? record : {};
    } catch {
      return {};
    }
  }

  function amount(value, fallback = 0) {
    if (value == null || value === "") return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
  }

  function paymentDetails(order) {
    const paid = order.payment_status === "paid";
    switch (order.payment_method) {
      case "online":
        return { title: "Online Payment", note: paid ? "Paid via Razorpay" : "Payment pending" };
      case "partial":
        return { title: "Part Online, Part on Delivery", note: paid ? "Payment complete" : "Balance payable on delivery" };
      default:
        return { title: "Cash on Delivery", note: paid ? "Payment complete" : "Payable on delivery" };
    }
  }

  function itemRow(item) {
    const customization = asRecord(item.customization);
    const model = [customization.brand, customization.model].filter(Boolean).join(" ");
    const description = [model, customization.coverType].filter(Boolean).join(" · ");
    const quantity = amount(item.quantity);
    const price = amount(item.price);

    return `<tr>
    <td>
      <div class="item-name">${escapeHtml(item.product_name || "Custom Product")}</div>
      ${description ? `<div class="item-note">${escapeHtml(description)}</div>` : ""}
      ${customization.text ? `<div class="item-note">Custom text · ${escapeHtml(customization.text)}</div>` : ""}
    </td>
    <td class="qty">${quantity}</td>
    <td class="money">${money(price)}</td>
    <td class="money item-amount">${money(price * quantity)}</td>
  </tr>`;
  }

  function summaryRow(label, value, className = "") {
    return `<div class="summary-row ${className}"><dt>${label}</dt><dd>${money(value)}</dd></div>`;
  }

  function formatOrderReference(order) {
    const shortId = String(order.id ?? "").slice(0, 8);
    const created = order.created_at ? new Date(order.created_at) : null;
    if (!created || !Number.isFinite(created.getTime())) return "ORD-" + shortId;
    return "ORD-" + created.toISOString().slice(0, 10).replace(/-/g, "") + "-" + shortId;
  }

  function renderOrderInvoice(order, items) {
    const number = escapeHtml(String(order.id ?? "").slice(0, 8).toUpperCase());
    const orderReference = escapeHtml(formatOrderReference(order));
    const date = order.created_at ? new Date(order.created_at) : null;
    const issued = date && Number.isFinite(date.getTime()) ? issueDate.format(date) : "—";
    const address = asRecord(order.address);
    const lines = [
      address.address_line1,
      address.address_line2,
      [address.city, address.state].filter(Boolean).join(", "),
      address.pincode,
      address.phone,
    ].filter(Boolean);
    const payment = paymentDetails(order);
    const showPaymentId = ["online", "partial"].includes(order.payment_method) && order.payment_id;
    const itemSubtotal = items.reduce((sum, item) => sum + amount(item.price) * amount(item.quantity), 0);
    const subtotal = amount(order.subtotal, itemSubtotal);
    const shipping = amount(order.shipping_charge, 50);
    const tax = amount(order.tax);
    const discount = amount(order.discount);
    const total = amount(order.final_amount, subtotal + shipping + tax - discount);
    const pattern = "<span></span>".repeat(24);

    return `<!doctype html>
<html lang="en-IN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Invoice #${number} · The Design Hive</title>
  <style>
    :root {
      --navy: #111a36;
      --text: #131c32;
      --muted: #4b5870;
      --rule: #e2e7ef;
      --table-head: #eff2f6;
      --accent: #2b4cdd;
      --gutter: clamp(1.1rem, 6.7vw, 3.35rem);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 1rem;
      color: var(--text);
      background: #e8ecf2;
      font: 0.95rem/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
    }
    h1, h2, p, dl, dt, dd { margin: 0; }
    .invoice {
      max-width: 210mm;
      min-height: 265mm;
      margin: 0 auto;
      overflow: hidden;
      background: #fff;
      border: 1px solid #d4dce8;
      border-bottom: 0.55rem solid var(--navy);
      box-shadow: 0 18px 48px #18214320;
    }
    .masthead {
      position: relative;
      isolation: isolate;
      display: flex;
      min-height: 9rem;
      gap: 1rem;
      align-items: center;
      justify-content: space-between;
      overflow: hidden;
      padding: 1.75rem var(--gutter);
      background: var(--navy);
      color: #fff;
    }
    .honeycomb {
      position: absolute;
      z-index: -1;
      top: -0.5rem;
      right: -1.2rem;
      display: grid;
      grid-template-columns: repeat(8, 3rem);
      grid-auto-rows: 2.6rem;
      opacity: 0.48;
      mask-image: linear-gradient(90deg, transparent, #000 28%);
    }
    .honeycomb span, .honeycomb span::after {
      clip-path: polygon(50% 0, 100% 25%, 100% 75%, 50% 100%, 0 75%, 0 25%);
    }
    .honeycomb span {
      position: relative;
      width: 3rem;
      height: 3.45rem;
      background: #2b385d;
    }
    .honeycomb span::after { content: ""; position: absolute; inset: 1px; background: var(--navy); }
    .honeycomb span:nth-child(n+9):nth-child(-n+16) { transform: translateX(50%); }
    .business { display: flex; min-width: 0; align-items: center; gap: 0.95rem; }
    .monogram {
      display: grid;
      flex: 0 0 auto;
      width: 3.2rem;
      height: 3.2rem;
      place-items: center;
      border-radius: 0.8rem;
      background: #fff;
      color: var(--navy);
      font: 700 1.3rem/1 Georgia, "Times New Roman", serif;
    }
    .business-name { font-size: 1rem; font-weight: 750; }
    .business-detail { color: #d9e4fb; font-size: 0.74rem; overflow-wrap: anywhere; }
    .invoice-id { flex: 0 0 auto; text-align: right; }
    .invoice-id h1 { font: 700 clamp(1.9rem, 5vw, 2.75rem)/1.05 Georgia, "Times New Roman", serif; }
    .invoice-id p { margin-top: 0.2rem; font-size: 0.73rem; letter-spacing: 0.08em; color: #cad9f7; }
    .content { padding: 2.1rem var(--gutter) 3.1rem; }
    .metadata {
      display: grid;
      grid-template-columns: minmax(0, 1.12fr) minmax(0, 0.87fr) minmax(0, 0.85fr);
      gap: 1rem clamp(0.85rem, 3.3vw, 2.4rem);
      margin-bottom: 2.65rem;
    }
    .caption, th {
      color: var(--muted);
      font-size: 0.66rem;
      font-weight: 750;
      letter-spacing: 0.13em;
      text-transform: uppercase;
    }
    .meta-value { display: block; margin-block: 0.22rem 0.25rem; font-weight: 700; overflow-wrap: anywhere; }
    .meta-note { color: var(--muted); font-size: 0.8rem; overflow-wrap: anywhere; }
    .status-label { display: block; margin-top: 0.65rem; }
    .status {
      display: inline-block;
      margin-top: 0.18rem;
      padding: 0.19rem 0.65rem;
      border-radius: 999px;
      background: #fff0c9;
      color: #554012;
      font-size: 0.65rem;
      font-weight: 750;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      overflow-wrap: anywhere;
    }
    table { width: 100%; border-spacing: 0; table-layout: fixed; }
    col.description { width: 55%; }
    col.quantity { width: 12%; }
    col.cost { width: 16.5%; }
    th, td { padding: 0.78rem 0.9rem; vertical-align: middle; }
    th { background: var(--table-head); text-align: left; }
    th:first-child { border-radius: 0.55rem 0 0 0.55rem; }
    th:last-child { border-radius: 0 0.55rem 0.55rem 0; }
    td { border-bottom: 1px solid var(--rule); overflow-wrap: anywhere; font-size: 0.86rem; }
    .qty { text-align: center; }
    .money, dd { text-align: right; font-variant-numeric: tabular-nums; }
    .item-name, .item-amount { font-weight: 700; }
    .item-note { margin-top: 0.13rem; color: var(--muted); font-size: 0.77rem; }
    .closing {
      display: grid;
      grid-template-columns: minmax(0, 1.04fr) minmax(0, 1fr);
      align-items: start;
      gap: 1.75rem;
      margin-top: 2.3rem;
    }
    .thanks::before {
      display: block;
      width: 2.65rem;
      height: 0.2rem;
      margin: 0.43rem 0 0.9rem;
      border-radius: 999px;
      background: var(--accent);
      content: "";
    }
    .thanks h2 { font: 700 clamp(1.65rem, 5vw, 2.35rem)/1.07 Georgia, "Times New Roman", serif; }
    .thanks a { display: inline-block; margin-top: 0.65rem; color: var(--muted); font-size: 0.78rem; overflow-wrap: anywhere; }
    .summary-row {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr) auto;
      align-items: baseline;
      gap: 0.55rem;
      margin-bottom: 0.48rem;
      font-size: 0.82rem;
    }
    .summary-row::before { grid-column: 2; grid-row: 1; border-bottom: 1px dashed #d4ddeb; content: ""; }
    .summary-row dt { grid-column: 1; grid-row: 1; color: var(--muted); }
    .summary-row dd { grid-column: 3; grid-row: 1; font-weight: 650; }
    .summary-discount dd { color: #087842; }
    .total {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.7rem;
      margin-top: 0.9rem;
      padding: 0.95rem 1.25rem;
      border: 1px solid var(--navy);
      border-radius: 1rem;
    }
    .total-copy span { display: block; }
    .total-value {
      font: 700 clamp(1.8rem, 4.4vw, 3.1rem)/1 Georgia, "Times New Roman", serif;
      text-align: right;
      overflow-wrap: anywhere;
      font-variant-numeric: tabular-nums;
    }
    @media screen and (max-width: 560px) {
      body { padding: 0.4rem; }
      .invoice { min-height: 100svh; }
      .masthead { min-height: auto; gap: 0.6rem; padding-block: 1.3rem; }
      .business { gap: 0.55rem; }
      .monogram { width: 2rem; height: 2rem; border-radius: 0.55rem; font-size: 0.86rem; }
      .business-name { font-size: 0.8rem; }
      .business-detail { font-size: 0.64rem; }
      .invoice-id h1 { font-size: 1.6rem; }
      .invoice-id p { font-size: 0.58rem; }
      .metadata { grid-template-columns: repeat(2, minmax(0, 1fr)); margin-bottom: 1.7rem; }
      .metadata > section:first-child { grid-column: 1 / -1; }
      col.description { width: 43%; }
      col.quantity { width: 11%; }
      col.cost { width: 23%; }
      th, td { padding: 0.62rem 0.35rem; }
      th { font-size: 0.57rem; letter-spacing: 0.07em; }
      td { font-size: 0.75rem; }
      .item-note { font-size: 0.68rem; }
      .closing { grid-template-columns: minmax(0, 1fr); gap: 1.15rem; margin-top: 1.4rem; }
      .totals { order: -1; }
    }
    @page { size: A4; margin: 0; }
    @media print {
      body { padding: 0; background: #fff; }
      .invoice { min-height: 0; max-width: none; overflow: visible; border: 0; box-shadow: none; }
      .invoice { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .masthead, .metadata, tr, .closing { break-inside: avoid; }
      thead { display: table-header-group; }
    }
  </style>
</head>
<body>
  <article class="invoice" aria-labelledby="invoice-title">
    <header class="masthead">
      <div class="honeycomb" aria-hidden="true">${pattern}</div>
      <div class="business">
        <span class="monogram" aria-hidden="true">DH</span>
        <div>
          <p class="business-name">${escapeHtml(COMPANY.name)}</p>
          <p class="business-detail">${escapeHtml(COMPANY.address)}</p>
          <p class="business-detail">GSTIN ${escapeHtml(COMPANY.gst)}</p>
        </div>
      </div>
      <div class="invoice-id">
        <h1 id="invoice-title">Invoice</h1>
        <p>No. ${number}</p>
      </div>
    </header>
    <main class="content">
      <div class="metadata">
        <section aria-labelledby="billed-to">
          <h2 class="caption" id="billed-to">Billed to</h2>
          <strong class="meta-value">${escapeHtml(address.full_name || "Customer")}</strong>
          ${lines.map((line) => `<p class="meta-note">${escapeHtml(line)}</p>`).join("")}
        </section>
        <section aria-labelledby="issued">
          <h2 class="caption" id="issued">Issued</h2>
          <p class="meta-value">${issued}</p>
          <p class="meta-note">Order #${orderReference}</p>
          <span class="caption status-label">Status</span>
          <p class="status">${escapeHtml(order.status || "pending")}</p>
        </section>
        <section aria-labelledby="payment">
          <h2 class="caption" id="payment">Payment</h2>
          <p class="meta-value">${payment.title}</p>
          <p class="meta-note">${payment.note}</p>
          ${showPaymentId ? `<p class="meta-note">Payment ID · ${escapeHtml(order.payment_id)}</p>` : ""}
        </section>
      </div>
      <table aria-label="Invoice items">
        <colgroup><col class="description"><col class="quantity"><col class="cost"><col class="cost"></colgroup>
        <thead><tr>
          <th scope="col">Description</th>
          <th scope="col" class="qty">Qty</th>
          <th scope="col" class="money">Price</th>
          <th scope="col" class="money">Amount</th>
        </tr></thead>
        <tbody>${items.map(itemRow).join("") || '<tr><td colspan="4">No items listed</td></tr>'}</tbody>
      </table>
      <div class="closing">
        <div class="thanks">
          <h2>Thank you<br>for your order.</h2>
          <a href="mailto:${escapeHtml(COMPANY.email)}">${escapeHtml(COMPANY.email)}</a>
        </div>
        <section class="totals" aria-label="Invoice totals">
          <dl>
            ${summaryRow("Subtotal", subtotal)}
            ${summaryRow("Shipping", shipping)}
            ${summaryRow("Tax", tax)}
            ${discount > 0 ? summaryRow("Discount", -discount, "summary-discount") : ""}
          </dl>
          <div class="total">
            <div class="total-copy"><span class="caption">Total</span><span class="meta-note">${payment.title}</span></div>
            <strong class="total-value">${money(total)}</strong>
          </div>
        </section>
      </div>
    </main>
  </article>
</body>
</html>`;
  }

  return { formatOrderReference, renderOrderInvoice };
})();

function configureApiRateLimits(app, env = process.env) {
  if (env.API_TRUST_LOOPBACK_PROXY === "true") {
    app.set("trust proxy", "loopback");
  }

  if (env.API_RATE_LIMITS_ENABLED !== "true") return;

  const { rateLimit } = require("express-rate-limit");
  const minuteMs = 60_000;
  const common = { standardHeaders: "draft-7", legacyHeaders: false };

  app.post(["/api/auth/login", "/api/admin/login"], rateLimit({
    ...common,
    windowMs: 15 * minuteMs,
    limit: 20,
    skipSuccessfulRequests: true,
    message: { message: "Too many sign-in attempts. Please try again later." },
  }));

  app.post("/api/auth/google", rateLimit({
    ...common,
    windowMs: 15 * minuteMs,
    limit: 60,
    message: { message: "Too many Google sign-in requests. Please try again later." },
  }));

  app.post("/api/auth/register", rateLimit({
    ...common,
    windowMs: 15 * minuteMs,
    limit: 20,
    message: { message: "Too many registration requests. Please try again later." },
  }));

  app.post("/api/upload", rateLimit({
    ...common,
    windowMs: 10 * minuteMs,
    limit: 60,
    message: { message: "Too many photo uploads. Please try again later." },
  }));
}

function registerPhotoUpload(app, { route, authorize = [], directory, stagingDirectory, publish }) {
  const fs = require("node:fs/promises");
  const path = require("node:path");
  const { randomUUID } = require("node:crypto");
  const multer = require("multer");
  const maxPhotoBytes = 10 * 1024 * 1024;
  const maxPixels = 50_000_000;
  const extensions = new Map([
    ["jpeg", ".jpg"], ["png", ".png"], ["webp", ".webp"], ["gif", ".gif"], ["avif", ".avif"],
  ]);
  const storage = multer.diskStorage({
    destination(_req, _file, done) {
      fs.mkdir(stagingDirectory, { recursive: true, mode: 0o700 })
        .then(() => done(null, stagingDirectory), done);
    },
  });
  const parsePhoto = multer({
    storage,
    limits: { fileSize: maxPhotoBytes + 1, files: 1, fields: 0 },
  }).single("image");

  async function discard(file) {
    await fs.rm(file, { force: true }).catch(() => console.error("Photo staging cleanup failed"));
  }

  app.post(route, ...authorize, (req, res, next) => {
    parsePhoto(req, res, (err) => {
      if (!err) return next();
      if (err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({ message: "Photo must be 10 MB or smaller" });
      }
      if (!err.code || err instanceof multer.MulterError) {
        return res.status(400).json({ message: "Upload one photo in the image field" });
      }
      return res.status(500).json({ message: "Photo upload failed" });
    });
  }, async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ message: "Upload one photo in the image field" });
    }
    if (req.file.size > maxPhotoBytes) {
      await discard(req.file.path);
      return res.status(413).json({ message: "Photo must be 10 MB or smaller" });
    }

    let extension;
    try {
      // The staged file can be held open by libvips on Windows until its cache releases it.
      const photo = require("sharp")(await fs.readFile(req.file.path), { limitInputPixels: maxPixels });
      const { format, compression, width, height } = await photo.metadata();
      const type = format === "heif" && compression === "av1" ? "avif" : format;
      if (width > 0 && height > 0 && width * height <= maxPixels) {
        extension = extensions.get(type);
      }
    } catch {
      // Invalid photo containers are rejected before publishing.
    }
    if (!extension) {
      await discard(req.file.path);
      return res.status(415).json({ message: "Upload a valid JPEG, PNG, WebP, GIF or AVIF photo" });
    }

    const filename = randomUUID() + extension;
    const published = path.join(directory, filename);
    let moved = false;
    try {
      await fs.mkdir(directory, { recursive: true });
      await fs.rename(req.file.path, published);
      moved = true;
      return res.json({ imageUrl: await publish(filename) });
    } catch {
      await discard(moved ? published : req.file.path);
      return res.status(500).json({ message: "Photo upload failed" });
    }
  });
}

class CheckoutInputError extends Error {}
class CouponInputError extends Error {}

const couponSettingsColumns = `id, code, description, discount_type, discount_value,
  min_order_amount, max_discount, usage_limit, used_count, is_active, show_on_checkout, created_at,
  DATE_FORMAT(valid_from, '%Y-%m-%d') AS valid_from,
  DATE_FORMAT(valid_until, '%Y-%m-%d') AS valid_until`;

function normalizeCouponCode(code) {
  return typeof code === "string" ? code.trim().toUpperCase() : "";
}

function readCouponNumber(value, label) {
  if (value == null || value === "") return 0;
  const number = typeof value === "number" || (typeof value === "string" && value.trim()) ? Number(value) : NaN;
  if (!Number.isFinite(number) || number < 0) throw new CouponInputError(`${label} must be a non-negative number`);
  return number;
}

function readCouponAmount(value, label) {
  const amount = readCouponNumber(value, label);
  if (Number(amount.toFixed(2)) !== amount) throw new CouponInputError(`${label} can have at most two decimal places`);
  return amount;
}

function readCouponDate(value, label) {
  if (value == null || value === "") return null;
  if (typeof value === "string" && /^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) {
    const date = new Date(`${value}T00:00:00Z`);
    if (!Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value) return value;
  }
  throw new CouponInputError(`${label} must be a valid date`);
}

function readCouponFlag(value, label) {
  if (![true, false, 1, 0, "1", "0"].includes(value)) throw new CouponInputError(`Invalid ${label}`);
  return Number(value);
}

function readCouponSettings(body, current) {
  const input = { is_active: 1, show_on_checkout: 0, ...current, ...body };
  const code = normalizeCouponCode(input.code);
  if (!code) throw new CouponInputError("Coupon code is required");
  if (input.description != null && typeof input.description !== "string") {
    throw new CouponInputError("Description must be text");
  }

  const type = input.discount_type;
  if (!["percentage", "fixed", "free_shipping"].includes(type)) throw new CouponInputError("Choose a valid discount type");
  const freeShipping = type === "free_shipping";
  const value = freeShipping ? 0 : readCouponAmount(input.discount_value, "Discount value");
  if (!freeShipping && value === 0) throw new CouponInputError("Discount value must be greater than zero");
  if (type === "percentage" && value > 100) throw new CouponInputError("Percentage discount cannot exceed 100%");

  const usageLimit = readCouponNumber(input.usage_limit, "Redemption limit");
  if (!Number.isInteger(usageLimit) || usageLimit > 2147483647) {
    throw new CouponInputError("Redemption limit must be a whole number up to 2,147,483,647");
  }

  const starts = readCouponDate(input.valid_from, "Start date");
  const ends = readCouponDate(input.valid_until, "End date");
  if (starts && ends && starts > ends) throw new CouponInputError("End date must be on or after the start date");
  return {
    code,
    description: input.description?.trim() || null,
    discount_type: type,
    discount_value: value,
    min_order_amount: readCouponAmount(input.min_order_amount, "Minimum order amount") || null,
    max_discount: freeShipping ? null : readCouponAmount(input.max_discount, "Maximum discount") || null,
    usage_limit: usageLimit || null,
    valid_from: starts,
    valid_until: ends,
    is_active: readCouponFlag(input.is_active, "coupon status"),
    show_on_checkout: readCouponFlag(input.show_on_checkout, "checkout suggestion setting"),
  };
}

// Coupon dates are inclusive calendar days in India, regardless of the database server's timezone.
const couponToday = "DATE(UTC_TIMESTAMP() + INTERVAL 330 MINUTE)";
const couponActive = `is_active = 1
  AND (valid_from IS NULL OR DATE(valid_from) <= ${couponToday})
  AND (valid_until IS NULL OR valid_until >= ${couponToday})`;
const couponHasRedemptions = "(usage_limit IS NULL OR usage_limit = 0 OR COALESCE(used_count, 0) < usage_limit)";

async function findAvailableCoupon(connection, code) {
  const [[coupon]] = await connection.query(
    `SELECT * FROM coupons WHERE UPPER(code) = ? AND ${couponActive} LIMIT 1`, [code]
  );
  return coupon;
}

function couponRestriction(coupon, subtotal) {
  const limit = Number(coupon.usage_limit);
  if (limit > 0 && Number(coupon.used_count) >= limit) return `Coupon ${coupon.code} has reached its redemption limit`;
  const minimum = Number(coupon.min_order_amount);
  if (subtotal !== undefined && subtotal < minimum) return `Coupon ${coupon.code} requires a minimum order of ₹${minimum}`;
  return null;
}

function createApp({ env = process.env, db, razorpay, lookupPayment, googleHttp, orderNotifications, otpHttp, uploadDirectory = "uploads" }) {
  const express = require("express");
  const cors = require("cors");
  const bcrypt = require("bcryptjs");
  const jwt = require("jsonwebtoken");
  const crypto = require("crypto");
  const { normalizePhone, registerOtpRoutes } = otpSupport;
  const { registerWhatsAppWebhookRoutes } = webhookSupport;
  const { getProduct, listProducts, parseProductPage } = storefrontProductSupport;
  const { loadPublicImageVariants } = imageVariantSupport;
  const { createPhoneCoverAdminRouter } = phoneCoverAdminSupport;
  const { formatOrderReference, renderOrderInvoice } = invoiceSupport;
  const {
    describeCombo,
    getComboItems,
    isComboCategory,
    isPhoneCoverCategory,
    loadComboProducts,
    validateCombo,
  } = comboSupport;


  const app = express();
  app.use(cors());
  registerWhatsAppWebhookRoutes(app, { env });
  app.post("/api/payments/razorpay/webhook",
    express.raw({ type: "application/json", limit: "256kb", inflate: false }), receivePaymentEvent);
  configureApiRateLimits(app, env);
  app.use(express.json({ limit: "25mb" }));
  app.use(express.urlencoded({ limit: "25mb", extended: true }));

  const path = require("path");
  const { v4: uuidv4 } = require("uuid");
  const catalogDirectory = path.resolve(uploadDirectory, "catalog");
  const privatePhotoDirectory = path.resolve(env.CUSTOMER_PHOTO_DIR || path.resolve(uploadDirectory, "..", ".customer-photos"));
  const apiOrigin = new URL(env.PUBLIC_API_ORIGIN || "http://api.thedesignhive.tech/").origin;
  const publicDirectory = path.resolve(uploadDirectory);
  const isWithin = (root, candidate) => {
    const relative = path.relative(root, candidate);
    return relative === "" || (!path.isAbsolute(relative) && relative.split(path.sep)[0] !== "..");
  };
  if (isWithin(publicDirectory, privatePhotoDirectory) || isWithin(privatePhotoDirectory, publicDirectory)) {
    throw new Error("CUSTOMER_PHOTO_DIR and public uploads must be separate");
  }

  app.use("/uploads/product-variants", express.static(path.join(uploadDirectory, "product-variants"), {
    immutable: true,
    maxAge: "1y",
  }));
  app.use("/uploads", express.static(catalogDirectory));
  const publicImageVariants = loadPublicImageVariants();

  /* -------------------- AUTH MIDDLEWARE -------------------- */
  const configuredJwtDuration = env.JWT_EXPIRES_IN?.trim() || "7d";
  const customerJwtDuration = /^\d+$/.test(configuredJwtDuration) ? Number(configuredJwtDuration) : configuredJwtDuration;
  const tokenDuration = (role) => role === "admin" ? "8h" : customerJwtDuration;
  const issueSession = (user) => jwt.sign(
    { id: user.id, role: user.role, tv: Number(user.token_version ?? 0) },
    env.JWT_SECRET, { algorithm: "HS256", expiresIn: tokenDuration(user.role) }
  );
  const bearer = (req) => req.get("Authorization")?.match(/^Bearer ([^\s]+)$/i)?.[1];

  async function authenticateSession(token) {
    if (!token) return null;
    let decoded;
    try {
      decoded = jwt.verify(token, env.JWT_SECRET, { algorithms: ["HS256"] });
      if (typeof decoded?.id !== "string" || typeof decoded.role !== "string") return null;
      if (decoded.tv === undefined) {
        jwt.verify(token, env.JWT_SECRET, { algorithms: ["HS256"], maxAge: tokenDuration(decoded.role) });
      } else if (!Number.isSafeInteger(decoded.tv) || decoded.tv < 0 || !Number.isSafeInteger(decoded.exp)) {
        return null;
      }
    } catch {
      return null;
    }
    const [[current]] = await db.query(
      "SELECT id, role, token_version, disabled_at FROM users WHERE id=?", [decoded.id]
    );
    if (!current || current.disabled_at || current.role !== decoded.role ||
        Number(current.token_version) !== (decoded.tv ?? 0)) return null;
    return { id: current.id, role: current.role };
  }

  const auth = async (req, res, next) => {
    const token = bearer(req);
    if (!token) return res.status(401).json({ message: "Unauthorized" });
    try {
      req.user = await authenticateSession(token);
    } catch {
      return res.status(503).json({ message: "Authentication temporarily unavailable" });
    }
    if (!req.user) return res.status(401).json({ message: "Invalid token" });
    next();
  };

  const adminAuth = [auth, (req, res, next) => {
    if (req.user.role !== "admin") {
      return res.status(403).json({ message: "Forbidden" });
    }
    next();
  }];

  const photoPath = /^\/api\/customer-photos\/([a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.(?:jpg|png|webp|gif|avif))$/;
  const photoUrl = (filename) => apiOrigin + "/api/customer-photos/" + filename;
  const photoSecret = env.CUSTOMER_PHOTO_SIGNING_SECRET;
  const photoSignature = (filename, expires) =>
    crypto.createHmac("sha256", photoSecret).update("customer-photo:" + filename + ":" + expires).digest();
  const validPhotoPreview = (filename, expires, signature) => photoSecret &&
    typeof expires === "string" && /^\d{1,12}$/.test(expires) && Number(expires) > Math.floor(Date.now() / 1000) &&
    typeof signature === "string" && /^[a-f0-9]{64}$/.test(signature) &&
    crypto.timingSafeEqual(photoSignature(filename, expires), Buffer.from(signature, "hex"));

  app.get("/api/customer-photos/:filename", async (req, res) => {
    res.set({ "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" });
    const filename = req.params.filename;
    if (!photoPath.test("/api/customer-photos/" + filename)) return res.sendStatus(404);
    try {
      const [[photo]] = await db.query(
        `SELECT p.order_id, o.user_id FROM customer_photos p
         LEFT JOIN orders o ON o.id = p.order_id WHERE p.filename = ?`, [filename]
      );
      if (!photo) return res.sendStatus(404);
      if (photo.order_id) {
        const user = await authenticateSession(bearer(req));
        if (!user || (user.role !== "admin" && user.id !== photo.user_id)) return res.sendStatus(404);
      } else if (!validPhotoPreview(filename, req.query.expires, req.query.sig)) {
        return res.sendStatus(404);
      }
      return res.sendFile(filename, { root: privatePhotoDirectory, dotfiles: "deny", cacheControl: false, lastModified: false, acceptRanges: false },
        (err) => { if (err && !res.headersSent) res.sendStatus(404); });
    } catch {
      return res.sendStatus(404);
    }
  });

  /* ===============================
  CREATE RAZORPAY ORDER
  =============================== */

  const validPaymentSignature = (orderId, paymentId, signature) => {
    if (typeof orderId !== "string" || !/^order_[A-Za-z0-9_-]{1,64}$/.test(orderId) ||
        typeof paymentId !== "string" || !/^pay_[A-Za-z0-9_-]{1,64}$/.test(paymentId) ||
        typeof signature !== "string" || !/^[a-fA-F0-9]{64}$/.test(signature)) return false;
    const expected = crypto.createHmac("sha256", env.RAZORPAY_KEY_SECRET)
      .update(orderId + "|" + paymentId).digest();
    return crypto.timingSafeEqual(expected, Buffer.from(signature, "hex"));
  };

  app.post("/api/verify-payment", async (req, res) => {

    try {

      const {

        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature

      } = req.body ?? {};
      if (!validPaymentSignature(razorpay_order_id, razorpay_payment_id, razorpay_signature)) {

        return res.status(400).json({
          message: "Invalid payment"
        });

      }

      res.json({
        success: true
      });

    }
    catch {

      res.status(500).json({
        message: "Verification failed"
      });

    }

  });


  /* =========================================================
     AUTH ROUTES
  ========================================================= */
  /* ================= GET CURRENT USER ================= */

  app.get("/api/auth/me", auth, async (req, res) => {
    try {
      const [rows] = await db.query(
        "SELECT id, name, email, phone, role, avatar_url, created_at FROM users WHERE id=?",
        [req.user.id]
      );

      if (!rows.length) {
        return res.status(404).json({ message: "User not found" });
      }

      res.json(rows[0]);
    } catch (err) {
      res.status(500).json({ message: "Server error" });
    }
  });


  app.post("/api/auth/register", async (req, res) => {
    try {
      const { name, email, password } = req.body ?? {};

      if ([name, email, password].some((value) => typeof value !== "string" || !value)) {
        return res.status(400).json({ message: "All fields required" });
      }

      const [existing] = await db.query(
        "SELECT id FROM users WHERE email=?",
        [email]
      );

      if (existing.length) {
        return res.status(400).json({ message: "Email already registered" });
      }

      const hash = await bcrypt.hash(password, 10);

      await db.query(
        "INSERT INTO users (id, name, email, password) VALUES (UUID(), ?, ?, ?)",
        [name, email, hash]
      );

      res.json({ message: "User registered successfully" });
    } catch {
      console.error("Registration failed");
      res.status(500).json({ message: "Server error" });
    }
  });



  /* =========================================================
     ADMIN LOGIN
  ========================================================= */

  app.post("/api/admin/login", async (req, res) => {
    try {
      const { email, password } = req.body ?? {};
      if (typeof email !== "string" || !email) {
        return res.status(400).json({ message: "Admin not found" });
      }

      const [users] = await db.query(
        "SELECT * FROM users WHERE email=? AND role='admin'",
        [email]
      );

      if (!users.length) {
        return res.status(400).json({ message: "Admin not found" });
      }

      const admin = users[0];

      const match = typeof password === "string" && await bcrypt.compare(password, admin.password);
      if (!match) {
        return res.status(400).json({ message: "Wrong password" });
      }
      if (admin.disabled_at) return res.status(403).json({ message: "Account unavailable" });
      const token = issueSession(admin);

      res.json({
        token,
        user: {
          id: admin.id,
          name: admin.name,
          email: admin.email,
          role: admin.role,
        },
      });
    } catch {
      console.error("Admin sign-in failed");
      res.status(500).json({ message: "Server error" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    try {
      const { email, password } = req.body ?? {};
      if (typeof email !== "string" || !email) {
        return res.status(400).json({ message: "User not found" });
      }
      const [users] = await db.query("SELECT * FROM users WHERE email=?", [email]);
      if (!users.length) return res.status(400).json({ message: "User not found" });

      const { password: hash, token_version, disabled_at, ...user } = users[0];
      const match = typeof password === "string" && await bcrypt.compare(password, hash);
      if (!match) return res.status(400).json({ message: "Wrong password" });

      if (disabled_at) return res.status(403).json({ message: "Account unavailable" });
      const token = issueSession({ ...user, token_version });
      res.json({ token, user });
    } catch {
      console.error("Customer sign-in failed");
      res.status(500).json({ message: "Server error" });
    }
  });

  /* =========================================================
     GOOGLE AUTH (Sign in / Sign up)
     Frontend obtains an authorization code via Google Identity
     Services (popup code flow) and sends it here. The server
     exchanges it for tokens, verifies the ID token, then either
     logs in the existing user or creates a new one.
  ========================================================= */
  app.post("/api/auth/google", async (req, res) => {
    try {
      const { code } = req.body ?? {};

      if (typeof code !== "string" || !code) {
        return res.status(400).json({ message: "Authorization code is required" });
      }

      const clientId = env.GOOGLE_CLIENT_ID;
      const clientSecret = env.GOOGLE_CLIENT_SECRET;

      if (!clientId || !clientSecret) {
        console.error("GOOGLE AUTH: GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET is not set");
        return res.status(500).json({ message: "Google sign-in is not configured on the server" });
      }

      // 1. Exchange the authorization code for tokens.
      //    For the GIS popup code flow the redirect_uri MUST be "postmessage".
      const tokenResponse = await googleHttp.post(
        "https://oauth2.googleapis.com/token",
        new URLSearchParams({
          code,
          client_id: clientId,
          client_secret: clientSecret,
          redirect_uri: "postmessage",
          grant_type: "authorization_code",
        }),
        { headers: { "Content-Type": "application/x-www-form-urlencoded" } }
      );

      const { id_token } = tokenResponse.data;

      // 2. Verify the ID token with Google's tokeninfo endpoint.
      //    This validates the signature, issuer, and audience for us.
      const ticket = await googleHttp.get(
        `https://oauth2.googleapis.com/tokeninfo?id_token=${id_token}`
      );

      const payload = ticket.data;

      // Make sure the token was issued for our app.
      if (payload.aud !== clientId) {
        return res.status(400).json({ message: "Invalid Google token" });
      }

      if (payload.email_verified !== "true" && payload.email_verified !== true) {
        return res.status(400).json({ message: "Google account email is not verified" });
      }

      const email = String(payload.email || "").toLowerCase();
      const name = payload.name || email.split("@")[0];
      const picture = payload.picture || null;

      if (!email) {
        return res.status(400).json({ message: "Could not retrieve email from Google" });
      }

      // 3. Look up the user by email.
      const [users] = await db.query("SELECT * FROM users WHERE email=?", [email]);

      let user;
      if (users.length) {
        user = users[0];
        if (user.disabled_at) return res.status(403).json({ message: "Account unavailable" });

        // Backfill missing profile fields from Google.
        const updates = [];
        const values = [];
        if (!user.avatar_url && picture) {
          updates.push("avatar_url = ?");
          values.push(picture);
        }
        if (!user.name && name) {
          updates.push("name = ?");
          values.push(name);
        }
        if (updates.length) {
          values.push(user.id);
          await db.query(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, values);
          user.avatar_url = user.avatar_url || picture;
          user.name = user.name || name;
        }
      } else {
        // 4. Create a new user (Google sign-up).
        //    Set a random password so the account can't be used with
        //    email/password until the user sets one via reset-password.
        const randomPassword = crypto.randomBytes(32).toString("hex");
        const hash = await bcrypt.hash(randomPassword, 10);

        await db.query(
          "INSERT INTO users (id, name, email, password, avatar_url) VALUES (UUID(), ?, ?, ?, ?)",
          [name, email, hash, picture]
        );

        const [newUsers] = await db.query("SELECT * FROM users WHERE email=?", [email]);
        user = newUsers[0];
      }

      // 5. Issue a JWT for the user.
      const token = issueSession(user);

      res.json({
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          avatar_url: user.avatar_url,
        },
      });
    } catch (err) {
      console.error("Google sign-in failed", { providerStatus: Number(err.response?.status) || null });
      res.status(400).json({ message: "Google sign-in failed. Please try again." });
    }
  });

  app.post("/api/auth/reset-password", auth, async (req, res) => {
    const password = req.body?.password;
    if (typeof password !== "string" || !password) {
      return res.status(400).json({ message: "Password required" });
    }
    try {
      const hash = await bcrypt.hash(password, 10);
      await db.query("UPDATE users SET password=?, token_version=token_version+1 WHERE id=?", [hash, req.user.id]);
      return res.json({ message: "Password updated" });
    } catch {
      return res.status(503).json({ message: "Password update temporarily unavailable" });
    }
  });

  /* =========================================================
     ADMIN DASHBOARD
  ========================================================= */

  app.get("/api/admin/dashboard", adminAuth, async (req, res) => {
    try {
      const [[orders]] = await db.query(
        "SELECT COUNT(*) AS total FROM orders"
      );

      const [[revenue]] = await db.query(
        "SELECT SUM(final_amount) AS total FROM orders"
      );

      const [[users]] = await db.query(
        "SELECT COUNT(*) AS total FROM users"
      );

      const [[coupons]] = await db.query(
        "SELECT COUNT(*) AS total FROM coupons WHERE is_active = 1"
      );

      const [[pending]] = await db.query(
        "SELECT COUNT(*) AS total FROM orders WHERE status = 'pending'"
      );

      const [recentOrders] = await db.query(`
      SELECT id, status, final_amount, created_at
      FROM orders
      ORDER BY created_at DESC
      LIMIT 5
    `);

      res.json({
        totalOrders: orders.total,
        totalRevenue: revenue.total || 0,
        totalUsers: users.total,
        activeCoupons: coupons.total,
        pendingOrders: pending.total,
        recentOrders,
      });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Dashboard fetch failed" });
    }
  });

  async function prepareCheckout(connection, body) {
    const { items, shipping_address, coupon, coupons, payment_method = "online" } = body ?? {};
    if (!Array.isArray(items) || !items.length) throw new CheckoutInputError("Cart is empty");
    if (!["online", "partial", "cod"].includes(payment_method)) throw new CheckoutInputError("Invalid payment method");
    if (!shipping_address?.phone) throw new CheckoutInputError("Phone required");
    const verifiedPhone = normalizePhone(shipping_address.phone, env.WHATSAPP_DEFAULT_COUNTRY_CODE || "91");
    if (!verifiedPhone) throw new CheckoutInputError("Enter a valid 10-digit Indian mobile number or include the country code");

    let subtotal = 0;
    const verifiedItems = [];
    const stockReservations = new Map();
    const reserveStock = (productId, quantity, available, modelId = null) => {
      const key = JSON.stringify([productId, modelId]);
      const totalQuantity = quantity + (stockReservations.get(key)?.quantity || 0);
      if (!(available >= totalQuantity)) throw new CheckoutInputError("Insufficient stock");
      stockReservations.set(key, { productId, modelId, quantity: totalQuantity });
    };

    for (const item of items) {
      const quantity = Math.max(1, Math.floor(Number(item.quantity) || 1));
      const customization = { ...item.customization };
      delete customization.combo_items;

      if (item.productId === "customize-phone-cover") {
        const legacyCoverTypeId = customization.coverTypeId || customization.color || customization.coverType;
        const [[coverType]] = legacyCoverTypeId
          ? await connection.query(
              "SELECT id, name, price FROM cover_types WHERE id = ? AND is_active = 1 LIMIT 1",
              [legacyCoverTypeId]
            )
          : [[]];
        if (!coverType) throw new CheckoutInputError("The selected cover type is no longer available");

        const serverPrice = Number(coverType.price || 0);
        subtotal += serverPrice * quantity;
        verifiedItems.push({
          productId: item.productId,
          customization,
          quantity,
          serverPrice,
          productName: item.name || `Custom ${coverType.name} Phone Cover`,
        });
        continue;
      }

      const selectedModelId = String(customization.modelId || customization.model || "").trim();
      const [[product]] = await connection.query(
        `SELECT p.id, p.name, p.price, p.stock, p.category, p.combo_items,
              pcpm.model_id, pcpm.price_override, pcpm.stock_override,
              pcpm.is_active AS model_is_active,
              (SELECT COUNT(*) FROM phone_cover_product_models compatibility
               WHERE compatibility.product_id = p.id AND compatibility.is_active = 1) AS compatibility_count
       FROM products p
       LEFT JOIN phone_cover_product_models pcpm
         ON pcpm.product_id = p.id AND pcpm.model_id = ?
       WHERE p.id = ? AND p.is_active = 1
       FOR UPDATE`,
        [selectedModelId || null, item.productId]
      );

      if (!product) throw new CheckoutInputError("Product not found or unavailable");
      const isPhoneCover = isPhoneCoverCategory(product.category);
      if (isPhoneCover && Number(product.compatibility_count) > 0) {
        if (!selectedModelId || !product.model_id || !Boolean(product.model_is_active)) {
          throw new CheckoutInputError("This phone-cover product is not available for the selected model");
        }
      }

      const comboItems = getComboItems(product);
      if (comboItems.length) {
        const components = await loadComboProducts(connection, comboItems, true);
        const combo = describeCombo(comboItems, components);
        if (combo.stock < quantity) throw new CheckoutInputError(`Insufficient stock for ${product.name}`);

        for (const component of comboItems) {
          reserveStock(
            component.product_id,
            component.quantity * quantity,
            Number(components.get(component.product_id).stock)
          );
        }
        customization.combo_items = combo.combo_items;
      } else {
        const useModelStock =
          isPhoneCover && product.model_id && product.stock_override !== null;
        reserveStock(
          product.id,
          quantity,
          Number(useModelStock ? product.stock_override : product.stock),
          useModelStock ? product.model_id : null
        );
      }

      const serverPrice =
        isPhoneCover && product.price_override !== null
          ? Number(product.price_override)
          : Number(product.price);
      subtotal += serverPrice * quantity;
      verifiedItems.push({
        productId: item.productId,
        customization,
        quantity,
        serverPrice,
        productName: product.name,
      });
    }

    subtotal = Number(subtotal.toFixed(2));

    let shipping = subtotal > 500 ? 0 : 50;

    let discount = 0;
    const appliedCouponIds = [];

    const couponCodes = [...new Set([
      ...(Array.isArray(coupons) ? coupons : []),
      coupon,
    ].map(normalizeCouponCode).filter(Boolean))].slice(0, 5);
    // A case-insensitive database collation can resolve different spellings to the same row.
    const seenCouponIds = new Set();

    for (const couponCode of couponCodes) {
      const couponData = await findAvailableCoupon(connection, couponCode);
      if (!couponData) throw new CheckoutInputError(`Coupon ${couponCode} is invalid or expired`);
      if (seenCouponIds.has(couponData.id)) continue;
      const restriction = couponRestriction(couponData, subtotal);
      if (restriction) throw new CheckoutInputError(restriction);

      let couponDiscount = 0;
      if (couponData.discount_type === "percentage") {
        couponDiscount = subtotal * Number(couponData.discount_value || 0) / 100;
      } else if (couponData.discount_type === "fixed") {
        couponDiscount = Number(couponData.discount_value || 0);
      } else if (couponData.discount_type === "free_shipping") {
        shipping = 0;
      }

      const cap = Number(couponData.max_discount);
      if (cap > 0) couponDiscount = Math.min(couponDiscount, cap);
      discount += couponDiscount;
      seenCouponIds.add(couponData.id);
      appliedCouponIds.push(couponData.id);
    }

    discount = Number(Math.min(discount, subtotal).toFixed(2));
    const discountedSubtotal = Math.max(0, subtotal - discount);
    const tax = Number((discountedSubtotal * 0.08).toFixed(2));

    const finalAmount =
      Number(
        (subtotal + tax + shipping - discount)
          .toFixed(2)
      );


    /* =========================
       PARTIAL PAYMENT SPLIT
       "partial" = pay 50% online now, rest as Cash on Delivery.
    ========================= */

    const PARTIAL_PREPAID_PERCENT = 50;

    let prepaidAmount = 0;
    let codAmount = 0;

    if (payment_method === "partial") {

      prepaidAmount = Number(
        (finalAmount * PARTIAL_PREPAID_PERCENT / 100)
          .toFixed(2)
      );

      codAmount = Number(
        (finalAmount - prepaidAmount)
          .toFixed(2)
      );

    } else if (payment_method === "cod") {

      codAmount = finalAmount;

    }

    const photoIds = new Set();
    for (const { customization } of verifiedItems) {
      for (const field of ["imageUrl", "designUrl"]) {
        if (typeof customization[field] !== "string") continue;
        let url;
        try { url = new URL(customization[field], apiOrigin); } catch { continue; }
        if (!url.pathname.startsWith("/api/customer-photos/")) continue;
        const filename = photoPath.exec(url.pathname)?.[1];
        if (!filename || url.origin !== apiOrigin ||
            !validPhotoPreview(filename, url.searchParams.get("expires"), url.searchParams.get("sig"))) {
          throw new CheckoutInputError("Your design preview expired. Please upload the photo again.");
        }
        const [[photo]] = await connection.query("SELECT order_id FROM customer_photos WHERE filename = ?", [filename]);
        if (!photo || photo.order_id) throw new CheckoutInputError("This design photo is unavailable");
        photoIds.add(filename);
        customization[field] = photoUrl(filename);
      }
    }

    return {
      shipping_address, verifiedPhone, payment_method, subtotal, tax, shipping, discount,
      finalAmount, prepaidAmount, codAmount, verifiedItems, appliedCouponIds,
      stockReservations: Array.from(stockReservations.values()),
      photoIds: Array.from(photoIds),
    };
  }

  async function persistCheckout(connection, userId, quote, payment = {}) {
    const { shipping_address, verifiedPhone, payment_method, subtotal, tax, shipping, discount,
      finalAmount, prepaidAmount, codAmount, verifiedItems, appliedCouponIds, stockReservations } = quote;
    const { id: payment_id = null, order_id: razorpay_order_id = null, signature: razorpay_signature = null } = payment;
    const orderId = uuidv4();

    await connection.query(

      `INSERT INTO orders
    (
      id,
      user_id,
      subtotal,
      tax,
      shipping_charge,
      discount,
      final_amount,
      payment_method,
      payment_status,
      payment_id,
      razorpay_order_id,
      razorpay_signature,
      status,
      address
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        orderId,
        userId,
        subtotal,
        tax,
        shipping,
        discount,
        finalAmount,
        payment_method,
        payment_method === "online"
          ? "paid"
          : "pending",
        payment_id,
        razorpay_order_id,
        razorpay_signature,
        "pending",
        JSON.stringify(shipping_address)
      ]

    );


    /* =========================
       INSERT ITEMS + STOCK LOCK
    ========================= */

    for (const filename of quote.photoIds ?? []) {
      const [linked] = await connection.query(
        "UPDATE customer_photos SET order_id = ? WHERE filename = ? AND order_id IS NULL", [orderId, filename]
      );
      if (linked.affectedRows !== 1) throw new CheckoutInputError("This design photo is unavailable");
    }

    for (const { productId, modelId, quantity } of stockReservations) {
      if (modelId) {
        const [update] = await connection.query(
          `UPDATE phone_cover_product_models
         SET stock_override = stock_override - ?
         WHERE product_id = ? AND model_id = ? AND is_active = 1 AND stock_override >= ?`,
          [quantity, productId, modelId, quantity]
        );
        if (update.affectedRows !== 1) throw new CheckoutInputError("Insufficient stock");
      } else {
        const [update] = await connection.query(
          `UPDATE products SET stock = stock - ? WHERE id = ? AND is_active = 1 AND stock >= ?`,
          [quantity, productId, quantity]
        );
        if (update.affectedRows !== 1) throw new CheckoutInputError("Insufficient stock");
      }
    }

    const orderItems = [];

    for (const item of verifiedItems) {

      const productName = item.productName || "Custom Product";

      await connection.query(
        `INSERT INTO order_items
      (
        id,
        order_id,
        product_id,
        product_name,
        quantity,
        price,
        customization
      )
      VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          uuidv4(),
          orderId,
          item.productId,
          productName,
          item.quantity,
          item.serverPrice,
          JSON.stringify(
            item.customization || {}
          )
        ]
      );

      orderItems.push({
        product_name: productName,
        quantity: item.quantity,
        price: item.serverPrice
      });

    }

    const [[customer]] = await connection.query(
      `SELECT name, email, phone
     FROM users
     WHERE id = ?
     LIMIT 1`,
      [userId]
    );

    for (const couponId of [...new Set(appliedCouponIds)].sort()) {
      const [update] = await connection.query(
        `UPDATE coupons SET used_count = COALESCE(used_count, 0) + 1 WHERE id = ? AND ${couponHasRedemptions}`,
        [couponId]
      );
      if (update.affectedRows !== 1) throw new CheckoutInputError("A coupon is no longer available for redemption");
    }

    await orderNotifications.enqueueForOrder(connection, {
      id: orderId,
      customer_name: shipping_address.full_name || customer?.name,
      customer_phone: verifiedPhone,
      customer_email: customer?.email,
      customer_whatsapp_consent:
        shipping_address.whatsapp_consent === true,
      items: orderItems,
      final_amount: finalAmount,
      payment_method,
      payment_status: payment_method === "online" ? "paid" : "pending",
      payment_id,
      address: shipping_address
    });

    return { success: true, order_id: orderId, subtotal, tax, shipping, discount,
      final_amount: finalAmount, prepaid_amount: prepaidAmount, cod_amount: codAmount };
  }

  async function withTransaction(work) {
    const connection = await db.getConnection();
    try {
      await connection.beginTransaction();
      const result = await work(connection);
      await connection.commit();
      return result;
    } catch (err) {
      try { await connection.rollback(); } catch { console.error("Database transaction rollback failed"); }
      throw err;
    } finally {
      connection.release();
    }
  }

  const decodeRowJson = (value) => typeof value === "string" ? JSON.parse(value) : value;
  const payablePaise = (quote) => Math.round((quote.payment_method === "partial" ? quote.prepaidAmount : quote.finalAmount) * 100);

  async function findVerifiedOtp(queryable, quote) {
    if (env.OTP_VERIFICATION_REQUIRED === "false" || quote.payment_method === "cod") return null;
    const [[otp]] = await queryable.query(
      "SELECT id, expires_at FROM phone_otps WHERE phone = ? AND is_verified = 1 ORDER BY created_at DESC LIMIT 1",
      [quote.verifiedPhone]
    );
    if (!otp) throw new CheckoutInputError("Phone not verified");
    if (new Date(otp.expires_at) < new Date()) throw new CheckoutInputError("Phone verification expired");
    return otp;
  }

  function checkoutFailure(res, err) {
    if (err instanceof CheckoutInputError) return res.status(400).json({ message: err.message });
    console.error("Checkout failed");
    return res.status(503).json({ message: "Checkout temporarily unavailable" });
  }

  async function replayPending(row, userId, snapshot) {
    if (!row || row.user_id !== userId || row.completed_order_id || row.payment_state === "refund_recorded" ||
        row.snapshot_hash !== snapshot) {
      throw new CheckoutInputError("Request a new verification code for this checkout");
    }
    return decodeRowJson(row.provider_order);
  }

  app.post("/api/create-razorpay-order", auth, async (req, res) => {
    try {
      const quote = await prepareCheckout(db, req.body);
      if (quote.payment_method === "cod") throw new CheckoutInputError("Invalid payment method");
      const amount = payablePaise(quote);
      if (!Number.isSafeInteger(amount) || amount <= 0) throw new CheckoutInputError("Invalid order amount");
      const otp = await findVerifiedOtp(db, quote);
      const snapshot = JSON.stringify(quote);
      const hash = crypto.createHash("sha256").update(snapshot).digest("hex");
      const previous = async () => (await db.query("SELECT * FROM pending_checkouts WHERE otp_id = ?", [otp.id]))[0][0];
      if (otp) {
        const existing = await previous();
        if (existing) return res.json(await replayPending(existing, req.user.id, hash));
      }

      const providerOrder = await razorpay.orders.create({ amount, currency: "INR", receipt: uuidv4() });
      if (typeof providerOrder?.id !== "string" || !/^order_[A-Za-z0-9_-]{1,64}$/.test(providerOrder.id) ||
          providerOrder.amount !== amount || providerOrder.currency !== "INR") {
        throw new Error("Unexpected provider order");
      }
      const fields = [providerOrder.id, req.user.id, otp?.id ?? null, amount, snapshot, hash, JSON.stringify(providerOrder)];
      try {
        const [saved] = otp
          ? await db.query(
              `INSERT INTO pending_checkouts (razorpay_order_id, user_id, otp_id, amount_paise, quote, snapshot_hash, provider_order)
                SELECT ?, ?, ?, ?, ?, ?, ? FROM phone_otps WHERE id = ? AND is_verified = 1 AND expires_at >= CURRENT_TIMESTAMP`,
              [...fields, otp.id]
            )
          : await db.query(
              `INSERT INTO pending_checkouts (razorpay_order_id, user_id, otp_id, amount_paise, quote, snapshot_hash, provider_order)
               VALUES (?, ?, ?, ?, ?, ?, ?)`, fields);
        if (!saved.affectedRows) throw new CheckoutInputError("Phone verification expired");
      } catch (err) {
        if (err.code !== "ER_DUP_ENTRY" || !otp) throw err;
        return res.json(await replayPending(await previous(), req.user.id, hash));
      }
      return res.json(providerOrder);
    } catch (err) {
      return checkoutFailure(res, err);
    }
  });

  function recordedOrder(order) {
    const total = Number(order.final_amount);
    const prepaid = order.payment_method === "partial" ? Number((total * 50 / 100).toFixed(2)) : 0;
    return { success: true, order_id: order.id, subtotal: Number(order.subtotal), tax: Number(order.tax),
      shipping: Number(order.shipping_charge), discount: Number(order.discount), final_amount: total,
      prepaid_amount: prepaid, cod_amount: order.payment_method === "partial" ? Number((total - prepaid).toFixed(2)) : 0 };
  }

  async function finishPaidCheckout(connection, payment, userId) {
    if (!payment.id || !payment.order_id) throw new CheckoutInputError("Payment could not be confirmed");
    const [[pending]] = await connection.query(
      "SELECT * FROM pending_checkouts WHERE razorpay_order_id = ? FOR UPDATE", [payment.order_id]
    );
    if (!pending || (userId != null && pending.user_id !== userId)) {
      throw new CheckoutInputError("Payment could not be confirmed");
    }
    if (pending.completed_order_id) {
      if (pending.payment_id !== payment.id) throw new CheckoutInputError("Payment could not be confirmed");
      return { result: decodeRowJson(pending.result), created: false };
    }
    if (pending.payment_state === "refund_recorded") throw new CheckoutInputError("Payment could not be confirmed");
    if (payment.status !== "captured" || payment.currency !== "INR" || !Number.isSafeInteger(payment.amount) ||
        payment.amount <= 0 || payment.amount_refunded > 0 || payment.refund_status) {
      throw new CheckoutInputError("Payment could not be confirmed");
    }
    if (payment.amount !== Number(pending.amount_paise)) {
      throw new CheckoutInputError("Payment amount does not match the order total");
    }
    const [[refund]] = await connection.query(
      "SELECT event_id FROM payment_events WHERE payment_id = ? AND event_type = 'refund.processed' LIMIT 1", [payment.id]
    );
    if (refund) throw new CheckoutInputError("Payment could not be confirmed");
    // The pending row is the checkout claim. Its unique OTP reference keeps that proof exclusive.
    if (pending.otp_id) await connection.query(
      "UPDATE phone_otps SET is_verified = 0 WHERE id = ? AND is_verified = 1", [pending.otp_id]
    );
    const result = await persistCheckout(connection, pending.user_id, decodeRowJson(pending.quote), payment);
    await connection.query(
      `UPDATE pending_checkouts SET payment_id = ?, completed_order_id = ?, result = ?, payment_state = 'completed'
       WHERE razorpay_order_id = ?`,
      [payment.id, result.order_id, JSON.stringify(result), payment.order_id]
    );
    return { result, created: true };
  }

  app.post("/api/checkout", auth, async (req, res) => {
    try {
      const { payment_method = "online", payment_id, razorpay_order_id, razorpay_signature } = req.body ?? {};
      if (!["online", "partial", "cod"].includes(payment_method)) throw new CheckoutInputError("Invalid payment method");
      let completed;
      if (payment_method === "cod") {
        completed = await withTransaction(async (connection) => ({
          result: await persistCheckout(connection, req.user.id, await prepareCheckout(connection, req.body)),
          created: true,
        }));
      } else {
        if (!payment_id || !razorpay_order_id || !razorpay_signature) {
          throw new CheckoutInputError(Array.isArray(req.body?.items) && req.body.items.length ? "Missing payment details" : "Cart is empty");
        }
        if (!validPaymentSignature(razorpay_order_id, payment_id, razorpay_signature)) {
          throw new CheckoutInputError("Invalid payment signature");
        }
        const [[order]] = await db.query(
          `SELECT id, subtotal, tax, shipping_charge, discount, final_amount, payment_method FROM orders
           WHERE payment_id = ? AND razorpay_order_id = ? AND user_id = ? LIMIT 1`,
          [payment_id, razorpay_order_id, req.user.id]
        );
        if (order) return res.json(recordedOrder(order));
        let capture;
        try { capture = await lookupPayment(payment_id); }
        catch { return res.status(503).json({ message: "Payment verification temporarily unavailable" }); }
        if (capture?.id !== payment_id || capture.order_id !== razorpay_order_id) {
          throw new CheckoutInputError("Payment could not be confirmed");
        }
        completed = await withTransaction((connection) =>
          finishPaidCheckout(connection, { ...capture, signature: razorpay_signature }, req.user.id));
      }
      res.json(completed.result);
      if (completed.created) orderNotifications.kick();
    } catch (err) {
      return checkoutFailure(res, err);
    }
  });

  const paymentEventTypes = new Set(["payment.captured", "payment.failed", "order.paid", "refund.processed"]);

  async function receivePaymentEvent(req, res) {
    const secret = env.RAZORPAY_WEBHOOK_SECRET;
    if (!secret || secret === env.RAZORPAY_KEY_SECRET) return res.sendStatus(503);
    const signature = req.get("X-Razorpay-Signature");
    if (!Buffer.isBuffer(req.body) || !/^[a-fA-F0-9]{64}$/.test(signature ?? "") ||
        !crypto.timingSafeEqual(crypto.createHmac("sha256", secret).update(req.body).digest(), Buffer.from(signature, "hex"))) {
      return res.sendStatus(403);
    }
    const eventId = req.get("x-razorpay-event-id");
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(eventId ?? "")) return res.sendStatus(400);
    let event;
    try { event = JSON.parse(req.body); } catch { return res.sendStatus(400); }
    const type = paymentEventTypes.has(event?.event) ? event.event : "unknown";
    const payment = event?.payload?.payment?.entity;
    const refund = event?.payload?.refund?.entity;
    const asId = (value, kind) => typeof value === "string" && value.startsWith(kind + "_") &&
      /^[A-Za-z0-9_-]{1,80}$/.test(value) ? value : null;
    const paymentId = asId(payment?.id ?? refund?.payment_id, "pay");
    const orderId = asId(payment?.order_id, "order");
    if (type === "order.paid" && event?.payload?.order?.entity?.id !== orderId) return res.sendStatus(400);
    const state = ["captured", "authorized", "failed", "refunded"].includes(payment?.status) ? payment.status : null;
    const amount = Number.isSafeInteger(payment?.amount) && payment.amount >= 0 ? payment.amount : null;
    try {
      await db.query(
        `INSERT INTO payment_events (event_id, event_type, payment_id, razorpay_order_id, capture_state,
          amount_paise, currency, refunded, payload_hash, status, processed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE event_id = event_id`,
        [eventId, type, paymentId, orderId, state, amount, payment?.currency === "INR" ? "INR" : null,
          Number(payment?.amount_refunded > 0 || Boolean(payment?.refund_status)),
          crypto.createHash("sha256").update(req.body).digest("hex"),
          type === "unknown" ? "ignored" : "received", type === "unknown" ? new Date() : null]
      );
    } catch {
      console.error("Razorpay event inbox unavailable");
      return res.sendStatus(503);
    }
    if (type === "unknown") console.info("Razorpay event ignored");
    return res.sendStatus(200);
  }

  async function processPaymentEvent() {
    let eventId;
    // The event transaction also owns the pending checkout claim and outbox writes.
    const outcome = await withTransaction(async (connection) => {
      const [[event]] = await connection.query(
        `SELECT * FROM payment_events WHERE status = 'received' AND retry_after <= CURRENT_TIMESTAMP
         ORDER BY retry_after, event_id LIMIT 1 FOR UPDATE SKIP LOCKED`
      );
      if (!event) return false;
      eventId = event.event_id;
      let status = "processed";
      let created = false;
      if (event.event_type === "payment.captured" || event.event_type === "order.paid") {
        await connection.query("SAVEPOINT checkout_event");
        try {
          const completed = await finishPaidCheckout(connection, {
            id: event.payment_id, order_id: event.razorpay_order_id, status: event.capture_state,
            amount: Number(event.amount_paise), currency: event.currency, amount_refunded: event.refunded,
          });
          created = completed.created;
        } catch (err) {
          if (!(err instanceof CheckoutInputError) && err.code !== "ER_DUP_ENTRY") throw err;
          await connection.query("ROLLBACK TO SAVEPOINT checkout_event");
          status = "review";
        }
      } else if (event.event_type === "payment.failed" && event.razorpay_order_id) {
        await connection.query(
          "UPDATE pending_checkouts SET payment_state = 'failed' WHERE razorpay_order_id = ? AND payment_state = 'pending'",
          [event.razorpay_order_id]
        );
      } else if (event.event_type === "refund.processed" && event.payment_id) {
        const [updated] = await connection.query(
          `UPDATE pending_checkouts SET payment_state = 'refund_recorded'
           WHERE (payment_id = ? OR razorpay_order_id = ?) AND payment_state <> 'refund_recorded'`,
          [event.payment_id, event.razorpay_order_id]
        );
        if (!updated.affectedRows) status = "review";
      } else {
        status = "ignored";
      }
      await connection.query("UPDATE payment_events SET status = ?, processed_at = CURRENT_TIMESTAMP WHERE event_id = ?",
        [status, event.event_id]);
      return { created };
    }).catch(async (err) => {
      if (eventId) await db.query(
        "UPDATE payment_events SET retry_after = DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 30 SECOND) WHERE event_id = ? AND status = 'received'",
        [eventId]
      );
      throw err;
    });
    if (outcome?.created) orderNotifications.kick();
    return Boolean(outcome);
  }

  app.locals.processPaymentEvent = processPaymentEvent;
  function couponFailure(res, err) {
    if (err instanceof CouponInputError) return res.status(400).json({ message: err.message });
    if (err.code === "ER_DUP_ENTRY") return res.status(409).json({ message: "A coupon with this code already exists" });
    if (["ER_DATA_TOO_LONG", "ER_WARN_DATA_OUT_OF_RANGE"].includes(err.code)) {
      return res.status(400).json({ message: "A coupon field exceeds its allowed size" });
    }
    console.error("Coupon request failed", err.code);
    return res.status(500).json({ message: "Coupon request failed" });
  }

  async function validateCoupon(res, code, subtotal, missingStatus) {
    const normalizedCode = normalizeCouponCode(code);
    const coupon = normalizedCode && await findAvailableCoupon(db, normalizedCode);
    if (!coupon) return res.status(missingStatus).json({ message: "Coupon is invalid or outside its active dates" });
    const restriction = couponRestriction(coupon, subtotal);
    if (restriction) return res.status(400).json({ message: restriction });
    return res.json(coupon);
  }

  app.get("/coupons/validate/:code", async (req, res) => {
    try {
      return await validateCoupon(res, req.params.code, undefined, 404);
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.post("/api/coupons/apply", async (req, res) => {
    try {
      const { code, subtotal } = req.body ?? {};
      const amount = Number(readCouponNumber(subtotal, "Order subtotal").toFixed(2));
      return await validateCoupon(res, code, amount, 400);
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.get("/api/coupons/suggestions", async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const subtotal = Number(readCouponNumber(req.query.subtotal, "Order subtotal").toFixed(2));
      const [rows] = await db.query(
        `SELECT code, description, discount_type, discount_value, min_order_amount, max_discount
         FROM coupons
         WHERE show_on_checkout = 1 AND ${couponActive} AND ${couponHasRedemptions}
           AND COALESCE(min_order_amount, 0) <= ?
         ORDER BY created_at DESC, id`, [subtotal]
      );
      return res.json(rows);
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.get("/api/admin/coupons", adminAuth, async (_, res) => {
    try {
      const [rows] = await db.query(`SELECT ${couponSettingsColumns} FROM coupons ORDER BY created_at DESC`);
      return res.json(rows);
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.post("/api/admin/coupons", adminAuth, async (req, res) => {
    try {
      const id = uuidv4();
      const settings = readCouponSettings(req.body);
      await db.query("INSERT INTO coupons SET ?", [{ id, ...settings }]);
      return res.json({ message: "Coupon created", id });
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.put("/api/admin/coupons/:id", adminAuth, async (req, res) => {
    try {
      const { id } = req.params;
      const found = await withTransaction(async (connection) => {
        const [[current]] = await connection.query(`SELECT ${couponSettingsColumns} FROM coupons WHERE id = ? FOR UPDATE`, [id]);
        if (!current) return false;
        const settings = readCouponSettings(req.body, current);
        await connection.query("UPDATE coupons SET ? WHERE id = ?", [settings, id]);
        return true;
      });
      if (!found) return res.status(404).json({ message: "Coupon not found" });
      return res.json({ message: "Coupon updated" });
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.patch("/api/admin/coupons/:id/toggle", adminAuth, async (req, res) => {
    try {
      const [result] = await db.query("UPDATE coupons SET is_active = NOT COALESCE(is_active, 0) WHERE id = ?", [req.params.id]);
      if (result.affectedRows === 0) return res.status(404).json({ message: "Coupon not found" });
      return res.json({ message: "Toggled" });
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  app.delete("/api/admin/coupons/:id", adminAuth, async (req, res) => {
    try {
      const [result] = await db.query("DELETE FROM coupons WHERE id = ?", [req.params.id]);
      if (result.affectedRows === 0) return res.status(404).json({ message: "Coupon not found" });
      return res.json({ message: "Deleted" });
    } catch (err) {
      return couponFailure(res, err);
    }
  });

  /* =========================================================
     ORDERS (ADMIN)
  ========================================================= */
  app.get("/admin/orders", adminAuth, async (req, res) => {
    try {

      const [orders] = await db.query(`
      SELECT
        o.id,
        o.user_id,

        o.status,

        /* ✅ PAYMENT INFO (FIXED) */
        o.payment_method,
        o.payment_status,
        o.payment_id AS razorpay_payment_id,   -- ✅ FIX HERE
        o.razorpay_order_id,
        o.razorpay_signature,

        o.created_at,

        /* AMOUNT INFO */
        o.subtotal,
        o.tax,
        o.shipping_charge,
        o.discount,
        o.final_amount,

        o.address,

        /* CUSTOMER INFO */
        JSON_UNQUOTE(
          JSON_EXTRACT(o.address, '$.full_name')
        ) AS customer_name,

        JSON_UNQUOTE(
          JSON_EXTRACT(o.address, '$.phone')
        ) AS customer_phone,

        u.email AS customer_email,

        /* ORDER STATS */
        COUNT(oi.id) AS items_count,

        COALESCE(
          SUM(oi.quantity * oi.price),
          0
        ) AS items_total

      FROM orders o

      LEFT JOIN users u
        ON u.id = o.user_id

      LEFT JOIN order_items oi
        ON oi.order_id = o.id

      GROUP BY o.id

      ORDER BY o.created_at DESC
    `);

      /* Amount still to be collected on delivery:
         partial = remaining 50% balance, legacy COD = full total, online = 0. */
      const PARTIAL_PREPAID_PERCENT = 50;

      const withPayOnDelivery = orders.map((order) => {

        const finalAmount = Number(order.final_amount || 0);

        let payOnDelivery = 0;

        if (order.payment_method === "partial") {

          const prepaid = Number(
            (finalAmount * PARTIAL_PREPAID_PERCENT / 100).toFixed(2)
          );

          payOnDelivery = Number(
            (finalAmount - prepaid).toFixed(2)
          );

        } else if (!order.payment_method || order.payment_method === "cod") {

          payOnDelivery = finalAmount;

        }

        return { ...order, order_number: formatOrderReference(order), pay_on_delivery: payOnDelivery };

      });

      res.json(withPayOnDelivery);

    } catch (err) {

      console.error("Admin orders fetch error:", err);

      res.status(500).json({
        success: false,
        message: "Failed to fetch orders"
      });

    }
  });


  app.get("/admin/orders/:id/items", adminAuth, async (req, res) => {
    const [items] = await db.query(`
    SELECT
      oi.*,
      COALESCE(oi.product_name, p.name) AS product_name,
      p.images,
      TRIM(oi.product_id) as clean_product_id
    FROM order_items oi
    LEFT JOIN products p ON TRIM(oi.product_id) = p.id
    WHERE oi.order_id = ?
  `, [req.params.id]);
    res.json(items.map((item) => ({
      ...item,
      customization: safeJsonParse(item.customization, null),
    })));
  });

  app.put("/admin/orders/:id/status", adminAuth, async (req, res) => {
    const { status } = req.body;
    const validStatuses = ['pending', 'processing', 'shipped', 'delivered', 'cancelled'];

    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid status' });
    }

    const [result] = await db.query(
      "UPDATE orders SET status = ? WHERE id = ?",
      [status, req.params.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Order not found' });
    }

    res.json({ success: true, message: "Status updated" });
  });
  app.get("/admin/orders/:id/breakdown", adminAuth, async (req, res) => {

    try {

      const orderId = req.params.id;

      const [[order]] = await db.query(`
      SELECT
        subtotal,
        tax,
        shipping_charge AS shipping,
        discount,
        final_amount AS total
      FROM orders
      WHERE id = ?
    `, [orderId]);

      if (!order) {
        return res.status(404).json({
          error: "Order not found"
        });
      }

      res.json({
        subtotal: Number(order.subtotal || 0),
        tax: Number(order.tax || 0),
        shipping: Number(order.shipping || 0),
        discount: Number(order.discount || 0),
        total: Number(order.total || 0)
      });

    }
    catch (err) {

      console.error(err);

      res.status(500).json({
        error: "Failed to fetch breakdown"
      });

    }

  });


  // COMPLETE BACKEND - All Admin Products Routes (Copy-Paste Ready)
  /* ================================
     SAFE JSON PARSER - ADD THIS FIRST
  ================================ */
  const safeJsonParse = (value, fallback) => {
    // If null / undefined / empty → return fallback
    if (!value) return fallback;

    // ✅ If already object or array → return directly
    if (typeof value === "object") return value;

    // ✅ If not a string → return fallback
    if (typeof value !== "string") return fallback;

    try {
      return JSON.parse(value);
    } catch (error) {
      // Optional: reduce console noise
      console.warn("Invalid JSON skipped:", value);
      return fallback;
    }
  };

  /* ================================
     GET ALL PRODUCTS
  ================================ */
  app.get('/api/admin/products', adminAuth, async (req, res) => {
    const [rows] = await db.query(
      'SELECT * FROM products ORDER BY created_at DESC'
    );

    const productsById = new Map(rows.map((product) => [product.id, product]));
    const products = rows.map(p => ({
      ...p,
      images: safeJsonParse(p.images, []),
      tags: safeJsonParse(p.tags, []),
      customization_options: safeJsonParse(p.customization_options, {
        canAddText: false,
        canAddImage: false,
      }),
      ...describeCombo(getComboItems(p), productsById),
    }));

    res.json(products);
  });

  /* ================================
     CREATE PRODUCT
  ================================ */
  app.post('/api/admin/products', adminAuth, async (req, res) => {
    const {
      name,
      description,
      price,
      original_price,
      category,
      images, // ✅ Fixed: expect images array
      stock,
      tags,
      is_active,
      customization_options
    } = req.body;

    const { items, error } = await validateCombo(db, req.body);
    if (error) return res.status(400).json({ message: error });

    await db.query(
      `INSERT INTO products
     (id, name, description, price, original_price, category, images, stock, tags, is_active, customization_options, combo_items)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        uuidv4(),
        name,
        description || null,
        price,
        original_price || null,
        category,
        JSON.stringify(images || []), // ✅ Fixed: images array
        stock ?? 0,
        JSON.stringify(tags || []),
        is_active ?? 1,
        JSON.stringify(customization_options || {}),
        items ? JSON.stringify(items) : null,
      ]
    );

    res.json({ message: 'Product created' });
  });

  /* ================================
     UPDATE PRODUCT
  ================================ */
  app.put('/api/admin/products/:id', adminAuth, async (req, res) => {
    const {
      name,
      description,
      price,
      original_price,
      category,
      images, // ✅ Fixed: expect images array
      stock,
      tags,
      is_active,
      customization_options
    } = req.body;

    const { items, error } = await validateCombo(db, req.body, req.params.id);
    if (error) return res.status(400).json({ message: error });

    await db.query(
      `UPDATE products SET
      name=?, description=?, price=?, original_price=?, category=?,
      images=?, stock=?, tags=?, is_active=?, customization_options=?,
      combo_items=CASE WHEN ? THEN COALESCE(?, combo_items) ELSE NULL END
     WHERE id=?`,
      [
        name,
        description || null,
        price,
        original_price || null,
        category,
        JSON.stringify(images || []), // ✅ Fixed: images array
        stock ?? 0,
        JSON.stringify(tags || []),
        is_active ?? 1,
        JSON.stringify(customization_options || {}),
        isComboCategory(category),
        items ? JSON.stringify(items) : null,
        req.params.id
      ]
    );

    res.json({ message: 'Product updated' });
  });

  /* ================================
     DELETE PRODUCT
  ================================ */
  app.delete("/api/admin/products/:id", adminAuth, async (req, res) => {
    try {
      const [[existing]] = await db.query('SELECT id FROM products WHERE id = ?', [req.params.id]);
      if (!existing) return res.status(404).json({ error: 'Product not found' });

      await db.query("DELETE FROM products WHERE id=?", [req.params.id]);
      res.json({ message: 'Product deleted successfully' });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "Failed to delete product" });
    }
  });

  /* ================================
     TOGGLE STATUS
  ================================ */
  app.patch("/api/admin/products/:id/status", adminAuth, async (req, res) => {
    try {
      const { is_active } = req.body;

      await db.query(
        'UPDATE products SET is_active = ? WHERE id = ?',
        [is_active !== undefined ? Boolean(is_active) : 0, req.params.id]
      );

      res.json({ message: 'Status updated successfully' });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "Failed to update status" });
    }
  });

  registerPhotoUpload(app, {
    route: "/api/upload", directory: privatePhotoDirectory, stagingDirectory: path.join(privatePhotoDirectory, ".staging"),
    authorize: [(_req, res, next) => photoSecret && photoSecret !== env.JWT_SECRET
      ? next() : res.status(503).json({ message: "Photo upload temporarily unavailable" })],
    async publish(filename) {
      await db.query("INSERT INTO customer_photos (filename) VALUES (?)", [filename]);
      const expires = String(Math.floor(Date.now() / 1000) + 86400);
      return photoUrl(filename) + "?expires=" + expires + "&sig=" + photoSignature(filename, expires).toString("hex");
    },
  });
  registerPhotoUpload(app, {
    route: "/api/admin/upload", authorize: adminAuth, directory: catalogDirectory,
    stagingDirectory: path.join(publicDirectory, ".catalog-staging"),
    publish: (filename) => apiOrigin + "/uploads/" + filename,
  });

  /* =========================================================
     USERS (ADMIN)
  ========================================================= */
  app.get("/api/admin/users", adminAuth, async (_, res) => {
    const [users] = await db.query(
      `SELECT
      id,
      COALESCE(name, CONCAT(LEFT(SUBSTRING_INDEX(email, '@', 1), 1),
             SUBSTRING_INDEX(SUBSTRING_INDEX(email, '@', 1), '.', -1), ' User')) as name,
      email,
      role,
      avatar_url,
      created_at
     FROM users
     ORDER BY created_at DESC`
    );
    res.json(users);
  });

  // ✅ FIXED: Toggle works perfectly
  app.patch("/api/admin/users/:id/toggle-admin", adminAuth, async (req, res) => {
    try {
      const newRole = await withTransaction(async (connection) => {
        const [[user]] = await connection.query("SELECT role FROM users WHERE id=? FOR UPDATE", [req.params.id]);
        if (!user) return null;
        const role = user.role === "admin" ? "user" : "admin";
        await connection.query("UPDATE users SET role=?, token_version=token_version+1 WHERE id=?", [role, req.params.id]);
        return role;
      });
      if (!newRole) return res.status(404).json({ message: "User not found" });
      return res.json({ message: "Role updated successfully" });
    } catch {
      return res.status(503).json({ message: "Role update temporarily unavailable" });
    }
  });

  app.patch("/api/admin/users/:id/disabled", adminAuth, async (req, res) => {
    if (typeof req.body?.disabled !== "boolean") return res.status(400).json({ message: "Disabled must be a boolean" });
    try {
      const [changed] = await db.query(
        "UPDATE users SET disabled_at = IF(?, CURRENT_TIMESTAMP, NULL), token_version = token_version + 1 WHERE id = ?",
        [req.body.disabled, req.params.id]
      );
      if (!changed.affectedRows) return res.status(404).json({ message: "User not found" });
      return res.json({ success: true, disabled: req.body.disabled });
    } catch {
      return res.status(503).json({ message: "Account update temporarily unavailable" });
    }
  })

  // GET ALL PRODUCTS
  app.get("/api/products", async (req, res) => {
    let page;
    try {
      page = parseProductPage(req.query);
    } catch (error) {
      return res.status(400).json({ message: error.message });
    }

    try {
      const imageVariants = req.query.media === "responsive" ? publicImageVariants : undefined;
      res.json(await listProducts(db, page, imageVariants));
    } catch (error) {
      console.error("Products fetch error:", error.code || error.name);
      res.status(500).json({ error: "Failed to fetch products" });
    }
  });

  app.get("/api/products/:id", async (req, res) => {
    try {
      const imageVariants = req.query.media === "responsive" ? publicImageVariants : undefined;
      const product = await getProduct(db, req.params.id, imageVariants);
      if (!product) return res.status(404).json({ message: "Product not found" });
      res.json(product);
    } catch (error) {
      console.error("Product fetch error:", error.code || error.name);
      res.status(500).json({ error: "Failed to fetch product" });
    }
  });

  /* =========================================================
     USER ORDERS (FOR NAVBAR → MY ORDERS)
  ========================================================= */
  app.get("/api/orders", auth, async (req, res) => {

    try {

      const [orders] = await db.query(
        "SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC",
        [req.user.id]
      );

      if (orders.length === 0) return res.json([]);

      const [allItems] = await db.query(`
        SELECT
          oi.id,
          oi.order_id,
          oi.product_id,
          oi.quantity,
          oi.price,
          oi.customization,
          COALESCE(p.name, 'Custom Product') AS product_name,
          COALESCE(
            p.image,
            COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.images,'$[0]')), '/placeholder.svg')
          ) AS product_image
        FROM order_items oi
        LEFT JOIN products p ON p.id = oi.product_id
        WHERE oi.order_id IN (?)
      `, [orders.map((order) => order.id)]);

      const itemsByOrder = new Map();
      for (const item of allItems) {
        if (!itemsByOrder.has(item.order_id)) itemsByOrder.set(item.order_id, []);
        itemsByOrder.get(item.order_id).push(item);
      }

      const formattedOrders = [];
      for (const order of orders) {
        const items = itemsByOrder.get(order.id) || [];

        const processedItems = items.map(item => {

          let customization = null;

          if (item.customization) {

            if (typeof item.customization === 'object')
              customization = item.customization;

            else {
              try {
                customization = JSON.parse(item.customization);
              } catch {
                customization = null;
              }
            }

          }

          return {
            id: item.id,
            product_id: item.product_id,
            product_name: item.product_name,
            product_image: item.product_image,
            quantity: item.quantity,
            price: Number(item.price),
            customization,
          };

        });

        const subtotal = processedItems.reduce(
          (sum, i) => sum + i.price * i.quantity, 0
        );

        const shipping = Number(order.shipping_charge || 50);
        const tax = Number(order.tax || 0);
        const discount = Number(order.discount || 0);

        const total =
          subtotal +
          shipping +
          tax -
          discount;

        /* Amount still to be collected on delivery:
           partial = remaining 50% balance, legacy COD = full total, online = 0. */
        const method = order.payment_method || "cod";

        const PARTIAL_PREPAID_PERCENT = 50;

        let payOnDelivery = 0;

        if (method === "partial") {

          const prepaid = Number(
            (total * PARTIAL_PREPAID_PERCENT / 100).toFixed(2)
          );

          payOnDelivery = Number(
            (total - prepaid).toFixed(2)
          );

        } else if (method === "cod") {

          payOnDelivery = total;

        }

        formattedOrders.push({

          id: order.id,

          order_number: formatOrderReference(order),

          status: order.status,

          // ✅ FIXED: use real DB values
          payment_method: order.payment_method || "cod",

          payment_status: order.payment_status || "pending",

          subtotal,
          shipping,
          tax,
          discount,
          total,

          pay_on_delivery: payOnDelivery,

          shipping_address:
            JSON.parse(order.address || "{}"),

          created_at: order.created_at,

          order_items: processedItems,

        });

      }

      res.json(formattedOrders);

    }

    catch (err) {

      console.error("ORDERS ERROR:", err);

      res.status(500).json({
        message: "Failed to fetch orders"
      });

    }

  });




  // GET ORDER TRACKING
  app.get("/api/orders/:id/tracking", auth, async (req, res) => {
    const [rows] = await db.query(
      `SELECT t.* FROM order_tracking t
       WHERE t.order_id = ?
         AND (? = 'admin' OR EXISTS (SELECT 1 FROM orders o WHERE o.id = t.order_id AND o.user_id = ?))
       ORDER BY t.created_at ASC`,
      [req.params.id, req.user.role ?? "", req.user.id]
    );
    res.json(rows);
  });


  // GET invoice HTML
  app.get("/api/orders/:id/invoice", auth, async (req, res) => {
    const { id } = req.params;

    try {
      const [[order]] = await db.query(
        "SELECT * FROM orders WHERE id=? AND (user_id=? OR ? = 1)",
        [id, req.user.id, Number(req.user.role === "admin")]
      );
      if (!order) return res.status(404).send("Order not found");

      const [items] = await db.query(
        `SELECT oi.quantity, oi.price, oi.customization,
              COALESCE(NULLIF(oi.product_name, ''), p.name, 'Custom Product') AS product_name
         FROM order_items oi
         LEFT JOIN products p ON p.id = oi.product_id
        WHERE oi.order_id=?`,
        [id]
      );

      res.set("Cache-Control", "private, no-store").type("html").send(renderOrderInvoice(order, items));
    } catch (error) {
      console.error("Invoice generation failed:", error.code || error.name);
      res.status(500).send("Failed to generate invoice");
    }
  });

  /* ========================================================= */
  app.get('/api/products/:id/reviews', async (req, res) => {
    const [rows] = await db.query(
      `
    SELECT
      r.id,
      r.rating,
      r.comment,
      r.helpful_count,
      r.created_at,
      u.name AS user_name
    FROM reviews r
    LEFT JOIN users u ON u.id = r.user_id
    WHERE r.product_id = ?
    ORDER BY r.created_at DESC
    `,
      [req.params.id]
    );

    res.json(rows);
  });
  app.post('/api/products/:id/reviews', auth, async (req, res) => {
    const { rating, comment } = req.body;

    const [[existing]] = await db.query(
      'SELECT id FROM reviews WHERE product_id=? AND user_id=?',
      [req.params.id, req.user.id]
    );

    if (existing) {
      return res.status(400).json({ message: 'You already reviewed this product' });
    }

    await db.query(
      `
    INSERT INTO reviews (id, user_id, product_id, rating, comment)
    VALUES (UUID(), ?, ?, ?, ?)
    `,
      [req.user.id, req.params.id, rating, comment]
    );

    res.json({ message: 'Review added' });
  });
  app.patch('/api/reviews/:id/helpful', async (req, res) => {
    await db.query(
      'UPDATE reviews SET helpful_count = helpful_count + 1 WHERE id=?',
      [req.params.id]
    );
    res.json({ message: 'Marked helpful' });
  });

  /* ========================================================= */

  // ✅ OTP Routes
  registerOtpRoutes(app, { db, env, http: otpHttp });


  /* ========================================================= */

  /* =========================================================
     SECURE ADDRESS ROUTES (PRODUCTION SAFE)
  ========================================================= */


  /* ===============================
     GET ALL USER ADDRESSES
  =================================*/
  app.get("/api/addresses", auth, async (req, res) => {
    try {
      const userId = req.user.id;

      const [addresses] = await db.query(
        `SELECT * FROM addresses
       WHERE user_id = ?
       ORDER BY is_default DESC, created_at DESC`,
        [userId]
      );

      res.json(addresses);
    } catch (err) {
      console.error("Fetch addresses error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });


  /* ===============================
     CREATE ADDRESS
  =================================*/
  app.post("/api/addresses", auth, async (req, res) => {
    try {
      const {
        full_name,
        phone,
        address_line1,
        address_line2,
        city,
        state,
        pincode
      } = req.body;

      const userId = req.user.id;

      if (!full_name || !phone || !address_line1 || !city || !state || !pincode) {
        return res.status(400).json({ message: "All required fields missing" });
      }

      const [[existingCount]] = await db.query(
        `SELECT COUNT(*) as count
       FROM addresses
       WHERE user_id = ?`,
        [userId]
      );

      const isFirst = existingCount.count === 0;

      await db.query(
        `INSERT INTO addresses
       (id, full_name, phone, address_line1, address_line2, city, state, pincode, user_id, is_default, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())`,
        [
          uuidv4(),
          full_name.trim(),
          phone.trim(),
          address_line1.trim(),
          address_line2?.trim() || null,
          city.trim(),
          state.trim(),
          pincode.trim(),
          userId,
          isFirst ? 1 : 0
        ]
      );

      res.json({ success: true, message: "Address created successfully" });

    } catch (err) {
      console.error("Create address error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });


  /* ===============================
     UPDATE ADDRESS
  =================================*/
  app.put("/api/addresses/:id", auth, async (req, res) => {
    try {
      const userId = req.user.id;
      const { id } = req.params;

      const {
        full_name,
        phone,
        address_line1,
        address_line2,
        city,
        state,
        pincode
      } = req.body;

      const [result] = await db.query(
        `UPDATE addresses
       SET full_name = ?, phone = ?, address_line1 = ?, address_line2 = ?,
           city = ?, state = ?, pincode = ?, updated_at = NOW()
       WHERE id = ? AND user_id = ?`,
        [
          full_name?.trim(),
          phone?.trim(),
          address_line1?.trim(),
          address_line2?.trim() || null,
          city?.trim(),
          state?.trim(),
          pincode?.trim(),
          id,
          userId
        ]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ message: "Address not found" });
      }

      res.json({ success: true, message: "Address updated successfully" });

    } catch (err) {
      console.error("Update address error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });


  /* ===============================
     DELETE ADDRESS
  =================================*/
  app.delete("/api/addresses/:id", auth, async (req, res) => {
    try {
      const userId = req.user.id;
      const { id } = req.params;

      const [result] = await db.query(
        `DELETE FROM addresses
       WHERE id = ? AND user_id = ?`,
        [id, userId]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ message: "Address not found" });
      }

      res.json({ success: true, message: "Address deleted successfully" });

    } catch (err) {
      console.error("Delete address error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });


  /* ===============================
     SET DEFAULT ADDRESS
  =================================*/
  app.patch("/api/addresses/:id/default", auth, async (req, res) => {
    try {
      const userId = req.user.id;
      const { id } = req.params;

      // Remove old default
      await db.query(
        `UPDATE addresses
       SET is_default = 0
       WHERE user_id = ?`,
        [userId]
      );

      // Set new default
      const [result] = await db.query(
        `UPDATE addresses
       SET is_default = 1
       WHERE id = ? AND user_id = ?`,
        [id, userId]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ message: "Address not found" });
      }

      res.json({ success: true, message: "Default address updated" });

    } catch (err) {
      console.error("Set default error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });

  app.put("/api/auth/profile", auth, async (req, res) => {
    try {
      const { name, phone } = req.body;

      await db.query(
        "UPDATE users SET name = ?, phone = ? WHERE id = ?",
        [name, phone, req.user.id]
      );

      res.json({ success: true });
    } catch (err) {
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ========================================================= */

  const defaultPhoneCoverSettings = {
    hero_badge: "Phone Cover Studio",
    hero_title: "Design Your Phone Cover",
    hero_description: "Choose a product, phone model and cover type, then upload your design.",
    instructions_title: "Special Instructions",
    instructions_text: "Upload a high-resolution image and keep important details away from the edges.",
    max_upload_mb: 10,
    min_image_width: 1200,
    min_image_height: 1600,
    is_enabled: true,
  };

  const loadPhoneCoverSettings = async (queryable) => {
    const [[settings]] = await queryable.query(
      "SELECT * FROM phone_cover_page_settings WHERE id = 1 LIMIT 1"
    );
    return { ...defaultPhoneCoverSettings, ...settings };
  };

  const loadPhoneCoverProducts = async (queryable, includeInactive = false) => {
    const productActiveClause = includeInactive ? "" : "WHERE p.is_active = 1";
    const [productRows] = await queryable.query(
      `SELECT
       p.id, p.name, p.description, p.price, p.original_price, p.stock, p.is_active,
       p.category, p.images, p.tags, p.customization_options,
       pcp.cover_type_id,
       pcp.preview_image_url,
       pcp.requires_image,
       pcp.is_featured,
       pcp.sort_order AS catalog_sort_order,
       pcp.customizer_config,
       ct.name AS cover_type_name
     FROM products p
     LEFT JOIN phone_cover_products pcp ON pcp.product_id = p.id
     LEFT JOIN cover_types ct ON ct.id = pcp.cover_type_id
     ${productActiveClause}
     ORDER BY COALESCE(pcp.is_featured, 0) DESC,
              COALESCE(pcp.sort_order, 0),
              p.created_at DESC`
    );
    const [productModels] = await queryable.query(
      `SELECT pcpm.product_id, pcpm.model_id, pcpm.sku,
            pcpm.price_override, pcpm.stock_override, pcpm.is_active
     FROM phone_cover_product_models pcpm
     ${includeInactive ? "" : "WHERE pcpm.is_active = 1"}
     ORDER BY pcpm.product_id, pcpm.created_at`
    );

    const modelsByProduct = new Map();
    for (const row of productModels) {
      if (!modelsByProduct.has(row.product_id)) modelsByProduct.set(row.product_id, []);
      modelsByProduct.get(row.product_id).push({
        model_id: row.model_id,
        sku: row.sku || null,
        price_override:
          row.price_override === null ? null : Number(row.price_override),
        stock_override:
          row.stock_override === null ? null : Number(row.stock_override),
        is_active: Boolean(row.is_active),
      });
    }

    const products = productRows
      .filter((product) => isPhoneCoverCategory(product.category))
      .map((product) => {
        const productModelRows = modelsByProduct.get(product.id) || [];
        return {
          id: product.id,
          name: product.name,
          description: product.description || "",
          price: Number(product.price || 0),
          original_price:
            product.original_price === null ? null : Number(product.original_price),
          stock: Number(product.stock || 0),
          is_active: Boolean(product.is_active),
          images: safeJsonParse(product.images, []),
          tags: safeJsonParse(product.tags, []),
          customization_options: safeJsonParse(product.customization_options, {}),
          cover_type_id: product.cover_type_id || null,
          cover_type_name: product.cover_type_name || null,
          preview_image_url: product.preview_image_url || null,
          requires_image:
            product.requires_image === null || product.requires_image === undefined
              ? true
              : Boolean(product.requires_image),
          is_featured: Boolean(product.is_featured),
          sort_order: Number(product.catalog_sort_order || 0),
          customizer_config: safeJsonParse(product.customizer_config, {}),
          models: productModelRows,
          supported_model_ids: productModelRows
            .filter((row) => row.is_active !== false)
            .map((row) => row.model_id),
        };
      });
    return products;
  };

  const loadPhoneCoverCatalog = async (queryable, includeInactive = false) => {
    const activeClause = includeInactive ? "" : "WHERE is_active = 1";
    const settings = await loadPhoneCoverSettings(queryable);
    const [brands] = await queryable.query(
      `SELECT * FROM phone_brands ${activeClause} ORDER BY sort_order, name`
    );
    const [models] = await queryable.query(
      `SELECT * FROM phone_models ${activeClause} ORDER BY sort_order, name`
    );
    const [coverTypes] = await queryable.query(
      `SELECT * FROM cover_types ${activeClause} ORDER BY sort_order, name`
    );
    const products = await loadPhoneCoverProducts(queryable, includeInactive);

    return {
      settings: { ...settings, is_enabled: Boolean(settings.is_enabled) },
      brands,
      models,
      coverTypes,
      products,
    };
  };

  let pendingPhoneCoverCatalog;
  app.get("/api/phone-covers/catalog", async (_req, res) => {
    try {
      pendingPhoneCoverCatalog ??= loadPhoneCoverCatalog(db, false).finally(() => {
        pendingPhoneCoverCatalog = undefined;
      });
      res.json(await pendingPhoneCoverCatalog);
    } catch (err) {
      console.error("Phone cover catalog error:", err);
      res.status(500).json({ message: "Failed to load phone cover catalog" });
    }
  });

  app.get("/api/brands", async (req, res) => {
    const [brands] = await db.query(
      "SELECT * FROM phone_brands WHERE is_active = 1 ORDER BY sort_order, name"
    );
    res.json(brands);
  });

  app.get("/api/models/:brandId", async (req, res) => {
    const { brandId } = req.params;

    const [models] = await db.query(
      "SELECT * FROM phone_models WHERE brand_id = ? AND is_active = 1 ORDER BY sort_order, name",
      [brandId]
    );

    res.json(models);
  });

  app.get("/api/cover-types/:modelId", async (req, res) => {
    const { modelId } = req.params;

    const [covers] = await db.query(
      `SELECT c.*
     FROM cover_types c
     JOIN model_cover_types mct ON c.id = mct.cover_type_id
     WHERE mct.model_id = ? AND c.is_active = 1
     ORDER BY c.sort_order, c.name`,
      [modelId]
    );

    res.json(covers);
  });

  /* ========================================================= */
  /*  PHONE COVER CATALOG — ADMIN CRUD                          */
  /* ========================================================= */

  app.use("/api/admin/phone-cover", adminAuth, createPhoneCoverAdminRouter({
    db,
    readProducts: () => loadPhoneCoverProducts(db, true),
    readSettings: () => loadPhoneCoverSettings(db),
    defaultSettings: defaultPhoneCoverSettings,
  }));

  /* ========================================================= */
  /*  POP-UP ADVERTISEMENT BANNERS — PUBLIC + ADMIN             */
  /* ========================================================= */

  const BANNER_EVENT_TYPES = new Set(["view", "click", "copy", "dismiss"]);

  async function fetchPublicBanners() {
    const [settingsRows] = await db.query(
      "SELECT is_enabled, permanent_close_on_last FROM ad_banner_settings WHERE id = 1"
    );
    const settings = settingsRows[0] || {
      is_enabled: 1,
      permanent_close_on_last: 0,
    };

    if (!settings.is_enabled) {
      return {
        banners: [],
        settings: { isEnabled: false, permanentCloseOnLast: false },
      };
    }

    const [banners] = await db.query(
      `SELECT id, title, description, image_url, coupon_code, cta_text, cta_link,
            bg_color, text_color, accent_color, priority
     FROM ad_banners
     WHERE is_active = 1
       AND (starts_at IS NULL OR starts_at <= NOW())
       AND (ends_at IS NULL OR ends_at >= NOW())
     ORDER BY priority DESC, created_at ASC`
    );

    return {
      banners,
      settings: {
        isEnabled: true,
        permanentCloseOnLast: !!settings.permanent_close_on_last,
      },
    };
  }

  let publicBanners;
  app.get("/api/banners", async (_req, res) => {
    try {
      if (!publicBanners || Date.now() >= publicBanners.expiresAt) {
        const entry = { expiresAt: Infinity };
        entry.response = fetchPublicBanners().then((data) => {
          // Short lifetime bounds staleness at schedule boundaries and across workers.
          entry.expiresAt = Date.now() + 5_000;
          return data;
        }).catch((error) => {
          if (publicBanners === entry) publicBanners = undefined;
          throw error;
        });
        publicBanners = entry;
      }
      res.json(await publicBanners.response);
    } catch (err) {
      console.error("Banners fetch error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Public: record view / click / copy / dismiss ---------- */
  app.post("/api/banners/:id/events", async (req, res) => {
    try {
      const eventType = req.body?.eventType;
      if (!BANNER_EVENT_TYPES.has(eventType)) {
        return res.status(400).json({ message: "Invalid event type" });
      }

      await db.query(
        "INSERT INTO ad_banner_events (id, banner_id, event_type) VALUES (?, ?, ?)",
        [uuidv4(), req.params.id, eventType]
      );

      res.json({ success: true });
    } catch (err) {
      console.error("Banner event error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: banner system settings ---------- */
  app.get("/api/admin/banners/settings", adminAuth, async (req, res) => {
    try {
      const [rows] = await db.query(
        "SELECT is_enabled, permanent_close_on_last FROM ad_banner_settings WHERE id = 1"
      );
      const row = rows[0] || {};
      res.json({
        isEnabled: !!row.is_enabled,
        permanentCloseOnLast: !!row.permanent_close_on_last,
      });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  app.put("/api/admin/banners/settings", adminAuth, async (req, res) => {
    try {
      const isEnabled = req.body.isEnabled ? 1 : 0;
      const permanentCloseOnLast = req.body.permanentCloseOnLast ? 1 : 0;

      await db.query(
        `INSERT INTO ad_banner_settings (id, is_enabled, permanent_close_on_last)
       VALUES (1, ?, ?)
       ON DUPLICATE KEY UPDATE
         is_enabled = VALUES(is_enabled),
         permanent_close_on_last = VALUES(permanent_close_on_last)`,
        [isEnabled, permanentCloseOnLast]
      );

      publicBanners = undefined;
      res.json({ success: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: list banners with metrics ---------- */
  app.get("/api/admin/banners", adminAuth, async (req, res) => {
    try {
      const [banners] = await db.query(
        "SELECT * FROM ad_banners ORDER BY priority DESC, created_at DESC"
      );

      const [stats] = await db.query(
        `SELECT banner_id, event_type, COUNT(*) AS count
       FROM ad_banner_events
       GROUP BY banner_id, event_type`
      );

      const statsMap = {};
      for (const s of stats) {
        statsMap[s.banner_id] = statsMap[s.banner_id] || {};
        statsMap[s.banner_id][s.event_type] = Number(s.count);
      }

      res.json(
        banners.map((b) => ({
          ...b,
          stats: {
            views: statsMap[b.id]?.view || 0,
            clicks: statsMap[b.id]?.click || 0,
            copies: statsMap[b.id]?.copy || 0,
            dismisses: statsMap[b.id]?.dismiss || 0,
          },
        }))
      );
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: create banner ---------- */
  app.post("/api/admin/banners", adminAuth, async (req, res) => {
    try {
      const b = req.body || {};
      const title = (b.title || "").trim();
      if (!title) return res.status(400).json({ message: "Title is required" });

      const id = uuidv4();
      await db.query(
        `INSERT INTO ad_banners
       (id, title, description, image_url, coupon_code, cta_text, cta_link,
        bg_color, text_color, accent_color, priority, is_active, starts_at, ends_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          title,
          b.description || null,
          b.image_url || null,
          b.coupon_code ? String(b.coupon_code).toUpperCase() : null,
          b.cta_text || null,
          b.cta_link || null,
          b.bg_color || "#1a1a2e",
          b.text_color || "#ffffff",
          b.accent_color || "#e94560",
          Number.isFinite(Number(b.priority)) ? Number(b.priority) : 0,
          b.is_active === false || b.is_active === 0 ? 0 : 1,
          b.starts_at || null,
          b.ends_at || null,
        ]
      );

      publicBanners = undefined;
      res.json({ id });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: update banner ---------- */
  app.put("/api/admin/banners/:id", adminAuth, async (req, res) => {
    try {
      const b = req.body || {};
      const title = (b.title || "").trim();
      if (!title) return res.status(400).json({ message: "Title is required" });

      const [result] = await db.query(
        `UPDATE ad_banners SET
         title = ?, description = ?, image_url = ?, coupon_code = ?,
         cta_text = ?, cta_link = ?, bg_color = ?, text_color = ?, accent_color = ?,
         priority = ?, is_active = ?, starts_at = ?, ends_at = ?
       WHERE id = ?`,
        [
          title,
          b.description || null,
          b.image_url || null,
          b.coupon_code ? String(b.coupon_code).toUpperCase() : null,
          b.cta_text || null,
          b.cta_link || null,
          b.bg_color || "#1a1a2e",
          b.text_color || "#ffffff",
          b.accent_color || "#e94560",
          Number.isFinite(Number(b.priority)) ? Number(b.priority) : 0,
          b.is_active === false || b.is_active === 0 ? 0 : 1,
          b.starts_at || null,
          b.ends_at || null,
          req.params.id,
        ]
      );

      if (!result.affectedRows) return res.status(404).json({ message: "Banner not found" });
      publicBanners = undefined;
      res.json({ success: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: publish / unpublish banner ---------- */
  app.patch("/api/admin/banners/:id/toggle", adminAuth, async (req, res) => {
    try {
      await db.query("UPDATE ad_banners SET is_active = NOT is_active WHERE id = ?", [
        req.params.id,
      ]);
      publicBanners = undefined;
      res.json({ success: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ---------- Admin: delete banner (cascade metrics) ---------- */
  app.delete("/api/admin/banners/:id", adminAuth, async (req, res) => {
    try {
      const { id } = req.params;
      await db.query("DELETE FROM ad_banner_events WHERE banner_id = ?", [id]);
      await db.query("DELETE FROM ad_banners WHERE id = ?", [id]);
      publicBanners = undefined;
      res.json({ success: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Server error" });
    }
  });

  /* ========================================================= */

  return app;
}

class StartupMigrationError extends Error {}

function splitMigrationSql(sql, delimiter) {
  const parts = [];
  let start = 0;
  let depth = 0;
  let quote = "";
  for (let i = 0; i < sql.length; i += 1) {
    const char = sql[i];
    if (quote) {
      if (char === "\\" && quote !== "`") i += 1;
      else if (char === quote) {
        if (sql[i + 1] === quote) i += 1;
        else quote = "";
      }
    } else if (char === "'" || char === '"' || char === "`") {
      quote = char;
    } else if (char === "(") {
      depth += 1;
    } else if (char === ")") {
      depth -= 1;
    } else if (char === delimiter && depth === 0) {
      parts.push(sql.slice(start, i).trim());
      start = i + 1;
    }
    if (depth < 0) throw new StartupMigrationError("Unbalanced parentheses in migration SQL");
  }
  if (quote || depth) throw new StartupMigrationError("Unbalanced quotes or parentheses in migration SQL");
  parts.push(sql.slice(start).trim());
  return parts.filter(Boolean);
}

async function applyMigrationStatement(connection, sql) {
  const alter = /^ALTER\s+TABLE\s+([a-z0-9_]+)\s+([\s\S]+)$/i.exec(sql);
  if (alter) {
    const [, table, clauses] = alter;
    const pending = [];
    for (const clause of splitMigrationSql(clauses, ",")) {
      const column = /^ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z0-9_]+)\s+[\s\S]+$/i.exec(clause);
      if (column) {
        const [[existing]] = await connection.query(
          "SELECT 1 AS present FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
          [table, column[1]]
        );
        if (!existing) pending.push(clause.replace(/^ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+/i, "ADD COLUMN "));
        continue;
      }

      const key = /^ADD\s+UNIQUE\s+KEY\s+([a-z0-9_]+)\s*\(\s*([a-z0-9_,\s]+)\s*\)$/i.exec(clause);
      if (!key) throw new StartupMigrationError("Unsupported ALTER TABLE clause in startup migration");
      const [rows] = await connection.query(
        `SELECT NON_UNIQUE AS non_unique, COLUMN_NAME AS column_name, SUB_PART AS prefix_length
         FROM information_schema.STATISTICS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?
         ORDER BY SEQ_IN_INDEX`,
        [table, key[1]]
      );
      const expected = key[2].split(",").map((name) => name.trim().toLowerCase());
      if (!rows.length) pending.push(clause);
      else if (rows.length !== expected.length || rows.some((row, i) => Number(row.non_unique) !== 0 ||
        row.column_name?.toLowerCase() !== expected[i] || row.prefix_length !== null)) {
        throw new StartupMigrationError("Existing unique index has an unexpected definition: " + key[1]);
      }
    }
    if (pending.length) await connection.query("ALTER TABLE " + table + " " + pending.join(", "));
    return;
  }

  if (/^CREATE\s+TABLE\s+/i.test(sql)) {
    await connection.query(sql.replace(/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?/i, "CREATE TABLE IF NOT EXISTS "));
    return;
  }
  if (/^INSERT\s+INTO\s+/i.test(sql) && /\bON\s+DUPLICATE\s+KEY\s+UPDATE\b/i.test(sql)) {
    await connection.query(sql);
    return;
  }
  throw new StartupMigrationError("Unsupported statement in startup migration");
}

async function migrationColumn(connection, table, column) {
  const [[definition]] = await connection.query(
    `SELECT COLUMN_TYPE, CHARACTER_SET_NAME, COLLATION_NAME, IS_NULLABLE
     FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`, [table, column]
  );
  if (!definition) throw new StartupMigrationError("Required column is missing: " + table + "." + column);
  return definition;
}

function migrationReferenceType(column) {
  if (!/^(?:var)?char\([0-9]+\)$/i.test(column.COLUMN_TYPE) ||
      !/^[a-z0-9_]+$/i.test(column.CHARACTER_SET_NAME || "") ||
      !/^[a-z0-9_]+$/i.test(column.COLLATION_NAME || "")) {
    throw new StartupMigrationError("Expected a character ID column with a supported collation");
  }
  return column.COLUMN_TYPE + " CHARACTER SET " + column.CHARACTER_SET_NAME + " COLLATE " + column.COLLATION_NAME;
}

async function alignPhoneCoverReferenceColumns(connection) {
  for (const [table, field, reference, nullable] of [
    ["phone_cover_products", "product_id", "products", false],
    ["phone_cover_products", "cover_type_id", "cover_types", true],
    ["phone_cover_product_models", "product_id", "products", false],
    ["phone_cover_product_models", "model_id", "phone_models", false],
  ]) {
    const source = await migrationColumn(connection, reference, "id");
    const target = await migrationColumn(connection, table, field);
    if (target.COLUMN_TYPE === source.COLUMN_TYPE && target.COLLATION_NAME === source.COLLATION_NAME &&
        target.IS_NULLABLE === (nullable ? "YES" : "NO")) continue;
    await connection.query("ALTER TABLE " + table + " MODIFY COLUMN " + field + " " +
      migrationReferenceType(source) + (nullable ? " NULL" : " NOT NULL"));
  }
}

async function applyStartupMigrations(db) {
  const fs = require("node:fs/promises");
  const path = require("node:path");
  const { createHash } = require("node:crypto");
  const directory = path.join(__dirname, "migrations");
  const files = (await fs.readdir(directory, { withFileTypes: true }))
    .filter((entry) => entry.isFile() && /^\d{8}_[a-z0-9_]+\.sql$/.test(entry.name) &&
      !/_(?:preflight|rollback)\.sql$/.test(entry.name))
    .map((entry) => entry.name).sort();
  if (!files.length) throw new StartupMigrationError("Startup migration files are missing");

  const connection = await db.getConnection();
  const lockName = "CONCAT('designhive:migrations:', LEFT(SHA2(DATABASE(), 256), 42))";
  let acquired = false;
  let filename;
  try {
    const [[lock]] = await connection.query("SELECT GET_LOCK(" + lockName + ", 60) AS acquired");
    acquired = lock?.acquired === 1;
    if (!acquired) throw new StartupMigrationError("Could not obtain the database migration lock");
    await connection.query(`CREATE TABLE IF NOT EXISTS designhive_schema_migrations (
      filename VARCHAR(191) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
      checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
      applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB`);
    const [entries] = await connection.query("SELECT filename, checksum FROM designhive_schema_migrations");
    const applied = new Map(entries.map((entry) => [entry.filename, entry.checksum]));
    const migrations = [];
    for (filename of files) {
      const sql = (await fs.readFile(path.join(directory, filename), "utf8")).replace(/\r\n/g, "\n");
      const checksum = createHash("sha256").update(sql).digest("hex");
      if (applied.has(filename) && applied.get(filename) !== checksum) {
        throw new StartupMigrationError("Applied migration has changed: " + filename);
      }
      if (!applied.has(filename)) migrations.push({ filename, sql, checksum });
    }

    for (const migration of migrations) {
      filename = migration.filename;
      if (filename === "20261201_payment_checkout.sql") {
        for (const column of ["payment_id", "razorpay_order_id"]) {
          const [[duplicate]] = await connection.query(
            "SELECT 1 AS found FROM orders WHERE " + column + " IS NOT NULL GROUP BY " + column +
            " HAVING COUNT(*) > 1 LIMIT 1"
          );
          if (duplicate) throw new StartupMigrationError("Duplicate order " + column + " values. Run the payment preflight.");
        }
      }

      // These files use single-line SQL comments. Run each statement separately for MySQL DDL.
      let sql = migration.sql.replace(/^[ \t]*--[^\n]*/gm, "");
      if (filename === "20261112_create_whatsapp_notification_outbox.sql") {
        const orderId = await migrationColumn(connection, "orders", "id");
        sql = sql.replace(/^  order_id [^\n]+,$/m, "  order_id " + migrationReferenceType(orderId) + " NOT NULL,");
      }
      for (const statement of splitMigrationSql(sql, ";")) await applyMigrationStatement(connection, statement);
      if (filename === "20261124_create_phone_cover_catalog.sql") await alignPhoneCoverReferenceColumns(connection);
      await connection.query("INSERT INTO designhive_schema_migrations (filename, checksum) VALUES (?, ?)", [filename, migration.checksum]);
      console.log("Applied migration " + filename);
    }
  } catch (err) {
    if (err instanceof StartupMigrationError) throw err;
    const code = typeof err.code === "string" && /^[A-Z0-9_]+$/.test(err.code) ? " (" + err.code + ")" : "";
    throw new StartupMigrationError("Database migration failed" + (filename ? " in " + filename : "") + code);
  } finally {
    // Never return a session to the pool if it may still hold the named lock.
    const released = acquired && await connection.query("SELECT RELEASE_LOCK(" + lockName + ") AS released")
      .then(([[row]]) => row?.released === 1, () => false);
    if (released) connection.release();
    else connection.destroy();
  }
}

// API and background workers
async function startServer({ host, migrate = true } = {}) {
  const mysql = require("mysql2/promise");
  const Razorpay = require("razorpay");
  require("dotenv").config();
  const env = process.env;
  const razorpay = new Razorpay({ key_id: env.RAZORPAY_KEY_ID, key_secret: env.RAZORPAY_KEY_SECRET });
  const db = mysql.createPool({
    host: env.DB_HOST,
    user: env.DB_USER,
    password: env.DB_PASSWORD,
    database: env.DB_NAME,
  });
  const orderNotifications = notificationSupport.createOrderNotificationService({ db, env });
  const http = require("axios");
  const lookupPayment = async (paymentId) => {
    const { data } = await http.get("https://api.razorpay.com/v1/payments/" + encodeURIComponent(paymentId), {
      auth: { username: env.RAZORPAY_KEY_ID, password: env.RAZORPAY_KEY_SECRET },
      timeout: 5000,
      maxRedirects: 0,
    });
    return data;
  };
  let app;
  let server;
  try {
    if (migrate) await applyStartupMigrations(db);
    app = createApp({ env, db, razorpay, lookupPayment, orderNotifications, googleHttp: http });
    server = await new Promise((resolve, reject) => {
      const listener = app.listen(env.PORT, host, (err) => err ? reject(err) : resolve(listener));
    });
  } catch (err) {
    await db.end().catch(() => {});
    throw err;
  }
  console.log("Server running on port " + server.address().port);
  orderNotifications.start();
  let paymentWorker;
  if (env.RAZORPAY_WEBHOOK_SECRET && env.RAZORPAY_WEBHOOK_SECRET !== env.RAZORPAY_KEY_SECRET) {
    let busy = false;
    paymentWorker = setInterval(async () => {
      if (busy) return;
      busy = true;
      try {
        for (let i = 0; i < 20; i += 1) {
          if (!await app.locals.processPaymentEvent()) break;
        }
      } catch {
        console.error("Razorpay event processing failed");
      } finally {
        busy = false;
      }
    }, 2000);
    paymentWorker.unref();
  }
  server.once("close", () => {
    clearInterval(paymentWorker);
    orderNotifications.stop();
    db.end().catch(() => console.error("Database connection pool shutdown failed"));
  });
  return server;
}

// Catalog migration
function runPhoneCoverMigration() {
  const mysql = require('mysql2/promise');
  require('dotenv').config();

  const columns = {
    phone_brands: [
      ['slug', 'VARCHAR(191) NULL'],
      ['description', 'TEXT NULL'],
      ['logo_url', 'VARCHAR(1024) NULL'],
      ['is_active', 'TINYINT(1) NOT NULL DEFAULT 1'],
      ['sort_order', 'INT NOT NULL DEFAULT 0'],
    ],
    phone_models: [
      ['slug', 'VARCHAR(191) NULL'],
      ['image_url', 'VARCHAR(1024) NULL'],
      ['release_year', 'SMALLINT NULL'],
      ['is_active', 'TINYINT(1) NOT NULL DEFAULT 1'],
      ['sort_order', 'INT NOT NULL DEFAULT 0'],
    ],
    cover_types: [
      ['slug', 'VARCHAR(191) NULL'],
      ['image_url', 'VARCHAR(1024) NULL'],
      ['is_active', 'TINYINT(1) NOT NULL DEFAULT 1'],
      ['sort_order', 'INT NOT NULL DEFAULT 0'],
    ],
  };

  const createStatements = [
    `CREATE TABLE IF NOT EXISTS phone_cover_products (
    product_id VARCHAR(36) NOT NULL,
    cover_type_id VARCHAR(36) NULL,
    preview_image_url VARCHAR(1024) NULL,
    requires_image TINYINT(1) NOT NULL DEFAULT 1,
    is_featured TINYINT(1) NOT NULL DEFAULT 0,
    sort_order INT NOT NULL DEFAULT 0,
    customizer_config JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (product_id),
    KEY idx_phone_cover_products_type (cover_type_id),
    KEY idx_phone_cover_products_sort (is_featured, sort_order)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
    `CREATE TABLE IF NOT EXISTS phone_cover_product_models (
    id CHAR(36) NOT NULL,
    product_id VARCHAR(36) NOT NULL,
    model_id VARCHAR(36) NOT NULL,
    sku VARCHAR(191) NULL,
    price_override DECIMAL(10,2) NULL,
    stock_override INT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_phone_cover_product_model (product_id, model_id),
    KEY idx_phone_cover_product_models_model (model_id, is_active)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
    `CREATE TABLE IF NOT EXISTS phone_cover_page_settings (
    id TINYINT NOT NULL,
    hero_badge VARCHAR(191) NOT NULL DEFAULT 'Phone Cover Studio',
    hero_title VARCHAR(255) NOT NULL DEFAULT 'Design Your Phone Cover',
    hero_description TEXT NULL,
    instructions_title VARCHAR(191) NOT NULL DEFAULT 'Special Instructions',
    instructions_text TEXT NULL,
    max_upload_mb INT NOT NULL DEFAULT 10,
    min_image_width INT NOT NULL DEFAULT 1200,
    min_image_height INT NOT NULL DEFAULT 1600,
    is_enabled TINYINT(1) NOT NULL DEFAULT 1,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  ];

  const main = async () => {
    const connection = await mysql.createConnection({
      host: process.env.DB_HOST,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
    });

    try {
      for (const [table, tableColumns] of Object.entries(columns)) {
        const [existingRows] = await connection.execute(
          `SELECT COLUMN_NAME
         FROM INFORMATION_SCHEMA.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`,
          [table],
        );
        if (existingRows.length === 0) {
          throw new Error(`Required legacy table ${table} does not exist`);
        }

        const existing = new Set(existingRows.map((row) => row.COLUMN_NAME));
        for (const [name, definition] of tableColumns) {
          if (!existing.has(name)) {
            await connection.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${name}\` ${definition}`);
          }
        }
      }

      for (const statement of createStatements) {
        await connection.query(statement);
      }

      await alignPhoneCoverReferenceColumns(connection);

      await connection.execute(
        `INSERT INTO phone_cover_page_settings
       (id, hero_description, instructions_text)
       VALUES (1, ?, ?)
       ON DUPLICATE KEY UPDATE id = VALUES(id)`,
        [
          'Choose a product, phone model and cover type, then upload your design.',
          'Upload a high-resolution image and keep important details away from the edges.',
        ],
      );

      console.log('Phone-cover catalog migration completed.');
    } finally {
      await connection.end();
    }
  };

  main().catch((error) => {
    console.error('Phone-cover catalog migration failed:', error.message);
    process.exitCode = 1;
  });
}

// Product image maintenance
function runImageGenerator(args) {
  // With no arguments, report projected savings. --apply publishes files and the manifest.
  const { createHash } = require('node:crypto');
  const fs = require('node:fs/promises');
  const path = require('node:path');
  const mysql = require('mysql2/promise');
  const sharp = require('sharp');
  const { productImages } = storefrontProductSupport;
  const { localProductImage, manifestPath, variantDirectory } = imageVariantSupport;

  const widths = [320, 640, 960, 1280];
  const quality = 82;
  const maxPixels = 40_000_000;
  const maxBytes = 25 * 1024 * 1024;

  async function run(apply) {
    require('dotenv').config({ quiet: true });
    const db = await mysql.createConnection({
      host: process.env.DB_HOST,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      connectTimeout: 5000,
    });
    let rows;
    try {
      [rows] = await db.query('SELECT images, image_url FROM products WHERE is_active = 1');
    } finally {
      await db.end();
    }

    const sources = new Set(rows.flatMap(productImages).map(localProductImage).filter(Boolean));
    if (apply) await fs.mkdir(variantDirectory, { recursive: true });
    const manifest = {};
    const report = { sources: sources.size, optimized: 0, skipped: 0, missing: 0, originalBytes: 0, cardBytes: 0 };

    for (const file of sources) {
      const sourcePath = path.join(__dirname, 'uploads', 'catalog', file);
      try {
        const stats = await fs.lstat(sourcePath);
        if (!stats.isFile() || stats.size > maxBytes) {
          report.skipped++;
          continue;
        }
        const source = await fs.readFile(sourcePath);
        const metadata = await sharp(source, { limitInputPixels: maxPixels }).metadata();
        if (!['jpeg', 'png', 'webp'].includes(metadata.format) || (metadata.pages ?? 1) > 1) {
          report.skipped++;
          continue;
        }

        const originalWidth = metadata.autoOrient.width;
        const targetWidths = new Set(widths.map((width) => Math.min(width, originalWidth)));
        const fingerprint = createHash('sha256').update(`webp-rotate-q${quality}-v1`).update(source).digest('hex').slice(0, 24);
        const variants = [];
        let cardBytes;
        for (const width of targetWidths) {
          const buffer = await sharp(source, { limitInputPixels: maxPixels })
            .rotate().resize({ width, withoutEnlargement: true }).webp({ quality }).toBuffer();
          if (buffer.length >= source.length) continue;
          const filename = `${fingerprint}-${width}.webp`;
          if (apply) {
            const target = path.join(variantDirectory, filename);
            await fs.writeFile(`${target}.${process.pid}.tmp`, buffer);
            await fs.rename(`${target}.${process.pid}.tmp`, target);
          }
          variants.push({ width, url: `/uploads/product-variants/${filename}` });
          if (width <= 640) cardBytes = buffer.length;
        }

        if (variants.length === 0) {
          report.skipped++;
          continue;
        }
        const largestTarget = Math.min(widths.at(-1), originalWidth);
        if (variants.at(-1).width < largestTarget) {
          variants.push({ width: originalWidth, url: `/uploads/${file}` });
        }
        manifest[file] = variants;
        report.optimized++;
        report.originalBytes += source.length;
        report.cardBytes += cardBytes ?? source.length;
      } catch (error) {
        if (error.code === 'ENOENT') report.missing++;
        else if (!error.code) report.skipped++;
        else throw error;
      }
    }

    if (apply) {
      const temporaryManifest = `${manifestPath}.${process.pid}.tmp`;
      await fs.writeFile(temporaryManifest, JSON.stringify(manifest), { mode: 0o600 });
      await fs.rename(temporaryManifest, manifestPath);
    }
    console.log(JSON.stringify({ mode: apply ? 'apply' : 'dry-run', ...report }));
  }

  if (args.some((arg) => arg !== '--apply')) {
    console.error('Usage: npm run images:generate [-- --apply]');
    process.exitCode = 1;
  } else {
    run(args.includes('--apply')).catch((error) => {
      console.error('Product image generation failed:', error.code || error.name);
      process.exitCode = 1;
    });
  }
}

// Regression tests run only through npm test.
function registerTests() {
  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");

    function migrationFixture() {
      const ledger = new Map();
      const columns = new Set(["phone_brands.slug"]);
      const indexes = new Map([["orders.uq_orders_razorpay_payment", "payment_id"]]);
      const writes = [];
      const state = { duplicate: false, failLedger: "", locked: false, released: 0 };
      const connection = {
        async query(sql, values = []) {
          if (sql.startsWith("SELECT GET_LOCK(")) {
            assert.equal(state.locked, false);
            state.locked = true;
            return [[{ acquired: 1 }]];
          }
          assert.equal(state.locked, true);
          if (sql.startsWith("SELECT RELEASE_LOCK(")) {
            state.locked = false;
            return [[{ released: 1 }]];
          }
          if (sql.startsWith("SELECT filename, checksum")) {
            return [[...ledger].map(([filename, checksum]) => ({ filename, checksum }))];
          }
          if (sql.startsWith("SELECT 1 AS found FROM orders")) {
            return [state.duplicate ? [{ found: 1 }] : []];
          }
          if (sql.startsWith("SELECT 1 AS present")) return [columns.has(values.join(".")) ? [{ present: 1 }] : []];
          if (sql.startsWith("SELECT COLUMN_TYPE")) return [[{
            COLUMN_TYPE: "varchar(36)", CHARACTER_SET_NAME: "utf8mb4", COLLATION_NAME: "utf8mb4_unicode_ci",
            IS_NULLABLE: values[1] === "cover_type_id" ? "YES" : "NO",
          }]];
          if (sql.startsWith("SELECT NON_UNIQUE")) {
            const field = indexes.get(values.join("."));
            return [field ? [{ non_unique: 0, column_name: field, prefix_length: null }] : []];
          }
          if (sql.startsWith("INSERT INTO designhive_schema_migrations")) {
            if (values[0] === state.failLedger) throw Object.assign(new Error("Private fixture detail"), { code: "ER_LOCK_WAIT_TIMEOUT" });
            ledger.set(...values);
            return [{ affectedRows: 1 }];
          }
          const table = /^ALTER TABLE (\w+)/.exec(sql)?.[1];
          for (const [, field] of sql.matchAll(/ADD COLUMN (\w+)/g)) columns.add(table + "." + field);
          for (const [, name, field] of sql.matchAll(/ADD UNIQUE KEY (\w+) \((\w+)\)/g)) indexes.set(table + "." + name, field);
          assert.doesNotMatch(sql, /\bDROP\s+(TABLE|INDEX)\b|^SHOW CREATE TABLE|ADD COLUMN IF NOT EXISTS/i);
          writes.push(sql);
          return [{ affectedRows: 1 }];
        },
        release() { state.released += 1; },
        destroy() { assert.fail("The fixture acknowledged the lock release"); },
      };
      return { db: { async getConnection() { return connection; } }, ledger, state, writes, indexes };
    }

    test("startup applies all forward migrations once and adopts existing additive schema changes", async () => {
      const f = migrationFixture();
      await applyStartupMigrations(f.db);
      assert.deepEqual([...f.ledger.keys()], [
        "20261112_create_whatsapp_notification_outbox.sql",
        "20261119_create_ad_banners.sql",
        "20261124_create_phone_cover_catalog.sql",
        "20261128_add_product_combo_items.sql",
        "20261201_payment_checkout.sql",
        "20261201_private_customer_photos.sql",
        "20261201_session_revocation.sql",
        "20261206_add_coupon_start_date.sql",
        "20261206_coupon_checkout_suggestions.sql",
      ]);
      assert.ok(f.writes.some((sql) => /order_id varchar\(36\) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL/.test(sql)));
      assert.ok(f.writes.some((sql) => sql.includes("ADD UNIQUE KEY uq_orders_razorpay_order")));
      assert.ok(f.writes.every((sql) => !sql.includes("ADD UNIQUE KEY uq_orders_razorpay_payment")));
      assert.ok(f.writes.every((sql) => !/^ALTER TABLE phone_brands +.*ADD COLUMN slug/.test(sql)));
      assert.ok(f.writes.includes("ALTER TABLE coupons ADD COLUMN valid_from DATE NULL"));
      assert.ok(f.writes.includes("ALTER TABLE coupons ADD COLUMN show_on_checkout TINYINT(1) NOT NULL DEFAULT 0"));
      f.writes.length = 0;
      await applyStartupMigrations(f.db);
      assert.ok(f.writes.every((sql) => sql.startsWith("CREATE TABLE IF NOT EXISTS designhive_schema_migrations")));
      assert.equal(f.state.released, 2);
    });

    test("startup can resume after a migration writes DDL then fails before recording its ledger row", async () => {
      const f = migrationFixture();
      const migration = "20261128_add_product_combo_items.sql";
      f.state.failLedger = migration;
      await assert.rejects(applyStartupMigrations(f.db), { message: "Database migration failed in " + migration + " (ER_LOCK_WAIT_TIMEOUT)" });
      assert.equal(f.ledger.has(migration), false);
      f.state.failLedger = "";
      await applyStartupMigrations(f.db);
      assert.equal(f.writes.filter((sql) => sql.startsWith("ALTER TABLE products")).length, 1);
      assert.equal(f.ledger.size, 9);
      assert.equal(f.state.released, 2);
    });

    test("startup stops on duplicate payment IDs before applying the payment migration", async () => {
      const f = migrationFixture();
      f.state.duplicate = true;
      await assert.rejects(applyStartupMigrations(f.db), /Duplicate order payment_id values/);
      assert.equal(f.ledger.has("20261201_payment_checkout.sql"), false);
      assert.ok(f.writes.every((sql) => !sql.includes("pending_checkouts")));
      assert.equal(f.state.released, 1);
    });

    test("startup stops on an edited recorded migration before applying other forward changes", async () => {
      const f = migrationFixture();
      f.ledger.set("20261201_session_revocation.sql", "invalid-checksum");
      await assert.rejects(applyStartupMigrations(f.db), /Applied migration has changed/);
      assert.ok(f.writes.every((sql) => sql.startsWith("CREATE TABLE IF NOT EXISTS designhive_schema_migrations")));
      assert.equal(f.state.released, 1);
    });
  }

  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");
    const { once } = require("node:events");
    const { createHmac, randomUUID } = require("node:crypto");
    const fs = require("node:fs/promises");
    const path = require("node:path");
    const { tmpdir } = require("node:os");
    const bcrypt = require("bcryptjs");
    const sharp = require("sharp");
    const jwt = require("jsonwebtoken");

    async function apiFixture(t, options = {}) {
      const env = {
        API_RATE_LIMITS_ENABLED: "true",
        JWT_SECRET: randomUUID(),
        RAZORPAY_KEY_SECRET: randomUUID(),
        RAZORPAY_WEBHOOK_SECRET: randomUUID(),
        CUSTOMER_PHOTO_SIGNING_SECRET: randomUUID(),
        WHATSAPP_APP_SECRET: randomUUID(),
        WHATSAPP_VERIFY_TOKEN: randomUUID(),
        GOOGLE_CLIENT_ID: "test-client",
        GOOGLE_CLIENT_SECRET: randomUUID(),
        WHATSAPP_DEFAULT_COUNTRY_CODE: "1",
        ...options.env,
      };
      const temp = await fs.mkdtemp(path.join(tmpdir(), "designhive-test-"));
      let server;
      t.after(async () => {
        if (server?.listening) await new Promise((resolve) => server.close(resolve));
        // This path was created by mkdtemp for this fixture.
        const parent = await fs.realpath(tmpdir());
        const target = await fs.realpath(temp);
        assert.equal(path.dirname(target), parent);
        assert.match(path.basename(target), /^designhive-test-/);
        await fs.rm(target, { recursive: true, force: true });
      });
      const uploadDirectory = path.join(temp, "uploads");
      await fs.mkdir(uploadDirectory);
      const privatePhotoDirectory = path.join(temp, ".customer-photos");
      await fs.mkdir(privatePhotoDirectory);
      const photos = new Map();
      const calls = [];
      const googleCalls = [];
      const state = { audience: env.GOOGLE_CLIENT_ID, emailVerified: true };
      const password = randomUUID();
      const hash = await bcrypt.hash(password, 4);
      const users = [
        { id: "customer-fixture", name: "Test Customer", email: "customer@example.test", role: "user", password: hash, phone: null },
        { id: "admin-fixture", name: "Test Admin", email: "admin@example.test", role: "admin", password: hash, phone: null },
        { id: "another-fixture", role: "user" },
        { id: "other-admin-fixture", role: "admin" },
      ];
      const db = options.db ?? {
        async query(sql, args = []) {
          if (sql.includes("FROM users WHERE email=?")) {
            return [users.filter((user) => user.email === args[0] &&
              (!sql.includes("role='admin'") || user.role === "admin"))];
          }
          if (sql.includes("FROM users WHERE id=?")) {
            const rows = users.filter(({ id }) => id === args[0]).map(({ password: _hash, ...profile }) => profile);
            return [rows];
          }
          if (sql.startsWith("INSERT INTO users")) {
            users.push({ id: "new-user", name: args[0], email: args[1], password: args[2], avatar_url: args[3] ?? null, role: "user" });
            return [{ affectedRows: 1 }];
          }
          if (sql.includes("FROM coupons")) return [[{ id: "fixture-coupon", code: "FIXTURE" }]];
          throw new Error("Unexpected database query in fixture");
        },
      };
      const fixtureDb = {
        async query(sql, args) {
          if (sql.startsWith("SELECT id, role, token_version, disabled_at FROM users")) {
            const row = users.find((user) => user.id === args[0]);
            return [[row ? { token_version: 0, ...row } : undefined]];
          }
          if (!options.db && sql.startsWith("INSERT INTO customer_photos")) {
            photos.set(args[0], { order_id: null });
            return [{ affectedRows: 1 }];
          }
          if (!options.db && sql.includes("FROM customer_photos")) return [[photos.get(args[0])]];
          if (sql.startsWith("SELECT role FROM users")) return [[users.find((user) => user.id === args[0])]];
          const changes = {
            "UPDATE users SET role=?": "role",
            "UPDATE users SET password=?": "password",
            "UPDATE users SET disabled_at": "disabled_at",
          };
          const entry = Object.entries(changes).find(([prefix]) => sql.startsWith(prefix));
          if (entry) {
            const user = users.find(({ id }) => id === args[1]);
            if (!user) return [{ affectedRows: 0 }];
            user[entry[1]] = args[0];
            user.token_version = (user.token_version ?? 0) + 1;
            return [{ affectedRows: 1 }];
          }
          return db.query(sql, args);
        },
        async getConnection() {
          if (db.getConnection) return db.getConnection();
          return { query: fixtureDb.query, async beginTransaction() {}, async commit() {}, async rollback() {}, release() {} };
        },
      };
      const app = createApp({
        env, db: fixtureDb, uploadDirectory,
        lookupPayment: options.lookupPayment ?? (async () => { throw new Error("Payment fixture not configured"); }),
        orderNotifications: options.notifications ?? { async enqueueForOrder() {}, kick() {} },
        otpHttp: { async post() { throw new Error("WhatsApp stub not configured for this test"); } },
        razorpay: { orders: { async create(order) {
          calls.push(order);
          return { id: "order_fixture" + (calls.length === 1 ? "" : "_" + calls.length), amount: order.amount, currency: order.currency };
        } } },
        googleHttp: {
          async post(url, data) {
            googleCalls.push(new URL(url).pathname);
            assert.equal(data.get("redirect_uri"), "postmessage");
            return { data: { id_token: "fixture-id-token" } };
          },
          async get(url) {
            googleCalls.push(new URL(url).pathname);
            return { data: { aud: state.audience, email_verified: state.emailVerified, name: "OAuth Fixture", email: "OAUTH@example.test" } };
          },
        },
      });
      server = app.listen(0, "127.0.0.1");
      await once(server, "listening");
      const base = `http://127.0.0.1:${server.address().port}`;
      return {
        env, users, password, calls, googleCalls, state, uploadDirectory, privatePhotoDirectory, processPaymentEvent: app.locals.processPaymentEvent,
        userToken: jwt.sign({ id: users[0].id, role: users[0].role }, env.JWT_SECRET),
        async request(route, { json, body, method = json === undefined && body === undefined ? "GET" : "POST", token, headers } = {}) {
          const requestHeaders = new Headers(headers);
          if (token) requestHeaders.set("Authorization", `Bearer ${token}`);
          if (json !== undefined) requestHeaders.set("Content-Type", "application/json");
          const res = await fetch(base + route, {
            method, headers: requestHeaders, body: json === undefined ? body : JSON.stringify(json), redirect: "error",
          });
          const bytes = Buffer.from(await res.arrayBuffer());
          return {
            status: res.status, headers: res.headers, bytes,
            json: () => JSON.parse(bytes.toString("utf8")),
          };
        },
      };
    }

    test("HTTP customer and admin login, JWT and registration preserve valid flows and hide the hash", async (t) => {
      const { request, password, users } = await apiFixture(t);
      const customer = { email: users[0].email, password };
      const login = await request("/api/auth/login", { json: customer });
      assert.equal(login.status, 200);
      const result = login.json();
      assert.equal(result.user.id, users[0].id);
      assert.equal(Object.hasOwn(result.user, "password"), false, "password hashes must not be returned");
      const me = await request("/api/auth/me", { token: result.token });
      assert.equal(me.status, 200);
      assert.equal(me.json().id, users[0].id);
      assert.equal((await request("/api/auth/me")).status, 401);
      assert.equal((await request("/api/auth/me", { token: "invalid-fixture-token" })).status, 401);

      const admin = { email: users[1].email, password };
      const staff = await request("/api/admin/login", { json: admin });
      assert.equal(staff.status, 200);
      assert.equal(staff.json().user.role, "admin");
      assert.equal((await request("/api/admin/coupons", { token: staff.json().token })).status, 200);

      for (const [route, json, message] of [
        ["/api/auth/login", { ...customer, password: "wrong-fixture-password" }, "Wrong password"],
        ["/api/auth/login", { ...customer, email: "missing@example.test" }, "User not found"],
        ["/api/admin/login", customer, "Admin not found"],
        ["/api/admin/login", { ...admin, password: "wrong-fixture-password" }, "Wrong password"],
        ["/api/auth/login", { email: customer.email }, "Wrong password"],
      ]) {
        const rejected = await request(route, { json });
        assert.equal(rejected.status, 400);
        assert.deepEqual(rejected.json(), { message });
      }

      const json = { name: "New Fixture", email: "new@example.test", password };
      const registered = await request("/api/auth/register", { json });
      assert.equal(registered.status, 200);
      assert.deepEqual(registered.json(), { message: "User registered successfully" });
      assert.equal(await bcrypt.compare(password, users.find((user) => user.email === json.email).password), true);
      const duplicate = await request("/api/auth/register", { json });
      assert.equal(duplicate.status, 400);
      assert.deepEqual(duplicate.json(), { message: "Email already registered" });
    });

    test("signed-in customers cannot access either admin API prefix", async (t) => {
      const { request, userToken } = await apiFixture(t);
      for (const route of ["/api/admin/coupons", "/api/admin/phone-cover/settings", "/admin/orders"]) {
        assert.equal((await request(route, { token: userToken })).status, 403);
        assert.equal((await request(route)).status, 401);
      }
    });

    test("customer tokens expire and a password change revokes existing and legacy sessions", async (t) => {
      const { request, users, password, userToken, env } = await apiFixture(t, { env: { JWT_EXPIRES_IN: "2h" } });
      const url = "/api/auth/me";
      const claims = { id: users[0].id, role: "user", tv: 0 };
      const expired = jwt.sign(claims, env.JWT_SECRET, { expiresIn: -1 });
      const old = jwt.sign({ id: users[0].id, role: "user", iat: Math.floor(Date.now() / 1000) - 10000 }, env.JWT_SECRET);
      assert.equal((await request(url, { token: expired })).status, 401);
      assert.equal((await request(url, { token: old })).status, 401);
      assert.equal((await request(url, { token: userToken })).status, 200);
      const signIn = (pw) => request("/api/auth/login", { json: { email: users[0].email, password: pw } });
      const current = (await signIn(password)).json().token;
      const decoded = jwt.decode(current);
      assert.equal(decoded.exp - decoded.iat, 7200);
      const newPassword = randomUUID();
      assert.equal((await request("/api/auth/reset-password", { json: { password: newPassword }, token: current })).status, 200);
      assert.equal((await request(url, { token: current })).status, 401);
      assert.equal((await request(url, { token: userToken })).status, 401);
      const renewed = await signIn(newPassword);
      assert.equal(renewed.status, 200);
      assert.equal(jwt.decode(renewed.json().token).tv, 1);
      assert.equal((await request(url, { token: renewed.json().token })).status, 200);
    });

    test("admin demotion and account disable revoke current sessions immediately", async (t) => {
      const { request, users, password, userToken, env } = await apiFixture(t);
      const session = (await request("/api/admin/login", { json: { email: users[1].email, password } })).json().token;
      const claims = jwt.decode(session);
      assert.equal(claims.exp - claims.iat, 28800);
      const administrator = jwt.sign({ id: "other-admin-fixture", role: "admin", tv: 0 }, env.JWT_SECRET, { expiresIn: "8h" });
      assert.equal((await request("/api/admin/coupons", { token: session })).status, 200);
      assert.equal((await request("/api/admin/users/admin-fixture/toggle-admin", { token: administrator, method: "PATCH", json: {} })).status, 200);
      assert.equal((await request("/api/admin/coupons", { token: session })).status, 401);
      const customer = await request("/api/auth/login", { json: { email: users[1].email, password } });
      assert.equal(customer.status, 200);
      assert.equal((await request("/api/admin/coupons", { token: customer.json().token })).status, 403);
      assert.equal((await request("/api/admin/users/customer-fixture/disabled", { token: administrator, method: "PATCH", json: { disabled: true } })).status, 200);
      assert.equal((await request("/api/auth/me", { token: userToken })).status, 401);
      assert.equal((await request("/api/auth/login", { json: { email: users[0].email, password } })).status, 403);
    });

    test("customer orders, admin orders, and invoices share an order reference and keep invoice access restricted", async (t) => {
      const order = {
        id: "01234567-1000-4000-8000-000089abcdef",
        user_id: "customer-fixture",
        created_at: new Date("2026-12-01T10:00:00Z"),
        payment_method: "cod",
        final_amount: 100,
      };
      const { request, env, userToken } = await apiFixture(t, {
        db: {
          async query(sql, args = []) {
            if (sql.includes("FROM orders o")) return [[order]];
            if (sql.includes("FROM orders WHERE user_id=?")) return [args[0] === order.user_id ? [order] : []];
            if (sql.includes("FROM orders WHERE id=?")) {
              assert.match(sql, /user_id=\? OR \? = 1/);
              const [id, userId, isAdmin] = args;
              return [id === order.id && (userId === order.user_id || isAdmin === 1) ? [order] : []];
            }
            if (sql.includes("FROM order_items")) return [[]];
            throw new Error("Unexpected database query in order reference fixture");
          },
        },
      });
      const admin = jwt.sign({ id: "admin-fixture", role: "admin" }, env.JWT_SECRET);
      const other = jwt.sign({ id: "another-fixture", role: "user" }, env.JWT_SECRET);
      const expected = "ORD-20261201-01234567";
      const customerOrders = await request("/api/orders", { token: userToken });
      const adminOrders = await request("/admin/orders", { token: admin });
      assert.equal(customerOrders.status, 200);
      assert.equal(adminOrders.status, 200);
      assert.equal(customerOrders.json()[0].order_number, expected);
      assert.equal(adminOrders.json()[0].order_number, expected);
      const invoice = "/api/orders/" + order.id + "/invoice";
      for (const token of [userToken, admin]) {
        const response = await request(invoice, { token });
        assert.equal(response.status, 200);
        assert.ok(response.bytes.toString().includes("Order #" + expected));
        assert.match(response.bytes.toString(), /No\. 01234567/);
      }
      assert.equal((await request(invoice, { token: other })).status, 404);
    });

    test("HTTP order tracking preserves arrays and restricts them to the customer or an admin", async (t) => {
      const event = { order_id: "order-owned-by-fixture", status: "pending" };
      const { request, env, userToken } = await apiFixture(t, {
        db: {
          async query(sql, [orderId, role, userId]) {
            assert.match(sql, /EXISTS \(SELECT 1 FROM orders o WHERE o.id = t.order_id AND o.user_id = \?\)/);
            const visible = orderId === event.order_id && (role === "admin" || userId === "customer-fixture");
            return [visible ? [event] : []];
          },
        },
      });
      const url = "/api/orders/" + event.order_id + "/tracking";
      const other = jwt.sign({ id: "another-fixture", role: "user" }, env.JWT_SECRET);
      const admin = jwt.sign({ id: "admin-fixture", role: "admin" }, env.JWT_SECRET);
      assert.equal((await request(url)).status, 401);
      assert.deepEqual((await request(url, { token: userToken })).json(), [event]);
      assert.deepEqual((await request(url, { token: other })).json(), []);
      assert.deepEqual((await request(url, { token: admin })).json(), [event]);
    });

    test("HTTP Google code exchange works with the mocked provider and rejects invalid claims", async (t) => {
      const { request, users, state, googleCalls } = await apiFixture(t);
      const json = { code: "fixture-oauth-code" };
      const first = await request("/api/auth/google", { json });
      assert.equal(first.status, 200);
      assert.equal(first.json().user.email, "oauth@example.test");
      assert.deepEqual(googleCalls, ["/token", "/tokeninfo"]);
      assert.equal((await request("/api/auth/me", { token: first.json().token })).status, 200);
      assert.equal((await request("/api/auth/google", { json })).status, 200);
      assert.equal(users.filter((user) => user.email === "oauth@example.test").length, 1);
      state.audience = "other-client";
      const wrongAudience = await request("/api/auth/google", { json });
      assert.equal(wrongAudience.status, 400);
      assert.equal(wrongAudience.json().message, "Invalid Google token");
      state.audience = "test-client";
      state.emailVerified = false;
      const unverified = await request("/api/auth/google", { json });
      assert.equal(unverified.status, 400);
      assert.equal(unverified.json().message, "Google account email is not verified");
    });

    async function pngFixture() {
      return sharp({ create: { width: 1, height: 1, channels: 3, background: "#fff" } }).png().toBuffer();
    }

    function photoForm(bytes, type = "image/png", name = "fixture.png") {
      const form = new FormData();
      form.append("image", new Blob([bytes], { type }), name);
      return form;
    }

    test("HTTP guest uploads preserve the URL contract and quota blocks writes to disk", async (t) => {
      const { request, privatePhotoDirectory } = await apiFixture(t);
      const image = await pngFixture();
      for (let i = 0; i < 60; i += 1) {
        const response = await request("/api/upload", { body: photoForm(image) });
        assert.equal(response.status, 200);
        const { imageUrl } = response.json();
        const url = new URL(imageUrl);
        assert.equal(url.origin, "http://api.thedesignhive.tech");
        assert.match(url.pathname, /^\/api\/customer-photos\/[\da-f-]+\.png$/i);
        if (i === 0) assert.deepEqual((await request(url.pathname + url.search)).bytes, image);
      }
      const files = (await fs.readdir(privatePhotoDirectory).then((files) => files.filter((name) => name !== ".staging"))).sort();
      assert.equal(files.length, 60);
      const blocked = await request("/api/upload", { body: photoForm(image) });
      assert.equal(blocked.status, 429);
      assert.deepEqual(blocked.json(), { message: "Too many photo uploads. Please try again later." });
      assert.ok(Number(blocked.headers.get("retry-after")) > 0);
      assert.deepEqual((await fs.readdir(privatePhotoDirectory).then((files) => files.filter((name) => name !== ".staging"))).sort(), files);
      assert.deepEqual(await fs.readdir(path.join(privatePhotoDirectory, ".staging")), []);
    });

    test("HTTP uploads reject oversized, unsupported and malformed files without publishing them", async (t) => {
      const { request, privatePhotoDirectory } = await apiFixture(t);
      for (const [status, body] of [
        [415, photoForm(Buffer.from("text fixture"), "text/plain", "fixture.txt")],
        [415, photoForm(Buffer.from("invalid image fixture"))],
        [413, photoForm(Buffer.alloc(10 * 1024 * 1024 + 1))],
        [400, new FormData()],
      ]) {
        const response = await request("/api/upload", { body });
        assert.equal(response.status, status);
        assert.deepEqual(Object.keys(response.json()), ["message"]);
        assert.deepEqual(await fs.readdir(privatePhotoDirectory).then((files) => files.filter((name) => name !== ".staging")), []);
      }
      const malformed = await request("/api/upload", {
        body: "--fixture-boundary\r\n",
        headers: { "Content-Type": "multipart/form-data; boundary=fixture-boundary" },
      });
      assert.equal(malformed.status, 400);
      assert.deepEqual(Object.keys(malformed.json()), ["message"]);
      assert.deepEqual(await fs.readdir(privatePhotoDirectory).then((files) => files.filter((name) => name !== ".staging")), []);
      assert.deepEqual(await fs.readdir(path.join(privatePhotoDirectory, ".staging")), []);
    });

    test("HTTP upload accepts and serves fixture images in the supported raster formats", async (t) => {
      const { request } = await apiFixture(t);
      const png = await pngFixture();
      for (const [format, extension, mime] of [
        ["jpeg", "jpg", "image/jpeg"],
        ["png", "png", "image/png"],
        ["webp", "webp", "image/webp"],
        ["gif", "gif", "image/gif"],
        ["avif", "avif", "image/avif"],
      ]) {
        const image = await sharp(png).toFormat(format).toBuffer();
        const uploaded = await request("/api/upload", { body: photoForm(image, mime, "fixture." + extension) });
        assert.equal(uploaded.status, 200, format);
        const location = new URL(uploaded.json().imageUrl);
        assert.equal(path.extname(location.pathname), "." + extension);
        assert.deepEqual((await request(location.pathname + location.search)).bytes, image);
      }
    });

    async function paymentFixture(t) {
      const fixtureCoupon = { id: "fixture-coupon", code: "FIXTURE", discount_type: "fixed", discount_value: 0,
        usage_limit: 10, used_count: 0, is_active: 1 };
      const state = {
        photos: {}, orders: [], pending: {}, events: {}, stock: 20, couponUses: 0, otpUses: 0, notifications: 0, rollbacks: 0,
        coupons: { [fixtureCoupon.id]: fixtureCoupon },
      };
      const today = new Date(Date.now() + 330 * 60_000).toISOString().slice(0, 10);
      const isCurrentCoupon = (coupon) => coupon?.is_active &&
        (!coupon.valid_from || coupon.valid_from <= today) && (!coupon.valid_until || coupon.valid_until >= today);
      let queue = Promise.resolve();
      async function lock() {
        const previous = queue;
        let unlock;
        queue = new Promise((resolve) => { unlock = resolve; });
        await previous;
        return unlock;
      }
      function query(current, sql, args = []) {
        if (sql.startsWith("INSERT INTO customer_photos")) { current.photos[args[0]] = { order_id: null }; return [{ affectedRows: 1 }]; }
        if (sql.includes("FROM customer_photos")) {
          const photo = current.photos[args[0]];
          return [[photo ? { ...photo, user_id: current.orders.find((order) => order.id === photo.order_id)?.user_id } : undefined]];
        }
        if (sql.startsWith("UPDATE customer_photos")) {
          const photo = current.photos[args[1]];
          if (!photo || photo.order_id) return [{ affectedRows: 0 }];
          photo.order_id = args[0];
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("FROM products p")) return [[{ id: "fixture-product", name: "Fixture case", stock: current.stock, price: 100, category: "frames" }]];
        if (sql.includes("FROM coupons WHERE UPPER(code)")) {
          assert.match(sql, /valid_from IS NULL OR DATE\(valid_from\) <= DATE\(UTC_TIMESTAMP\(\) \+ INTERVAL 330 MINUTE\)/);
          assert.match(sql, /valid_until IS NULL OR valid_until >= DATE\(UTC_TIMESTAMP\(\) \+ INTERVAL 330 MINUTE\)/);
          const coupon = Object.values(current.coupons).find(({ code }) => code.toUpperCase() === args[0]);
          return [[isCurrentCoupon(coupon) ? coupon : undefined]];
        }
        if (sql.includes("WHERE show_on_checkout = 1")) {
          assert.match(sql, /valid_from IS NULL OR DATE\(valid_from\) <= DATE\(/);
          assert.match(sql, /valid_until IS NULL OR valid_until >= DATE\(/);
          assert.match(sql, /usage_limit IS NULL OR usage_limit = 0 OR COALESCE\(used_count, 0\) < usage_limit/);
          assert.match(sql, /COALESCE\(min_order_amount, 0\) <= \?/);
          return [Object.values(current.coupons)
            .filter((coupon) => coupon.show_on_checkout === 1 && isCurrentCoupon(coupon) &&
              (!coupon.usage_limit || Number(coupon.used_count ?? 0) < coupon.usage_limit) &&
              Number(coupon.min_order_amount) <= args[0])
            .map(({ code, description, discount_type, discount_value, min_order_amount, max_discount }) =>
              ({ code, description, discount_type, discount_value, min_order_amount, max_discount }))];
        }
        if (sql.includes("FROM coupons ORDER BY")) return [Object.values(current.coupons)];
        if (sql.includes("FROM coupons WHERE id")) return [[current.coupons[args[0]]]];
        if (sql.startsWith("INSERT INTO coupons SET")) {
          const coupon = args[0];
          current.coupons[coupon.id] = { used_count: 0, ...coupon };
          return [{ affectedRows: 1 }];
        }
        if (sql.startsWith("UPDATE coupons SET ?")) {
          Object.assign(current.coupons[args[1]], args[0]);
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("SELECT id, expires_at FROM phone_otps")) return [[current.otpUses ? undefined : { id: "otp-fixture", expires_at: new Date(Date.now() + 60_000) }]];
        if (sql.includes("FROM pending_checkouts WHERE otp_id")) return [[Object.values(current.pending).find((row) => row.otp_id === args[0])]];
        if (sql.includes("INSERT INTO pending_checkouts")) {
          const [razorpay_order_id, user_id, otp_id, amount_paise, quote, snapshot_hash, provider_order] = args;
          current.pending[razorpay_order_id] = { razorpay_order_id, user_id, otp_id, amount_paise, quote, snapshot_hash, provider_order, payment_state: "pending" };
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("FROM pending_checkouts WHERE razorpay_order_id")) return [[current.pending[args[0]]]];
        if (sql.includes("FROM orders") && sql.includes("WHERE payment_id")) return [[current.orders.find((o) => o.payment_id === args[0] && o.razorpay_order_id === args[1] && o.user_id === args[2])]];
        if (sql.includes("FROM payment_events WHERE payment_id")) return [[Object.values(current.events).find((e) => e.payment_id === args[0] && e.event_type === "refund.processed")]];
        if (sql.startsWith("INSERT INTO payment_events")) {
          const [event_id, event_type, payment_id, razorpay_order_id, capture_state, amount_paise, currency, refunded, payload_hash, status] = args;
          if (!current.events[event_id] && !Object.values(current.events).some((e) => e.payload_hash === payload_hash)) {
            current.events[event_id] = { event_id, event_type, payment_id, razorpay_order_id, capture_state, amount_paise, currency, refunded, payload_hash, status };
          }
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("FROM payment_events WHERE status")) return [[Object.values(current.events).find((e) => e.status === "received")]];
        if (sql.startsWith("UPDATE payment_events SET status")) { current.events[args[1]].status = args[0]; return [{ affectedRows: 1 }]; }
        if (sql.startsWith("UPDATE pending_checkouts SET payment_state =")) {
          const state = sql.includes("refund_recorded") ? "refund_recorded" : "failed";
          const row = current.pending[args[0]] ?? current.pending[args[1]] ?? Object.values(current.pending).find((p) => p.payment_id === args[0]);
          if (row) row.payment_state = state;
          return [{ affectedRows: Number(Boolean(row)) }];
        }
        if (sql.startsWith("UPDATE pending_checkouts SET payment_id")) {
          Object.assign(current.pending[args[3]], { payment_id: args[0], completed_order_id: args[1], result: args[2], payment_state: "completed" });
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("UPDATE phone_otps")) { current.otpUses += 1; return [{ affectedRows: 1 }]; }
        if (sql.includes("UPDATE products SET stock")) { current.stock -= args[0]; return [{ affectedRows: 1 }]; }
        if (sql.includes("UPDATE coupons SET used_count")) {
          assert.match(sql, /usage_limit IS NULL OR usage_limit = 0 OR COALESCE\(used_count, 0\) < usage_limit/);
          const coupon = current.coupons[args[0]];
          if (!coupon || Number(coupon.usage_limit) > 0 && Number(coupon.used_count) >= Number(coupon.usage_limit)) {
            return [{ affectedRows: 0 }];
          }
          coupon.used_count = Number(coupon.used_count ?? 0) + 1;
          current.couponUses += 1;
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("INSERT INTO order_items")) return [{ affectedRows: 1 }];
        if (sql.includes("INSERT INTO orders")) {
          const [id, user_id, subtotal, tax, shipping_charge, discount, final_amount, payment_method, , payment_id, razorpay_order_id] = args;
          current.orders.push({ id, user_id, subtotal, tax, shipping_charge, discount, final_amount, payment_method, payment_id, razorpay_order_id });
          return [{ affectedRows: 1 }];
        }
        if (sql.includes("FROM users")) return [[{ name: "Fixture Customer", email: "fixture@example.test", phone: "12025550123" }]];
        throw new Error("Unexpected payment fixture query");
      }
      const db = {
        async query(sql, args) {
          const unlock = await lock();
          try { return query(state, sql, args); } finally { unlock(); }
        },
        async getConnection() {
          let draft, saved, unlock;
          return {
            async beginTransaction() { unlock = await lock(); draft = structuredClone(state); },
            async query(sql, args) {
              if (sql.startsWith("SAVEPOINT")) { saved = structuredClone(draft); return; }
              if (sql.startsWith("ROLLBACK TO SAVEPOINT")) { draft = saved; return; }
              return query(draft, sql, args);
            },
            async commit() { Object.assign(state, draft); },
            async rollback() { state.rollbacks += 1; },
            release() { unlock(); },
            async enqueue() { draft.notifications += 1; },
          };
        },
      };
      const capture = { id: "pay_fixture", order_id: "order_fixture", status: "captured", currency: "INR", amount: 26600 };
      const provider = { unavailable: false };
      const api = await apiFixture(t, {
        db,
        async lookupPayment() {
          if (provider.unavailable) throw new Error("Provider fixture unavailable");
          return { ...capture };
        },
        notifications: { async enqueueForOrder(c, data) { assert.equal(data.customer_whatsapp_consent, true); await c.enqueue(); }, kick() {} },
      });
      const cart = {
        items: [{ productId: "fixture-product", quantity: 2, price: 1 }], coupon: "FIXTURE",
        shipping_address: { phone: "12025550123", full_name: "Fixture Customer", whatsapp_consent: true }, payment_method: "online",
      };
      const initiate = (method = "online") => api.request("/api/create-razorpay-order", { token: api.userToken, json: { ...cart, payment_method: method } });
      const signature = createHmac("sha256", api.env.RAZORPAY_KEY_SECRET).update("order_fixture|pay_fixture").digest("hex");
      const callback = { razorpay_payment_id: capture.id, razorpay_order_id: capture.order_id, razorpay_signature: signature };
      const complete = () => api.request("/api/checkout", { token: api.userToken, json: { payment_id: callback.razorpay_payment_id, razorpay_order_id: callback.razorpay_order_id, razorpay_signature: signature } });
      const webhook = async (eventId, overrides = {}, type = "payment.captured", signed = true) => {
        const payment = { ...capture, ...overrides };
        const body = JSON.stringify({ event: type, payload: { payment: { entity: payment }, order: { entity: { id: payment.order_id } } } });
        const headers = {
          "Content-Type": "application/json", "X-Razorpay-Event-Id": eventId,
          "X-Razorpay-Signature": signed ? createHmac("sha256", api.env.RAZORPAY_WEBHOOK_SECRET).update(body).digest("hex") : "invalid",
        };
        return api.request("/api/payments/razorpay/webhook", { body, headers });
      };
      return { ...api, state, today, capture, cart, provider, callback, initiate, complete, webhook };
    }

    test("HTTP payment initiation, checkout and signature callback retain their contracts with mocks", async (t) => {
      const f = await paymentFixture(t);
      assert.equal((await f.request("/api/create-razorpay-order", { json: f.cart })).status, 401);
      assert.equal((await f.request("/api/create-razorpay-order", { token: f.userToken, json: { amount: 1 } })).status, 400);
      assert.equal((await f.request("/api/checkout", { token: f.userToken, json: {} })).status, 400);
      assert.equal((await f.request("/api/verify-payment", { json: { ...f.callback, razorpay_signature: "invalid" } })).status, 400);
      assert.deepEqual((await f.request("/api/verify-payment", { json: f.callback })).json(), { success: true });
      const initiation = await f.initiate();
      assert.equal(initiation.status, 200);
      assert.deepEqual(initiation.json(), { id: "order_fixture", amount: 26600, currency: "INR" });
      assert.equal((await f.initiate()).json().id, "order_fixture");
      assert.equal(f.calls.length, 1);
      for (const [key, value] of [["status", "authorized"], ["currency", "USD"], ["order_id", "order_other_fixture"], ["amount_refunded", 100]]) {
        const original = f.capture[key];
        f.capture[key] = value;
        const rejected = await f.complete();
        f.capture[key] = original;
        assert.equal(rejected.status, 400);
        assert.deepEqual(rejected.json(), { message: "Payment could not be confirmed" });
      }
      f.capture.amount = 26500;
      assert.match((await f.complete()).json().message, /does not match/);
      assert.equal(f.state.otpUses, 0);
      f.capture.amount = 26600;
      f.provider.unavailable = true;
      assert.equal((await f.complete()).status, 503);
      f.provider.unavailable = false;
      const first = await f.complete();
      const second = await f.complete();
      assert.equal(first.status, 200);
      assert.deepEqual(second.json(), first.json());
      assert.equal(first.json().final_amount, 266);
      assert.equal(first.headers.get("ratelimit"), null);
      assert.equal(f.state.orders.length, 1);
      assert.equal(f.state.stock, 18);
      assert.equal(f.state.couponUses, 1);
      assert.equal(f.state.otpUses, 1);
      assert.equal(f.state.notifications, 1);
    });

    test("five concurrent callbacks share one order and one transaction of checkout effects", async (t) => {
      const f = await paymentFixture(t);
      assert.equal((await f.initiate()).status, 200);
      const outcomes = await Promise.all(Array.from({ length: 5 }, () => f.complete()));
      for (const outcome of outcomes) {
        assert.equal(outcome.status, 200);
        assert.equal(outcome.json().order_id, outcomes[0].json().order_id);
      }
      assert.deepEqual([f.state.orders.length, f.state.stock, f.state.couponUses, f.state.otpUses, f.state.notifications], [1, 18, 1, 1, 1]);
    });

    test("partial and COD use the same existing server pricing", async (t) => {
      const f = await paymentFixture(t);
      assert.equal((await f.initiate("partial")).json().amount, 13300);
      f.capture.amount = 13300;
      const partial = await f.complete();
      assert.equal(partial.status, 200);
      assert.deepEqual([partial.json().prepaid_amount, partial.json().cod_amount], [133, 133]);
      f.provider.unavailable = true;
      const cod = await f.request("/api/checkout", { token: f.userToken, json: { ...f.cart, payment_method: "cod" } });
      assert.equal(cod.status, 200);
      assert.equal(cod.json().cod_amount, 266);
    });

    test("admin fixed coupon settings apply to the cart and one successful checkout", async (t) => {
      const f = await paymentFixture(t);
      const token = jwt.sign({ id: f.users[1].id, role: "admin" }, f.env.JWT_SECRET);
      const endpoint = "/api/admin/coupons";
      const settings = { code: " save35 ", discount_type: "fixed", discount_value: 60,
        min_order_amount: 200, max_discount: 35, usage_limit: 1, description: "Welcome offer" };
      for (const invalid of [
        { discount_type: "percentage", discount_value: 101 },
        { usage_limit: 1.5 },
        { valid_from: "2026-03-01", valid_until: "2026-02-28" },
        { valid_until: "2026-02-30" },
      ]) {
        assert.equal((await f.request(endpoint, { token, json: { ...settings, ...invalid } })).status, 400);
      }

      const created = await f.request(endpoint, { token, json: settings });
      assert.equal(created.status, 200);
      const { id } = created.json();
      const apply = (subtotal) => f.request("/api/coupons/apply", { json: { code: " save35 ", subtotal } });
      assert.match((await apply(199.99)).json().message, /minimum order of ₹200/);
      assert.equal((await apply(200)).json().code, "SAVE35");
      assert.equal(f.state.coupons[id].used_count, 0);

      f.cart.coupon = "SAVE35";
      f.cart.coupons = ["save35", "SAVE35"];
      assert.equal((await f.initiate()).json().amount, 22820);
      f.capture.amount = 22820;
      const cod = await f.request("/api/checkout", { token: f.userToken, json: { ...f.cart, payment_method: "cod" } });
      assert.equal(cod.status, 200);
      assert.equal(cod.json().discount, 35);

      await f.webhook("evt_coupon_taken");
      assert.equal(await f.processPaymentEvent(), true);
      assert.equal(f.state.events.evt_coupon_taken.status, "review");
      assert.deepEqual([f.state.orders.length, f.state.stock, f.state.couponUses, f.state.otpUses, f.state.notifications],
        [1, 18, 1, 0, 1]);
      assert.match((await apply(200)).json().message, /redemption limit/);
      assert.equal((await f.request("/coupons/validate/SAVE35")).status, 400);

      const edited = await f.request(endpoint + "/" + id, { token, method: "PUT", json: { description: "Updated offer", used_count: 0 } });
      assert.equal(edited.status, 200);
      const coupon = (await f.request(endpoint, { token })).json().find((entry) => entry.id === id);
      assert.deepEqual([coupon.used_count, coupon.usage_limit, coupon.min_order_amount, coupon.max_discount, coupon.description],
        [1, 1, 200, 35, "Updated offer"]);
    });

    test("coupon start and end dates are inclusive and can be cleared", async (t) => {
      const f = await paymentFixture(t);
      const token = jwt.sign({ id: f.users[1].id, role: "admin" }, f.env.JWT_SECRET);
      const endpoint = "/api/admin/coupons";
      const created = await f.request(endpoint, { token, json: { code: "SHIP", discount_type: "free_shipping",
        valid_from: f.today, valid_until: f.today, usage_limit: 0 } });
      assert.equal(created.status, 200);
      const { id } = created.json();
      const validate = () => f.request("/coupons/validate/SHIP");
      const update = (json) => f.request(endpoint + "/" + id, { token, method: "PUT", json });
      assert.equal((await validate()).json().discount_value, 0);
      assert.equal((await update({ valid_from: "9999-12-31", valid_until: null })).status, 200);
      assert.equal((await validate()).status, 404);
      assert.equal((await update({ valid_from: null, valid_until: "2000-01-01" })).status, 200);
      assert.equal((await validate()).status, 404);
      assert.equal((await update({ valid_until: null })).status, 200);
      assert.equal((await validate()).json().valid_until, null);
    });

    test("checkout suggestions expose only admin-selected coupons the order can use", async (t) => {
      const f = await paymentFixture(t);
      const token = jwt.sign({ id: f.users[1].id, role: "admin" }, f.env.JWT_SECRET);
      const endpoint = "/api/admin/coupons";
      const offer = { code: "SUGGESTED", description: "Welcome offer", discount_type: "fixed", discount_value: 35,
        min_order_amount: 200, max_discount: null };
      const created = await f.request(endpoint, { token, json: { ...offer, usage_limit: 1 } });
      assert.equal(created.status, 200);
      const { id } = created.json();
      const suggestions = (subtotal = 200) => f.request("/api/coupons/suggestions?subtotal=" + subtotal);
      const update = (show_on_checkout, authToken = token) =>
        f.request(endpoint + "/" + id, { token: authToken, method: "PUT", json: { show_on_checkout } });

      assert.equal(f.state.coupons[id].show_on_checkout, 0);
      assert.deepEqual((await suggestions()).json(), []);
      assert.equal((await update(true, f.userToken)).status, 403);
      assert.equal((await update("yes")).status, 400);
      assert.equal((await update(true)).status, 200);
      assert.equal((await suggestions(-1)).status, 400);
      assert.deepEqual((await suggestions(199.99)).json(), []);

      for (const [code, different] of [
        ["HIDDEN", { show_on_checkout: 0 }],
        ["PAUSED", { is_active: 0 }],
        ["SCHEDULED", { valid_from: "9999-12-31" }],
        ["EXPIRED", { valid_until: "2000-01-01" }],
        ["EXHAUSTED", { used_count: 1 }],
      ]) {
        f.state.coupons[code] = { ...f.state.coupons[id], id: code, code, ...different };
      }
      const eligible = await suggestions();
      assert.equal(eligible.status, 200);
      assert.equal(eligible.headers.get("cache-control"), "no-store");
      assert.deepEqual(eligible.json(), [offer]);

      assert.equal((await update(false)).status, 200);
      assert.deepEqual((await suggestions()).json(), []);
      const applied = await f.request("/api/coupons/apply", { json: { code: offer.code, subtotal: 200 } });
      assert.equal(applied.status, 200);
      assert.equal(f.state.coupons[id].used_count, 0);

      assert.equal((await update(true)).status, 200);
      const order = await f.request("/api/checkout", { token: f.userToken,
        json: { ...f.cart, coupon: offer.code, payment_method: "cod" } });
      assert.equal(order.status, 200);
      assert.deepEqual((await suggestions()).json(), []);
    });

    test("Razorpay webhook authenticates raw delivery, deduplicates, and recovers capture without the browser", async (t) => {
      const f = await paymentFixture(t);
      assert.equal((await f.initiate()).status, 200);
      assert.equal((await f.webhook("evt_invalid", {}, "payment.captured", false)).status, 403);
      assert.deepEqual(f.state.events, {});
      const received = await f.webhook("evt_capture");
      assert.equal(received.status, 200);
      assert.equal(received.headers.get("ratelimit"), null);
      assert.equal((await f.webhook("evt_capture")).status, 200);
      assert.equal(Object.keys(f.state.events).length, 1);
      assert.equal(f.state.orders.length, 0);
      assert.equal(await f.processPaymentEvent(), true);
      assert.equal(f.state.events.evt_capture.status, "processed");
      assert.equal(f.state.orders.length, 1);
      assert.equal((await f.complete()).json().order_id, f.state.orders[0].id);
      assert.equal(await f.processPaymentEvent(), false);
      assert.deepEqual([f.state.stock, f.state.couponUses, f.state.otpUses], [18, 1, 1]);
    });

    test("Razorpay event reconciliation handles a bad amount, browser-first delivery, failures and refunds", async (t) => {
      const f = await paymentFixture(t);
      assert.equal((await f.initiate()).status, 200);
      assert.equal((await f.webhook("evt_mismatch", { amount: 1 })).status, 200);
      await f.processPaymentEvent();
      assert.equal(f.state.events.evt_mismatch.status, "review");
      assert.equal(f.state.orders.length, 0);
      assert.equal((await f.webhook("evt_failed", { status: "failed" }, "payment.failed")).status, 200);
      await f.processPaymentEvent();
      assert.equal(f.state.pending.order_fixture.payment_state, "failed");
      const order = await f.complete();
      assert.equal(order.status, 200);
      assert.equal((await f.webhook("evt_paid", {}, "order.paid")).status, 200);
      await f.processPaymentEvent();
      assert.equal(f.state.events.evt_paid.status, "processed");
      assert.equal((await f.webhook("evt_refund", {}, "refund.processed")).status, 200);
      await f.processPaymentEvent();
      assert.equal(f.state.pending.order_fixture.payment_state, "refund_recorded");
      assert.deepEqual([f.state.orders.length, f.state.stock, f.state.couponUses, f.state.otpUses], [1, 18, 1, 1]);
    });

    test("customer photos transition from signed guest previews to owner and admin access on webhook checkout", async (t) => {
      const f = await paymentFixture(t);
      const original = await pngFixture();
      const uploaded = await f.request("/api/upload", { body: photoForm(original) });
      assert.equal(uploaded.status, 200);
      const url = new URL(uploaded.json().imageUrl);
      const filename = url.pathname.split("/").at(-1);
      const owner = f.userToken;
      const stranger = jwt.sign({ id: "another-fixture", role: "user" }, f.env.JWT_SECRET);
      const admin = jwt.sign({ id: "admin-fixture", role: "admin" }, f.env.JWT_SECRET);
      assert.equal((await f.request(url.pathname)).status, 404);
      assert.equal((await f.request("/uploads/" + filename)).status, 404);
      assert.equal((await f.request("/api/customer-photos/%2e%2e%2f" + filename)).status, 404);
      const preview = await f.request(url.pathname + url.search);
      assert.equal(preview.status, 200);
      assert.equal(preview.headers.get("cache-control"), "private, no-store");
      assert.equal(preview.headers.get("x-content-type-options"), "nosniff");
      assert.deepEqual(preview.bytes, original);
      const expires = String(Math.floor(Date.now() / 1000) - 1);
      const signature = createHmac("sha256", f.env.CUSTOMER_PHOTO_SIGNING_SECRET)
        .update("customer-photo:" + filename + ":" + expires).digest("hex");
      assert.equal((await f.request(url.pathname + "?expires=" + expires + "&sig=" + signature)).status, 404);

      f.cart.items[0].customization = { imageUrl: url.href };
      assert.equal((await f.initiate()).status, 200);
      assert.equal((await f.webhook("evt_photo_capture")).status, 200);
      assert.equal(await f.processPaymentEvent(), true);
      assert.equal(f.state.photos[filename].order_id, f.state.orders[0].id);
      assert.equal((await f.request(url.pathname + url.search)).status, 404);
      assert.equal((await f.request(url.pathname, { token: stranger })).status, 404);
      for (const token of [owner, admin]) {
        const response = await f.request(url.pathname, { token });
        assert.equal(response.status, 200);
        assert.deepEqual(response.bytes, original);
      }
    });

    test("catalog photo uploads require an admin and are publicly readable", async (t) => {
      const f = await apiFixture(t);
      const original = await pngFixture();
      const admin = jwt.sign({ id: "admin-fixture", role: "admin" }, f.env.JWT_SECRET);
      assert.equal((await f.request("/api/admin/upload", { body: photoForm(original) })).status, 401);
      assert.equal((await f.request("/api/admin/upload", { token: f.userToken, body: photoForm(original) })).status, 403);
      const response = await f.request("/api/admin/upload", { token: admin, body: photoForm(original) });
      assert.equal(response.status, 200);
      const url = new URL(response.json().imageUrl);
      assert.match(url.pathname, /^\/uploads\//);
      const published = await f.request(url.pathname);
      assert.equal(published.status, 200);
      assert.deepEqual(published.bytes, original);
    });

    test("HTTP WhatsApp webhook verifies a signed raw payload and applies no new quota", async (t) => {
      const { request, env } = await apiFixture(t);
      const query = new URLSearchParams({ "hub.mode": "subscribe", "hub.verify_token": env.WHATSAPP_VERIFY_TOKEN, "hub.challenge": "123456" });
      const challenge = await request("/api/whatsapp/webhook?" + query);
      assert.equal(challenge.status, 200);
      assert.equal(challenge.bytes.toString("utf8"), "123456");
      const body = JSON.stringify({ object: "whatsapp_business_account", entry: [] });
      const headers = { "Content-Type": "application/json" };
      assert.equal((await request("/api/whatsapp/webhook", { body, headers })).status, 403);
      headers["X-Hub-Signature-256"] = "sha256=" + createHmac("sha256", env.WHATSAPP_APP_SECRET).update(body).digest("hex");
      const accepted = await request("/api/whatsapp/webhook", { body, headers });
      assert.equal(accepted.status, 200);
      assert.equal(accepted.headers.get("ratelimit"), null);
    });

    test("HTTP WhatsApp OTP request limits work with new API limits enabled or disabled", async (t) => {
      for (const flag of ["true", "false"]) {
        await t.test(`API_RATE_LIMITS_ENABLED=${flag}`, async (t) => {
          const { request } = await apiFixture(t, { env: { API_RATE_LIMITS_ENABLED: flag } });
          for (let i = 0; i < 5; i += 1) {
            const invalid = await request("/api/send-otp", { json: { phone: "not-a-phone" } });
            assert.equal(invalid.status, 400);
          }
          const limited = await request("/api/send-otp", { json: { phone: "not-a-phone" } });
          assert.equal(limited.status, 429);
          assert.deepEqual(limited.json(), { message: "Too many OTP requests. Please try again later." });
          assert.ok(Number(limited.headers.get("retry-after")) > 0);
        });
      }
    });
  }

  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");
    const { once } = require("node:events");
    const http = require("node:http");
    const express = require("express");
    const cors = require("cors");
    const multer = require("multer");
    const enabled = { API_RATE_LIMITS_ENABLED: "true" };

    function expectThrottle(res, message, maxRetrySeconds) {
      assert.equal(res.status, 429);
      assert.deepEqual(JSON.parse(res.body), { message });
      assert.match(res.headers.get("retry-after"), /^\d+$/);
      const retry = Number(res.headers.get("retry-after"));
      assert.ok(retry > 0 && retry <= maxRetrySeconds);
    }

    async function createRateLimitFixture(t, env = enabled) {
      const app = express();
      app.use(cors());
      configureApiRateLimits(app, env);
      app.use(express.json());
      app.post(["/api/auth/login", "/api/admin/login"], (req, res) => {
        res.sendStatus(req.body?.valid ? 200 : 401);
      });
      app.post("/api/auth/register", (_, res) => res.sendStatus(201));
      app.post("/api/auth/google", (_, res) => res.sendStatus(200));
      app.get("/api/products", (_, res) => res.sendStatus(200));
      app.post(["/api/checkout", "/api/whatsapp/webhook"], (_, res) => res.sendStatus(204));

      let uploadsParsed = 0;
      const upload = multer({
        storage: multer.memoryStorage(),
        fileFilter(_req, _file, next) {
          uploadsParsed += 1;
          next(null, true);
        },
      });
      app.post("/api/upload", upload.single("image"), (_, res) => {
        res.json({ imageUrl: "/uploads/fixture.png" });
      });

      const server = app.listen(0, "127.0.0.1");
      await once(server, "listening");
      t.after(() => new Promise((resolve) => server.close(resolve)));
      const baseUrl = `http://127.0.0.1:${server.address().port}`;

      return {
        get uploadsParsed() { return uploadsParsed; },
        requestFrom(route, localAddress, headers) {
          return new Promise((resolve, reject) => {
            const req = http.request(baseUrl + route, { method: "POST", localAddress, headers }, (response) => {
              response.resume();
              response.on("end", () => resolve(response.statusCode));
              response.on("error", reject);
            });
            req.on("error", reject);
            req.end();
          });
        },
        async request(route, options) {
          const res = await fetch(baseUrl + route, { method: "POST", ...options });
          return { status: res.status, headers: res.headers, body: await res.text() };
        },
      };
    }

    test("password sign-ins share a quota for unsuccessful attempts and reject before parsing", async (t) => {
      let now = Date.now();
      t.mock.method(Date, "now", () => now);
      const { request } = await createRateLimitFixture(t);
      const headers = { "Content-Type": "application/json", Origin: "http://localhost:8080" };
      for (let i = 0; i < 21; i += 1) {
        const res = await request("/api/auth/login", { headers, body: '{"valid":true}' });
        assert.equal(res.status, 200);
      }
      for (let i = 0; i < 10; i += 1) {
        for (const route of ["/api/auth/login", "/api/admin/login"]) {
          assert.equal((await request(route, { headers, body: "{}" })).status, 401);
        }
      }
      const blocked = await request("/api/admin/login", { headers, body: "{" });
      const message = "Too many sign-in attempts. Please try again later.";
      expectThrottle(blocked, message, 900);
      assert.match(blocked.headers.get("ratelimit"), /limit=20/);
      assert.equal(blocked.headers.get("x-ratelimit-limit"), null);
      assert.equal(blocked.headers.get("access-control-allow-origin"), "*");
      assert.equal((await request("/api/admin/login", { method: "OPTIONS", headers })).status, 204);
      now += 15 * 60_000 - 1;
      expectThrottle(await request("/api/auth/login", { headers, body: "{}" }), message, 1);
      now += 1;
      assert.equal((await request("/api/auth/login", { headers, body: "{}" })).status, 401);
    });

    test("registration and Google sign-in have separate quotas from unrelated routes", async (t) => {
      const { request } = await createRateLimitFixture(t);
      for (let i = 0; i < 20; i += 1) {
        assert.equal((await request("/api/auth/register")).status, 201);
      }
      expectThrottle(await request("/api/auth/register"), "Too many registration requests. Please try again later.", 900);
      for (let i = 0; i < 60; i += 1) {
        assert.equal((await request("/api/auth/google")).status, 200);
      }
      expectThrottle(await request("/api/auth/google"), "Too many Google sign-in requests. Please try again later.", 900);
      for (const [route, method, status] of [
        ["/api/products", "GET", 200],
        ["/api/checkout", "POST", 204],
        ["/api/whatsapp/webhook", "POST", 204],
      ]) {
        const res = await request(route, { method });
        assert.equal(res.status, status);
        assert.equal(res.headers.get("ratelimit"), null);
      }
    });

    test("client IPs have independent quotas behind an explicitly trusted loopback proxy", async (t) => {
      const direct = await createRateLimitFixture(t);
      const proxied = await createRateLimitFixture(t, { ...enabled, API_TRUST_LOOPBACK_PROXY: "true" });
      const route = "/api/auth/register";
      const fromFirst = { headers: { "X-Forwarded-For": "192.0.2.1" } };
      const fromSecond = { headers: { "X-Forwarded-For": "192.0.2.2" } };

      for (let i = 0; i < 20; i += 1) {
        assert.equal((await direct.request(route)).status, 201);
        assert.equal((await proxied.request(route, fromFirst)).status, 201);
      }
      assert.equal((await direct.request(route, fromSecond)).status, 429);
      assert.equal((await proxied.request(route, fromFirst)).status, 429);
      assert.equal((await proxied.request(route, fromSecond)).status, 201);
    });

    test("password quotas use direct socket IPs and ignore forwarded headers by default", async (t) => {
      const { requestFrom } = await createRateLimitFixture(t, { ...enabled, API_TRUST_LOOPBACK_PROXY: "false" });
      const route = "/api/auth/login";
      for (let i = 0; i < 20; i += 1) {
        assert.equal(await requestFrom(route, "127.0.0.1"), 401);
      }
      const headers = { "X-Forwarded-For": "192.0.2.2", Forwarded: "for=192.0.2.2" };
      assert.equal(await requestFrom(route, "127.0.0.1", headers), 429);
      assert.equal(await requestFrom(route, "127.0.0.2", headers), 401);
      const newInstance = await createRateLimitFixture(t);
      assert.equal(await newInstance.requestFrom(route, "127.0.0.1"), 401);
    });

    test("the upload quota rejects requests before Multer and expires after ten minutes", async (t) => {
      let now = Date.now();
      t.mock.method(Date, "now", () => now);
      const fixture = await createRateLimitFixture(t);
      const body = new FormData();
      body.append("image", new Blob(["test-image"], { type: "image/png" }), "fixture.png");
      for (let i = 0; i < 60; i += 1) {
        assert.equal((await fixture.request("/api/upload", { body })).status, 200);
      }
      expectThrottle(await fixture.request("/api/upload", { body }), "Too many photo uploads. Please try again later.", 600);
      assert.equal(fixture.uploadsParsed, 60);
      now += 10 * 60_000;
      const allowed = await fixture.request("/api/upload", { body });
      assert.equal(allowed.status, 200);
      assert.equal(JSON.parse(allowed.body).imageUrl, "/uploads/fixture.png");
      assert.equal(fixture.uploadsParsed, 61);
    });

    test("disabling new API limits leaves requests unthrottled", async (t) => {
      const { request } = await createRateLimitFixture(t, { API_RATE_LIMITS_ENABLED: "false" });
      for (let i = 0; i < 21; i += 1) {
        const res = await request("/api/auth/register");
        assert.equal(res.status, 201);
        assert.equal(res.headers.get("ratelimit"), null);
      }
    });
  }

  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");
    const {
      WhatsAppError,
      createWhatsAppClient
    } = whatsappSupport;

    const ACCESS_TOKEN = "test-access-token-never-log";
    const PHONE_NUMBER_ID = "123456789012345";
    const RECIPIENT = "12025550123";
    const ENV = Object.freeze({
      WHATSAPP_ACCESS_TOKEN: ACCESS_TOKEN,
      WHATSAPP_PHONE_NUMBER_ID: PHONE_NUMBER_ID,
      WHATSAPP_API_VERSION: "v23.0",
      WHATSAPP_REQUEST_TIMEOUT_MS: "4321",
      WHATSAPP_DEFAULT_COUNTRY_CODE: "1"
    });

    function fixture({ env = {}, post } = {}) {
      const calls = [];
      const logs = [];
      const http = {
        async post(url, payload, options) {
          calls.push({ url, payload, options });
          return post
            ? post(url, payload, options)
            : { status: 200, data: { messages: [{ id: "  wamid.accepted-123  " }] } };
        }
      };
      const client = createWhatsAppClient({
        http,
        env: { ...ENV, ...env },
        logger: { error: (...args) => logs.push(args) }
      });
      return { client, calls, logs };
    }

    function request(overrides = {}) {
      return {
        to: "+1 (202) 555-0123",
        templateName: "order_created",
        language: "en_US",
        components: [{
          type: "body",
          parameters: [{ type: "text", text: "order-123" }]
        }],
        ...overrides
      };
    }

    test("generic client sends the exact Meta template request and returns the accepted ID", async () => {
      const f = fixture();

      assert.equal(f.client.isConfigured(), true);
      assert.equal(f.client.isTemplateValid("order_created", "en_US"), true);
      assert.deepEqual(await f.client.sendTemplate(request()), {
        messageId: "wamid.accepted-123"
      });

      assert.deepEqual(f.calls, [{
        url: `https://graph.facebook.com/v23.0/${PHONE_NUMBER_ID}/messages`,
        payload: {
          messaging_product: "whatsapp",
          recipient_type: "individual",
          to: RECIPIENT,
          type: "template",
          template: {
            name: "order_created",
            language: { code: "en_US" },
            components: [{
              type: "body",
              parameters: [{ type: "text", text: "order-123" }]
            }]
          }
        },
        options: {
          headers: {
            Authorization: `Bearer ${ACCESS_TOKEN}`,
            "Content-Type": "application/json"
          },
          timeout: 4321,
          maxRedirects: 0
        }
      }]);
      assert.deepEqual(f.logs, []);
    });

    test("malformed configuration is rejected before HTTP", async (t) => {
      const cases = [
        ["missing token", { WHATSAPP_ACCESS_TOKEN: "" }],
        ["blank token", { WHATSAPP_ACCESS_TOKEN: "   " }],
        ["missing phone-number ID", { WHATSAPP_PHONE_NUMBER_ID: "" }],
        ["non-numeric phone-number ID", { WHATSAPP_PHONE_NUMBER_ID: "12/messages" }],
        ["leading-zero phone-number ID", { WHATSAPP_PHONE_NUMBER_ID: "0123" }],
        ["missing API version", { WHATSAPP_API_VERSION: "" }],
        ["malformed API version", { WHATSAPP_API_VERSION: "23.0" }],
        ["path-like API version", { WHATSAPP_API_VERSION: "v23.0/messages" }]
      ];

      for (const [name, env] of cases) {
        await t.test(name, async () => {
          const f = fixture({ env });
          assert.equal(f.client.isConfigured(), false);
          await assert.rejects(
            f.client.sendTemplate(request()),
            (err) => err instanceof WhatsAppError &&
              err.message === "WhatsApp Cloud API is not configured"
          );
          assert.equal(f.calls.length, 0);
          assert.equal(f.logs.length, 0);
        });
      }
    });

    test("malformed recipients and templates are rejected before HTTP", async (t) => {
      const cases = [
        ["missing recipient", { to: undefined }],
        ["numeric recipient", { to: 12025550123 }],
        ["short recipient", { to: "+1234567" }],
        ["recipient injection", { to: "+12025550123?x=1" }],
        ["local recipient without country code", { to: "2025550123" }, { WHATSAPP_DEFAULT_COUNTRY_CODE: "" }],
        ["missing template", { templateName: undefined }],
        ["uppercase template", { templateName: "Order_Created" }],
        ["spaced template", { templateName: "order created" }],
        ["path-like template", { templateName: "../order_created" }],
        ["malformed language", { language: "en-us" }],
        ["malformed language suffix", { language: "en_us" }],
        ["non-array components", { components: {} }]
      ];

      for (const [name, overrides, env] of cases) {
        await t.test(name, async () => {
          const f = fixture({ env });
          await assert.rejects(
            f.client.sendTemplate(request(overrides)),
            (err) => err instanceof WhatsAppError &&
              err.message === "Invalid WhatsApp template request"
          );
          assert.equal(f.calls.length, 0);
          assert.equal(f.logs.length, 0);
        });
      }
    });

    test("non-2xx and missing message IDs are not treated as accepted", async (t) => {
      const responses = [
        ["missing response", undefined],
        ["missing status", { data: { messages: [{ id: "wamid.value" }] } }],
        ["redirect", { status: 302, data: { messages: [{ id: "wamid.value" }] } }],
        ["client error", { status: 400, data: { messages: [{ id: "wamid.value" }] } }],
        ["missing data", { status: 200 }],
        ["missing ID", { status: 200, data: { messages: [{}] } }],
        ["blank ID", { status: 201, data: { messages: [{ id: "   " }] } }],
        ["numeric ID", { status: 200, data: { messages: [{ id: 123 }] } }]
      ];

      for (const [name, response] of responses) {
        await t.test(name, async () => {
          const f = fixture({ post: async () => response });
          await assert.rejects(
            f.client.sendTemplate(request()),
            (err) => err instanceof WhatsAppError &&
              err.message === "WhatsApp did not accept the template message" &&
              err.status === response?.status &&
              err.unknownDelivery === false
          );
          assert.equal(f.calls.length, 1);
          assert.equal(f.logs.length, 0);
        });
      }
    });

    test("provider rejection logs only sanitized status, code, and timeout metadata", async () => {
      const privateAddress = "12 Private Street";
      const f = fixture({ post: async (_url, payload) => {
        const err = new Error(`${ACCESS_TOKEN} ${RECIPIENT} ${privateAddress}`);
        err.code = "ERR_BAD_REQUEST";
        err.config = {
          headers: { Authorization: `Bearer ${ACCESS_TOKEN}` },
          data: payload
        };
        err.response = {
          status: 400,
          data: {
            error: {
              code: 132000,
              message: `${privateAddress} ${JSON.stringify(payload)}`
            }
          }
        };
        throw err;
      } });

      await assert.rejects(
        f.client.sendTemplate(request({
          components: [{
            type: "body",
            parameters: [{ type: "text", text: privateAddress }]
          }]
        })),
        (err) => err instanceof WhatsAppError &&
          err.message === "WhatsApp Cloud API request failed" &&
          err.status === 400 &&
          err.code === 132000 &&
          err.timedOut === false &&
          err.unknownDelivery === false
      );

      assert.deepEqual(f.logs, [[
        "WhatsApp Cloud API request failed",
        { status: 400, code: 132000, timedOut: false }
      ]]);
      const visible = JSON.stringify(f.logs);
      for (const secret of [ACCESS_TOKEN, RECIPIENT, privateAddress, "order_created", "Authorization"]) {
        assert.equal(visible.includes(secret), false, `log leaked ${secret}`);
      }
    });

    test("timeout is marked as timed out with unknown delivery and logs no request data", async () => {
      const privateValue = "private-template-payload";
      const f = fixture({ post: async (_url, payload) => {
        const err = new Error(`${ACCESS_TOKEN} ${RECIPIENT} ${privateValue}`);
        err.code = "ETIMEDOUT";
        err.config = {
          headers: { Authorization: `Bearer ${ACCESS_TOKEN}` },
          data: payload
        };
        throw err;
      } });

      await assert.rejects(
        f.client.sendTemplate(request({
          components: [{ type: "body", parameters: [{ type: "text", text: privateValue }] }]
        })),
        (err) => err instanceof WhatsAppError &&
          err.status === undefined &&
          err.code === undefined &&
          err.timedOut === true &&
          err.unknownDelivery === true
      );

      assert.deepEqual(f.logs, [[
        "WhatsApp Cloud API request failed",
        { status: undefined, code: undefined, timedOut: true }
      ]]);
      const visible = JSON.stringify(f.logs);
      for (const secret of [ACCESS_TOKEN, RECIPIENT, privateValue, "template", "Authorization"]) {
        assert.equal(visible.includes(secret), false, `log leaked ${secret}`);
      }
    });

    test("132001 identifies the rejected template and language without logging private data", async () => {
      const privateValue = "private-order-address-and-otp";
      const f = fixture({ post: async (_url, payload) => {
        const err = new Error(`${ACCESS_TOKEN} ${RECIPIENT} ${privateValue}`);
        err.response = {
          status: 404,
          data: { error: { code: 132001, message: err.message, error_data: { details: JSON.stringify(payload) } } }
        };
        throw err;
      } });

      await assert.rejects(f.client.sendTemplate(request({
        templateName: "order_notification",
        language: "en",
        components: [{ type: "body", parameters: [{ type: "text", text: privateValue }] }]
      })), (err) => err instanceof WhatsAppError &&
        err.code === 132001 && err.status === 404 &&
        err.reason === "template_not_found" && err.unknownDelivery === false);

      assert.equal(f.calls.length, 1);
      assert.deepEqual(f.logs[0][1], {
        status: 404,
        code: 132001,
        timedOut: false,
        reason: "template_not_found",
        templateName: "order_notification",
        language: "en",
        hint: "Use the exact approved template name and language from the sending number's WhatsApp Business Account."
      });
      const visible = JSON.stringify(f.logs);
      for (const secret of [ACCESS_TOKEN, RECIPIENT, privateValue, "error_data", "components"]) {
        assert.equal(visible.includes(secret), false, `log leaked ${secret}`);
      }
    });
  }

  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");
    const { EventEmitter } = require("node:events");
    const crypto = require("node:crypto");
    const bcrypt = require("bcryptjs");
    const { normalizePhone, createOtpHandlers, registerOtpRoutes } = otpSupport;

    const NOW = Date.parse("2026-11-11T12:00:00Z");
    const PHONE = "12025550123";
    const CODE = "123456";
    const HASH = bcrypt.hashSync(CODE, 4);
    const ENV = {
      WHATSAPP_ACCESS_TOKEN: "test-token-not-a-real-credential",
      WHATSAPP_PHONE_NUMBER_ID: "123456789012345",
      WHATSAPP_API_VERSION: "v23.0",
      WHATSAPP_TEMPLATE_NAME: "test_login_code",
      WHATSAPP_TEMPLATE_LANGUAGE: "en_US"
    };

    function response() {
      const res = new EventEmitter();
      res.statusCode = 200;
      res.headers = {};
      res.headersSent = false;
      res.writableEnded = false;
      res.status = (code) => {
        res.statusCode = code;
        return res;
      };
      res.setHeader = (name, value) => {
        res.headers[name.toLowerCase()] = value;
      };
      res.getHeader = (name) => res.headers[name.toLowerCase()];
      res.send = res.json = (body) => {
        res.body = body;
        res.headersSent = true;
        res.writableEnded = true;
        res.emit("finish");
        return res;
      };
      return res;
    }

    function record(overrides = {}) {
      return {
        id: "stored-otp-id",
        phone: PHONE,
        otp: HASH,
        expires_at: new Date(NOW + 300000),
        created_at: new Date(NOW - 61000),
        is_verified: 0,
        ...overrides
      };
    }

    function database(rows = [], now = () => NOW) {
      const db = {
        rows: rows.map((row) => ({ ...row })),
        calls: [],
        async query(sql, params) {
          sql = sql.replace(/\s+/g, " ").trim();
          db.calls.push({ sql, params });

          if (sql.startsWith("SELECT")) {
            let matches = db.rows.filter((row) => row.phone === params[0]);
            if (sql.includes("is_verified = 0")) {
              matches = matches.filter((row) => row.is_verified === 0);
            }
            matches.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
            return [matches.slice(0, 1).map((row) => ({ ...row }))];
          }
          if (sql === "DELETE FROM phone_otps WHERE phone = ?") {
            db.rows = db.rows.filter((row) => row.phone !== params[0]);
            return [{ affectedRows: 1 }];
          }
          if (sql === "DELETE FROM phone_otps WHERE id = ?") {
            db.rows = db.rows.filter((row) => row.id !== params[0]);
            return [{ affectedRows: 1 }];
          }
          if (sql.startsWith("INSERT INTO phone_otps")) {
            const [id, phone, otp, expires_at] = params;
            db.rows.push({ id, phone, otp, expires_at, created_at: new Date(now()), is_verified: 0 });
            return [{ affectedRows: 1 }];
          }
          if (sql.startsWith("UPDATE phone_otps SET is_verified = 1")) {
            const row = db.rows.find((item) =>
              item.id === params[0] && item.is_verified === 0 && item.expires_at > params[1]
            );
            if (row) row.is_verified = 1;
            return [{ affectedRows: row ? 1 : 0 }];
          }
          throw new Error(`Unexpected test query: ${sql}`);
        }
      };
      return db;
    }

    function fixture({ env = {}, rows = [], post, now = () => NOW } = {}) {
      const db = database(rows, now);
      const calls = [];
      const logs = [];
      const http = {
        async post(url, payload, options) {
          calls.push({ url, payload, options });
          return post ? post(url, payload, options) : {
            status: 200,
            data: { messages: [{ id: "wamid.test-message" }] }
          };
        }
      };
      const options = {
        db, http, env: { ...ENV, ...env }, now,
        logger: { error: (...args) => logs.push(args) }
      };
      return { db, calls, logs, options, ...createOtpHandlers(options) };
    }

    async function invoke(handler, body) {
      const res = response();
      await handler({ body }, res);
      return res;
    }

    function routes(options) {
      const registered = new Map();
      const app = {
        get: () => false,
        post: (path, ...handlers) => registered.set(path, handlers)
      };
      registerOtpRoutes(app, options);

      return {
        registered,
        async request(path, body, ip = "192.0.2.1") {
          const req = { app, body, ip, headers: {}, socket: { remoteAddress: ip } };
          const res = response();
          for (const middleware of registered.get(path)) {
            let continued = false;
            let failure;
            await middleware(req, res, (err) => {
              continued = true;
              failure = err;
            });
            if (failure) throw failure;
            if (!continued) break;
          }
          await new Promise((resolve) => setImmediate(resolve));
          return res;
        }
      };
    }

    test("normalizes international and explicitly configured ten-digit local numbers", () => {
      assert.equal(normalizePhone(" +1 (202) 555-0123 "), PHONE);
      assert.equal(normalizePhone(PHONE), PHONE);
      assert.equal(normalizePhone("98765 43210", "91"), "919876543210");
      assert.equal(normalizePhone("09876543210", "91"), "919876543210");
      assert.equal(normalizePhone("+91 9876543210", "91"), "919876543210");
      assert.equal(normalizePhone("919876543210", "91"), "919876543210");
      assert.equal(normalizePhone("+1234567890"), "1234567890");
      assert.equal(normalizePhone("+123456789012345"), "123456789012345");
      assert.equal(normalizePhone("9876543210"), null);
    });

    test("rejects malformed phone types, characters, lengths, and country codes", () => {
      for (const phone of [undefined, null, 12025550123, {}, [], "", "   ", "abc", "++12025550123", "+01234567890", "0012025550123", "+1234567", "+1234567890123456", "+12025550123 ext 4", "1".repeat(100)]) {
        assert.equal(normalizePhone(phone), null, String(phone));
      }
      for (const countryCode of ["+91", "0", "091", "1234", "abc"]) {
        assert.equal(normalizePhone("9876543210", countryCode), null);
      }
    });

    test("rejects invalid send input before touching storage or HTTP", async () => {
      const f = fixture();
      for (const body of [undefined, null, {}, { phone: 1234567890 }, { phone: "invalid" }]) {
        const res = await invoke(f.sendOtp, body);
        assert.equal(res.statusCode, 400);
      }
      assert.equal(f.db.calls.length, 0);
      assert.equal(f.calls.length, 0);
    });

    test("rejects missing or malformed WhatsApp configuration before database changes", async () => {
      const invalid = [
        { WHATSAPP_ACCESS_TOKEN: "" },
        { WHATSAPP_PHONE_NUMBER_ID: "" },
        { WHATSAPP_PHONE_NUMBER_ID: "../messages" },
        { WHATSAPP_API_VERSION: undefined },
        { WHATSAPP_API_VERSION: "23.0" },
        { WHATSAPP_TEMPLATE_NAME: "" },
        { WHATSAPP_TEMPLATE_NAME: "Not Approved" },
        { WHATSAPP_TEMPLATE_LANGUAGE: "invalid language" }
      ];
      for (const env of invalid) {
        const f = fixture({ env });
        const res = await invoke(f.sendOtp, { phone: PHONE });
        assert.equal(res.statusCode, 503, JSON.stringify(env));
        assert.equal(f.db.calls.length, 0);
        assert.equal(f.calls.length, 0);
        assert.equal(JSON.stringify(f.logs).includes(ENV.WHATSAPP_ACCESS_TOKEN), false);
      }
    });

    test("sends a secure OTP using the exact WhatsApp copy-code template payload", async (t) => {
      const random = t.mock.method(crypto, "randomInt", (minimum, maximum) => {
        assert.equal(minimum, 100000);
        assert.equal(maximum, 1000000);
        return 729184;
      });
      const f = fixture();
      const res = await invoke(f.sendOtp, { phone: "+1 (202) 555-0123" });
      assert.equal(res.statusCode, 200);
      assert.deepEqual(res.body, { success: true, message: "OTP submitted to WhatsApp" });
      assert.equal(random.mock.callCount(), 1);
      assert.equal(f.calls.length, 1);
      const { url, payload, options } = f.calls[0];
      assert.equal(url, "https://graph.facebook.com/v23.0/123456789012345/messages");
      assert.deepEqual(payload, {
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: PHONE,
        type: "template",
        template: {
          name: "test_login_code",
          language: { code: "en_US" },
          components: [
            { type: "body", parameters: [{ type: "text", text: "729184" }] },
            { type: "button", sub_type: "url", index: "0", parameters: [{ type: "text", text: "729184" }] }
          ]
        }
      });
      assert.deepEqual(options, {
        headers: { Authorization: `Bearer ${ENV.WHATSAPP_ACCESS_TOKEN}`, "Content-Type": "application/json" },
        timeout: 10000,
        maxRedirects: 0
      });
      const [stored] = f.db.rows;
      assert.match(stored.id, /^[0-9a-f-]{36}$/);
      assert.equal(stored.phone, PHONE);
      assert.equal(stored.is_verified, 0);
      assert.match(stored.otp, /^\$2[aby]\$10\$/);
      assert.notEqual(stored.otp, "729184");
      assert.equal(await bcrypt.compare("729184", stored.otp), true);
      assert.equal(stored.expires_at.getTime(), NOW + 300000);
      assert.equal(JSON.stringify(res.body).includes("729184"), false);
      assert.equal(f.logs.length, 0);
    });

    test("honors configured expiry, timeout, template language, and local phone identity", async () => {
      const f = fixture({ env: {
        OTP_EXPIRY_MINUTES: "2",
        WHATSAPP_REQUEST_TIMEOUT_MS: "4500",
        WHATSAPP_TEMPLATE_LANGUAGE: "en_GB",
        WHATSAPP_DEFAULT_COUNTRY_CODE: "91"
      } });
      assert.equal((await invoke(f.sendOtp, { phone: "9876543210" })).statusCode, 200);
      assert.equal(f.db.rows[0].expires_at.getTime(), NOW + 120000);
      assert.equal(f.calls[0].options.timeout, 4500);
      assert.equal(f.calls[0].payload.template.language.code, "en_GB");
      const code = f.calls[0].payload.template.components[0].parameters[0].text;
      assert.match(code, /^[1-9]\d{5}$/);
      const res = await invoke(f.verifyOtp, { phone: "+91 98765-43210", otp: code });
      assert.deepEqual(res.body, { success: true, message: "Phone verified" });
      assert.equal(f.db.rows[0].phone, normalizePhone("9876543210", "91"));
    });

    test("invalid numeric tuning values use safe defaults", async () => {
      const f = fixture({ env: {
        OTP_EXPIRY_MINUTES: "-5",
        WHATSAPP_REQUEST_TIMEOUT_MS: "999999999999999"
      } });
      await invoke(f.sendOtp, { phone: PHONE });
      assert.equal(f.db.rows[0].expires_at.getTime(), NOW + 300000);
      assert.equal(f.calls[0].options.timeout, 10000);
    });

    test("cooldown returns a rounded Retry-After and does not send or replace the code", async () => {
      const f = fixture({ rows: [record({ created_at: new Date(NOW - 10001) })] });
      const res = await invoke(f.sendOtp, { phone: PHONE });
      assert.equal(res.statusCode, 429);
      assert.equal(res.getHeader("Retry-After"), "50");
      assert.match(res.body.message, /Wait 50 seconds/);
      assert.equal(f.calls.length, 0);
      assert.equal(f.db.calls.length, 1);
      assert.equal(f.db.rows[0].id, "stored-otp-id");
    });

    test("resending is allowed exactly at the configured cooldown boundary", async () => {
      const f = fixture({
        env: { OTP_RESEND_COOLDOWN: "30" },
        rows: [record({ created_at: new Date(NOW - 30000) })]
      });
      const res = await invoke(f.sendOtp, { phone: PHONE });
      assert.equal(res.statusCode, 200);
      assert.equal(f.db.rows.length, 1);
      assert.notEqual(f.db.rows[0].id, "stored-otp-id");
    });

    test("non-2xx or malformed provider responses invalidate only the inserted attempt", async (t) => {
      const cases = [
        ["missing response", undefined],
        ["missing status", { data: { messages: [{ id: "wamid.test" }] } }],
        ["redirect", { status: 302, data: { messages: [{ id: "wamid.test" }] } }],
        ["error status", { status: 400, data: { messages: [{ id: "wamid.test" }] } }],
        ["missing ID", { status: 200, data: { messages: [{}] } }],
        ["empty ID", { status: 200, data: { messages: [{ id: " " }] } }],
        ["numeric ID", { status: 200, data: { messages: [{ id: 123 }] } }]
      ];
      for (const [name, result] of cases) {
        await t.test(name, async () => {
          const f = fixture({ post: async () => result });
          const res = await invoke(f.sendOtp, { phone: PHONE });
          assert.equal(res.statusCode, 502);
          assert.equal(f.db.rows.length, 0);
          const inserted = f.db.calls.find((call) => call.sql.startsWith("INSERT"));
          assert.deepEqual(f.db.calls.at(-1), {
            sql: "DELETE FROM phone_otps WHERE id = ?", params: [inserted.params[0]]
          });
        });
      }
    });

    test("provider rejections and timeouts are cleaned up without leaking secrets", async (t) => {
      for (const code of ["ECONNABORTED", "ETIMEDOUT", "ERR_BAD_REQUEST"]) {
        await t.test(code, async () => {
          const f = fixture({ post: async (_url, payload) => {
            const otp = payload.template.components[0].parameters[0].text;
            const err = new Error(`private ${ENV.WHATSAPP_ACCESS_TOKEN} ${PHONE} ${otp}`);
            err.code = code;
            err.config = { headers: { Authorization: ENV.WHATSAPP_ACCESS_TOKEN }, data: payload };
            err.response = { status: 400, data: { error: { code: 132000, message: err.message } } };
            throw err;
          } });
          const res = await invoke(f.sendOtp, { phone: PHONE });
          assert.equal(res.statusCode, 502);
          assert.equal(f.db.rows.length, 0);
          const visible = JSON.stringify([res.body, f.logs]);
          assert.equal(visible.includes(ENV.WHATSAPP_ACCESS_TOKEN), false);
          assert.equal(visible.includes(PHONE), false);
          assert.equal(visible.includes(f.calls[0].payload.template.components[0].parameters[0].text), false);
          assert.deepEqual(f.logs[0][1], {
            status: 400, code: 132000, timedOut: code !== "ERR_BAD_REQUEST"
          });
        });
      }
    });

    test("failure cleanup preserves a newer OTP inserted during provider submission", async () => {
      const f = fixture({ post: async () => {
        f.db.rows.push(record({ id: "newer-attempt" }));
        throw new Error("provider unavailable");
      } });
      assert.equal((await invoke(f.sendOtp, { phone: PHONE })).statusCode, 502);
      assert.deepEqual(f.db.rows.map((row) => row.id), ["newer-attempt"]);
    });

    test("database failure during provider cleanup is logged safely", async () => {
      const f = fixture({ post: async () => { throw new Error("provider unavailable"); } });
      const query = f.db.query;
      f.db.query = async (sql, params) => {
        if (sql.includes("WHERE id = ?")) throw new Error("private database details");
        return query(sql, params);
      };
      const res = await invoke(f.sendOtp, { phone: PHONE });
      assert.equal(res.statusCode, 502);
      assert.equal(f.db.rows.length, 1);
      assert.equal(f.logs.length, 2);
      assert.equal(JSON.stringify([res.body, f.logs]).includes("private database details"), false);
    });

    test("invalid verification input never queries the database", async () => {
      const f = fixture();
      for (const body of [undefined, {}, { phone: PHONE }, { phone: PHONE, otp: 123456 }, { phone: PHONE, otp: "12345" }, { phone: PHONE, otp: "1234567" }, { phone: PHONE, otp: "abcdef" }, { phone: [], otp: CODE }]) {
        assert.equal((await invoke(f.verifyOtp, body)).statusCode, 400);
      }
      assert.equal(f.db.calls.length, 0);
    });

    test("a valid code is marked verified once without extending expiry", async () => {
      const f = fixture({ rows: [record()] });
      const res = await invoke(f.verifyOtp, { phone: "+1 202-555-0123", otp: ` ${CODE} ` });
      assert.equal(res.statusCode, 200);
      assert.deepEqual(res.body, { success: true, message: "Phone verified" });
      assert.equal(f.db.rows[0].is_verified, 1);
      assert.equal(f.db.rows[0].expires_at.getTime(), NOW + 300000);
      assert.match(f.db.calls[1].sql, /WHERE id = \? AND is_verified = 0 AND expires_at > \?/);
      assert.equal((await invoke(f.verifyOtp, { phone: PHONE, otp: CODE })).statusCode, 400);
    });

    test("wrong, missing, and previously verified codes are rejected", async () => {
      for (const rows of [[], [record({ is_verified: 1 })], [record()]]) {
        const f = fixture({ rows });
        const res = await invoke(f.verifyOtp, { phone: PHONE, otp: "000000" });
        assert.equal(res.statusCode, 400);
        assert.equal(res.body.message, "Invalid OTP");
        assert.equal(f.db.calls.some((call) => call.sql.startsWith("UPDATE")), false);
      }
    });

    test("expired, boundary-expired, and invalid expiry timestamps are rejected", async () => {
      for (const expires_at of [new Date(NOW - 1), new Date(NOW), "invalid-date"]) {
        const f = fixture({ rows: [record({ expires_at })] });
        const res = await invoke(f.verifyOtp, { phone: PHONE, otp: CODE });
        assert.equal(res.statusCode, 400);
        assert.equal(res.body.message, "OTP expired");
        assert.equal(f.db.calls.length, 1);
      }
    });

    test("a code that expires during bcrypt comparison cannot be marked verified", async () => {
      let reads = 0;
      const f = fixture({ rows: [record()], now: () => reads++ === 0 ? NOW : NOW + 300000 });
      const res = await invoke(f.verifyOtp, { phone: PHONE, otp: CODE });
      assert.equal(res.statusCode, 400);
      assert.equal(res.body.message, "Invalid or expired OTP");
      assert.equal(f.db.rows[0].is_verified, 0);
    });

    test("database failures return generic errors for send and verify", async () => {
      for (const handler of ["sendOtp", "verifyOtp"]) {
        const f = fixture();
        f.db.query = async () => { throw new Error("private DB credentials"); };
        const res = await invoke(f[handler], { phone: PHONE, otp: CODE });
        assert.equal(res.statusCode, 500);
        assert.deepEqual(res.body, { message: "Server error" });
        assert.equal(f.calls.length, 0);
        assert.equal(JSON.stringify(f.logs).includes("private DB credentials"), false);
      }
    });

    test("registers the existing routes and limits send requests per IP", async () => {
      const f = fixture({ env: { OTP_SEND_MAX_REQUESTS: "2" } });
      const api = routes(f.options);
      assert.deepEqual([...api.registered.keys()], ["/api/send-otp", "/api/verify-otp"]);
      for (let i = 0; i < 2; i++) {
        assert.equal((await api.request("/api/send-otp", {})).statusCode, 400);
      }
      const blocked = await api.request("/api/send-otp", {});
      assert.equal(blocked.statusCode, 429);
      assert.ok(Number(blocked.getHeader("Retry-After")) > 0);
      assert.ok(blocked.getHeader("RateLimit"));
      assert.equal(blocked.getHeader("X-RateLimit-Limit"), undefined);
      assert.equal((await api.request("/api/send-otp", {}, "192.0.2.2")).statusCode, 400);
    });

    test("phone verification limits aggregate equivalent numbers across IPs", async () => {
      const f = fixture({ env: { OTP_VERIFY_MAX_ATTEMPTS: "2" } });
      const api = routes(f.options);
      assert.equal((await api.request("/api/verify-otp", { phone: PHONE, otp: CODE }, "192.0.2.1")).statusCode, 400);
      assert.equal((await api.request("/api/verify-otp", { phone: "+1 (202) 555-0123", otp: CODE }, "192.0.2.2")).statusCode, 400);
      assert.equal((await api.request("/api/verify-otp", { phone: PHONE, otp: CODE }, "192.0.2.3")).statusCode, 429);
      assert.equal(f.db.calls.length, 2);
      assert.equal((await api.request("/api/verify-otp", { phone: "12025550124", otp: CODE }, "192.0.2.3")).statusCode, 400);
    });

    test("IP verification limits aggregate failures across different phones", async () => {
      const f = fixture({ env: { OTP_VERIFY_IP_MAX_ATTEMPTS: "2", OTP_VERIFY_MAX_ATTEMPTS: "10" } });
      const api = routes(f.options);
      for (const phone of [PHONE, "12025550124"]) {
        assert.equal((await api.request("/api/verify-otp", { phone, otp: CODE })).statusCode, 400);
      }
      assert.equal((await api.request("/api/verify-otp", { phone: "12025550125", otp: CODE })).statusCode, 429);
      assert.equal(f.db.calls.length, 2);
      assert.equal((await api.request("/api/verify-otp", { phone: "12025550125", otp: CODE }, "192.0.2.2")).statusCode, 400);
    });

    test("successful verifications do not consume the failed-attempt limits", async () => {
      const f = fixture({ env: { OTP_VERIFY_MAX_ATTEMPTS: "1", OTP_VERIFY_IP_MAX_ATTEMPTS: "1" }, rows: [record()] });
      const api = routes(f.options);
      for (let i = 0; i < 3; i++) {
        f.db.rows = [record({ id: `fresh-code-${i}` })];
        assert.equal((await api.request("/api/verify-otp", { phone: PHONE, otp: CODE })).statusCode, 200);
      }
      f.db.rows = [record()];
      assert.equal((await api.request("/api/verify-otp", { phone: PHONE, otp: "000000" })).statusCode, 400);
      assert.equal((await api.request("/api/verify-otp", { phone: PHONE, otp: CODE })).statusCode, 429);
    });

    test("malformed verification phones use a safe IPv6 limiter fallback", async () => {
      const f = fixture({ env: { OTP_VERIFY_MAX_ATTEMPTS: "1" } });
      const api = routes(f.options);
      assert.equal((await api.request("/api/verify-otp", { phone: {}, otp: CODE }, "2001:db8::1")).statusCode, 400);
      assert.equal((await api.request("/api/verify-otp", { phone: {}, otp: CODE }, "2001:db8::2")).statusCode, 429);
      assert.equal(f.db.calls.length, 0);
    });
  }

  {
    const { test } = require("node:test");
    const assert = require("node:assert/strict");
    const fs = require("node:fs");
    const path = require("node:path");
    const {
      WhatsAppError
    } = whatsappSupport;
    const {
      ADMIN_KIND,
      CUSTOMER_KIND,
      parseAddress,
      formatAddress,
      formatItems,
      formatMoney,
      buildAdminComponents,
      buildCustomerComponents,
      createDedupeKey,
      createOrderNotificationService
    } = notificationSupport;

    const NOW = Date.parse("2026-01-02T16:04:05.000Z");
    const ORDER_ID = "11111111-1111-4111-8111-111111111111";
    const OTHER_ORDER_ID = "22222222-2222-4222-8222-222222222222";
    const ADMIN_PHONE = "12025550199";
    const CUSTOMER_PHONE = "919876543210";
    const ACCESS_TOKEN = "test-access-token-never-log";
    const PRIVATE_ADDRESS = "221B Private Street";
    const BASE_ENV = Object.freeze({
      WHATSAPP_ACCESS_TOKEN: ACCESS_TOKEN,
      WHATSAPP_ADMIN_PHONE: "+1 (202) 555-0199",
      WHATSAPP_ADMIN_ORDER_TEMPLATE_NAME: "admin_order_created",
      WHATSAPP_ADMIN_ORDER_TEMPLATE_LANGUAGE: "en_US",
      WHATSAPP_CUSTOMER_CONFIRMATION_ENABLED: "true",
      WHATSAPP_CUSTOMER_ORDER_TEMPLATE_NAME: "customer_order_created",
      WHATSAPP_CUSTOMER_ORDER_TEMPLATE_LANGUAGE: "en_US",
      WHATSAPP_DEFAULT_COUNTRY_CODE: "91",
      WHATSAPP_NOTIFICATION_BATCH_SIZE: "10",
      WHATSAPP_NOTIFICATION_CLAIM_TIMEOUT_MINUTES: "10",
      WHATSAPP_ORDER_CURRENCY: "INR",
      WHATSAPP_ORDER_TIMEZONE: "UTC"
    });

    function textValues(components) {
      return components[0].parameters.map((parameter) => parameter.text);
    }

    function completeOrder(overrides = {}) {
      return {
        id: ORDER_ID,
        created_at: "2026-01-02T16:04:05.000Z",
        customer_name: "Fallback Customer",
        customer_phone: CUSTOMER_PHONE,
        customer_email: "ada@example.test",
        customer_whatsapp_consent: true,
        items: [
          { product_name: "Phone Case", quantity: 2, price: 12.5 },
          { name: "Screen Guard", quantity: "1", price: "3" }
        ],
        final_amount: 28,
        payment_method: "online",
        payment_status: "paid",
        payment_id: "pay_shared_123",
        address: {
          full_name: "Ada Lovelace",
          phone: "+44 20 7946 0958",
          address_line1: "221B Baker Street",
          address_line2: "Flat 2",
          city: "London",
          state: "Greater London",
          pincode: "NW1"
        },
        ...overrides
      };
    }

    function validWhatsApp(overrides = {}) {
      const calls = [];
      return {
        calls,
        isConfigured: () => true,
        isTemplateValid: (name, language) =>
          /^[a-z0-9_]+$/.test(name) && /^[a-z]{2,3}(?:_[A-Z]{2})?$/.test(language),
        async sendTemplate(request) {
          calls.push(request);
          if (overrides.sendTemplate) return overrides.sendTemplate(request);
          return { messageId: "wamid.meta-accepted" };
        },
        ...overrides
      };
    }

    function createLogger() {
      const logs = [];
      return {
        logs,
        logger: { error: (...args) => logs.push(args) }
      };
    }

    class EnqueueConnection {
      constructor() {
        this.calls = [];
        this.rows = [];
        this.dedupeKeys = new Set();
      }

      async query(sql, params) {
        const normalized = sql.replace(/\s+/g, " ").trim();
        this.calls.push({ sql: normalized, params });
        assert.match(normalized, /^INSERT IGNORE INTO whatsapp_notification_outbox /);

        const dedupeKey = params[6];
        if (this.dedupeKeys.has(dedupeKey)) return [{ affectedRows: 0 }];
        this.dedupeKeys.add(dedupeKey);
        this.rows.push({
          id: params[0],
          order_id: params[1],
          notification_kind: params[2],
          recipient: params[3],
          template_name: params[4],
          template_language: params[5],
          dedupe_key: dedupeKey,
          payload: params[7],
          status: "pending"
        });
        return [{ affectedRows: 1 }];
      }
    }

    class OutboxDatabase {
      constructor(rows = []) {
        this.rows = rows.map((row) => ({ ...row }));
        this.calls = [];
      }

      async query(sql, params = []) {
        const normalized = sql.replace(/\s+/g, " ").trim();
        this.calls.push({ sql: normalized, params });

        if (normalized.includes("last_error_code = 'stale_claim'")) {
          const cutoff = NOW - params[0] * 60 * 1000;
          let affectedRows = 0;
          for (const row of this.rows) {
            if (row.status === "processing" &&
                new Date(row.claimed_at).getTime() < cutoff) {
              row.status = "unknown";
              row.last_error_code = "stale_claim";
              affectedRows += 1;
            }
          }
          return [{ affectedRows }];
        }

        if (normalized.includes("SET status = 'processing'")) {
          const candidates = this.rows
            .filter((row) => row.status === "pending" &&
              new Date(row.available_at).getTime() <= NOW)
            .sort((left, right) =>
              new Date(left.created_at).getTime() - new Date(right.created_at).getTime());
          const row = candidates[0];
          if (!row) return [{ affectedRows: 0 }];
          row.status = "processing";
          row.claim_token = params[0];
          row.claimed_at = new Date(NOW);
          row.attempt_count = (row.attempt_count || 0) + 1;
          return [{ affectedRows: 1 }];
        }

        if (normalized.startsWith("SELECT id, order_id, notification_kind")) {
          const row = this.rows.find((candidate) =>
            candidate.claim_token === params[0] && candidate.status === "processing");
          return [row ? [{
            id: row.id,
            order_id: row.order_id,
            notification_kind: row.notification_kind,
            recipient: row.recipient,
            template_name: row.template_name,
            template_language: row.template_language,
            payload: row.payload
          }] : []];
        }

        if (normalized.includes("SET status = ?, meta_message_id = ?")) {
          const [status, messageId, errorCode, sentStatus, id] = params;
          assert.equal(sentStatus, status);
          const row = this.rows.find((candidate) =>
            candidate.id === id && candidate.status === "processing");
          if (!row) return [{ affectedRows: 0 }];
          row.status = status;
          row.meta_message_id = messageId;
          row.last_error_code = errorCode;
          if (status === "sent") row.sent_at = new Date(NOW);
          row.claim_token = null;
          return [{ affectedRows: 1 }];
        }

        throw new Error(`Unexpected fake DB query: ${normalized}`);
      }
    }

    function pendingEvent(overrides = {}) {
      const order = completeOrder({
        address: {
          full_name: "Private Customer",
          phone: CUSTOMER_PHONE,
          address_line1: PRIVATE_ADDRESS,
          city: "Secret City",
          state: "Secret State",
          pincode: "000000"
        }
      });
      return {
        id: "notification-1",
        order_id: ORDER_ID,
        notification_kind: ADMIN_KIND,
        recipient: ADMIN_PHONE,
        template_name: "admin_order_created",
        template_language: "en_US",
        payload: JSON.stringify({
          order_id: order.id,
          created_at: order.created_at,
          customer_name: order.customer_name,
          customer_phone: order.customer_phone,
          customer_email: order.customer_email,
          items: order.items,
          final_amount: order.final_amount,
          payment_method: order.payment_method,
          payment_status: order.payment_status,
          address: order.address
        }),
        status: "pending",
        attempt_count: 0,
        available_at: new Date(NOW - 1000),
        created_at: new Date(NOW - 2000),
        claimed_at: null,
        claim_token: null,
        ...overrides
      };
    }

    function serviceFixture({ rows = [], env = {}, whatsapp, db } = {}) {
      const database = db || new OutboxDatabase(rows);
      const wa = whatsapp || validWhatsApp();
      const { logs, logger } = createLogger();
      const service = createOrderNotificationService({
        db: database,
        whatsapp: wa,
        env: { ...BASE_ENV, ...env },
        logger,
        now: () => new Date(NOW)
      });
      return { service, db: database, whatsapp: wa, logs, logger };
    }

    test("formatter includes UUID, zoned date, customer fields, every item, total, payment, and object address", () => {
      const order = completeOrder();
      const payload = { ...order, order_id: order.id };
      const env = {
        WHATSAPP_ORDER_CURRENCY: "USD",
        WHATSAPP_ORDER_TIMEZONE: "Asia/Kolkata"
      };

      assert.deepEqual(textValues(buildAdminComponents(payload, env)), [
        ORDER_ID,
        "2 Jan 2026, 09:34 pm",
        "Ada Lovelace",
        "+44 20 7946 0958",
        "ada@example.test",
        "Phone Case x 2 @ USD 12.50; Screen Guard x 1 @ USD 3.00",
        "USD 28.00",
        "online / paid",
        "221B Baker Street, Flat 2, London, Greater London, NW1"
      ]);
      assert.deepEqual(textValues(buildCustomerComponents(payload, env)), [
        ORDER_ID,
        "Phone Case x 2 @ USD 12.50; Screen Guard x 1 @ USD 3.00",
        "USD 28.00",
        "online / paid",
        "221B Baker Street, Flat 2, London, Greater London, NW1"
      ]);
    });

    test("formatter accepts a JSON address string with the same output", () => {
      const objectOrder = completeOrder();
      const stringOrder = completeOrder({ address: JSON.stringify(objectOrder.address) });
      const env = {
        WHATSAPP_ORDER_CURRENCY: "EUR",
        WHATSAPP_ORDER_TIMEZONE: "UTC"
      };

      assert.deepEqual(
        buildAdminComponents(stringOrder, env),
        buildAdminComponents(objectOrder, env)
      );
      assert.deepEqual(
        buildCustomerComponents(stringOrder, env),
        buildCustomerComponents(objectOrder, env)
      );
      assert.deepEqual(parseAddress(stringOrder.address), objectOrder.address);
      assert.equal(formatAddress(stringOrder.address),
        "221B Baker Street, Flat 2, London, Greater London, NW1");
    });

    test("formatter uses safe placeholders for missing and malformed fields", () => {
      const expectedAdmin = [
        "Not provided",
        "Not provided",
        "Not provided",
        "Not provided",
        "Not provided",
        "No items",
        "INR 0.00",
        "Not provided / Not provided",
        "Not provided"
      ];
      assert.deepEqual(textValues(buildAdminComponents({ address: "{bad-json" }, {
        WHATSAPP_ORDER_CURRENCY: "",
        WHATSAPP_ORDER_TIMEZONE: "UTC"
      })), expectedAdmin);
      assert.deepEqual(textValues(buildCustomerComponents({}, {})), [
        "Not provided",
        "No items",
        "INR 0.00",
        "Not provided / Not provided",
        "Not provided"
      ]);
      assert.deepEqual(parseAddress("{bad-json"), {});
      assert.equal(formatAddress([]), "Not provided");
      assert.equal(formatItems(null), "No items");
      assert.equal(formatMoney("not-a-number", "GBP"), "GBP 0.00");
    });

    test("invalid timezone falls back to an ISO date and configured currency is honored", () => {
      const order = completeOrder({
        items: [{ product_name: "Case", quantity: "bad", price: null }],
        final_amount: "19.5"
      });
      const values = textValues(buildAdminComponents(order, {
        WHATSAPP_ORDER_TIMEZONE: "Not/A_Timezone",
        WHATSAPP_ORDER_CURRENCY: "JPY"
      }));

      assert.equal(values[1], "2026-01-02T16:04:05.000Z");
      assert.equal(values[5], "Case x 0 @ JPY 0.00");
      assert.equal(values[6], "JPY 19.50");
    });

    test("enqueue writes an admin event and a separately consent-gated customer event", async () => {
      const connection = new EnqueueConnection();
      const { service, logs } = serviceFixture();
      const result = await service.enqueueForOrder(connection, completeOrder({
        customer_phone: "98765 43210"
      }));

      assert.deepEqual(result, { adminQueued: true, customerQueued: true });
      assert.equal(connection.rows.length, 2);
      assert.deepEqual(connection.rows.map((row) => row.notification_kind), [
        ADMIN_KIND,
        CUSTOMER_KIND
      ]);
      assert.deepEqual(connection.rows.map((row) => row.recipient), [
        ADMIN_PHONE,
        CUSTOMER_PHONE
      ]);
      assert.deepEqual(connection.rows.map((row) => row.template_name), [
        "admin_order_created",
        "customer_order_created"
      ]);
      for (const row of connection.rows) {
        assert.match(row.id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        assert.match(row.dedupe_key, /^[0-9a-f]{64}$/);
        assert.deepEqual(JSON.parse(row.payload), {
          order_id: ORDER_ID,
          created_at: "2026-01-02T16:04:05.000Z",
          customer_name: "Fallback Customer",
          customer_phone: "98765 43210",
          customer_email: "ada@example.test",
          items: completeOrder().items,
          final_amount: 28,
          payment_method: "online",
          payment_status: "paid",
          address: completeOrder().address
        });
      }
      assert.equal(logs.length, 0);
    });

    test("customer event requires feature enablement, literal consent, valid phone, and valid template", async (t) => {
      const cases = [
        ["feature disabled", { WHATSAPP_CUSTOMER_CONFIRMATION_ENABLED: "false" }, {}],
        ["consent false", {}, { customer_whatsapp_consent: false }],
        ["string consent", {}, { customer_whatsapp_consent: "true" }],
        ["invalid phone", {}, { customer_phone: "not-a-phone" }],
        ["missing template", { WHATSAPP_CUSTOMER_ORDER_TEMPLATE_NAME: "" }, {}]
      ];

      for (const [name, env, order] of cases) {
        await t.test(name, async () => {
          const connection = new EnqueueConnection();
          const { service } = serviceFixture({ env });
          const result = await service.enqueueForOrder(connection, completeOrder(order));
          assert.deepEqual(result, { adminQueued: true, customerQueued: false });
          assert.deepEqual(connection.rows.map((row) => row.notification_kind), [ADMIN_KIND]);
        });
      }
    });

    test("online dedupe uses payment ID, COD dedupe uses order ID, and keys separate kind and recipient", () => {
      const common = {
        kind: ADMIN_KIND,
        orderId: ORDER_ID,
        paymentMethod: "online",
        paymentId: "pay_same",
        recipient: ADMIN_PHONE
      };
      const online = createDedupeKey(common);
      assert.equal(online, createDedupeKey({ ...common, orderId: OTHER_ORDER_ID }));
      assert.notEqual(online, createDedupeKey({ ...common, paymentId: "pay_other" }));
      assert.notEqual(online, createDedupeKey({ ...common, kind: CUSTOMER_KIND }));
      assert.notEqual(online, createDedupeKey({ ...common, recipient: CUSTOMER_PHONE }));

      const cod = createDedupeKey({
        ...common,
        paymentMethod: "cod",
        paymentId: "ignored-one"
      });
      assert.equal(cod, createDedupeKey({
        ...common,
        paymentMethod: "cod",
        paymentId: "ignored-two"
      }));
      assert.notEqual(cod, createDedupeKey({
        ...common,
        orderId: OTHER_ORDER_ID,
        paymentMethod: "cod"
      }));
    });

    test("duplicate keys are ignored and reported as not queued under current INSERT IGNORE behavior", async () => {
      const onlineConnection = new EnqueueConnection();
      const { service: onlineService } = serviceFixture({
        env: { WHATSAPP_CUSTOMER_CONFIRMATION_ENABLED: "false" }
      });
      const firstOnline = await onlineService.enqueueForOrder(
        onlineConnection,
        completeOrder({ customer_whatsapp_consent: false })
      );
      const duplicatePayment = await onlineService.enqueueForOrder(
        onlineConnection,
        completeOrder({
          id: OTHER_ORDER_ID,
          customer_whatsapp_consent: false
        })
      );
      assert.deepEqual(firstOnline, { adminQueued: true, customerQueued: false });
      assert.deepEqual(duplicatePayment, { adminQueued: false, customerQueued: false });
      assert.equal(onlineConnection.rows.length, 1);
      assert.equal(onlineConnection.calls.length, 2);

      const codConnection = new EnqueueConnection();
      const { service: codService } = serviceFixture({
        env: { WHATSAPP_CUSTOMER_CONFIRMATION_ENABLED: "false" }
      });
      const cod = completeOrder({
        payment_method: "cod",
        payment_id: "first-ignored",
        customer_whatsapp_consent: false
      });
      assert.equal((await codService.enqueueForOrder(codConnection, cod)).adminQueued, true);
      assert.equal((await codService.enqueueForOrder(codConnection, {
        ...cod,
        payment_id: "second-ignored"
      })).adminQueued, false);
      assert.equal((await codService.enqueueForOrder(codConnection, {
        ...cod,
        id: OTHER_ORDER_ID
      })).adminQueued, true);
      assert.equal(codConnection.rows.length, 2);
    });

    test("claim and successful processing write the Meta message ID", async () => {
      const event = pendingEvent();
      const f = serviceFixture({ rows: [event] });

      await f.service.processPending();

      assert.equal(f.whatsapp.calls.length, 1);
      assert.deepEqual(f.whatsapp.calls[0], {
        to: ADMIN_PHONE,
        templateName: "admin_order_created",
        language: "en_US",
        components: buildAdminComponents(JSON.parse(event.payload), BASE_ENV)
      });
      assert.equal(f.db.rows[0].status, "sent");
      assert.equal(f.db.rows[0].meta_message_id, "wamid.meta-accepted");
      assert.equal(f.db.rows[0].last_error_code, null);
      assert.equal(f.db.rows[0].attempt_count, 1);
      assert.equal(f.db.rows[0].claim_token, null);
      assert.equal(f.db.rows[0].sent_at.getTime(), NOW);
      assert.equal(f.logs.length, 0);
    });

    test("competing processPending calls sharing an outbox do not double-send", async () => {
      let releaseSend;
      let signalStarted;
      const started = new Promise((resolve) => { signalStarted = resolve; });
      const blocked = new Promise((resolve) => { releaseSend = resolve; });
      let sends = 0;
      const whatsapp = validWhatsApp({
        async sendTemplate(request) {
          this.calls.push(request);
          sends += 1;
          signalStarted();
          await blocked;
          return { messageId: "wamid.once" };
        }
      });
      const db = new OutboxDatabase([pendingEvent()]);
      const first = serviceFixture({ db, whatsapp }).service;
      const second = serviceFixture({ db, whatsapp }).service;

      const firstRun = first.processPending();
      await started;
      const secondRun = second.processPending();
      await secondRun;
      assert.equal(sends, 1);
      assert.equal(db.rows[0].status, "processing");

      releaseSend();
      await firstRun;
      assert.equal(sends, 1);
      assert.equal(db.rows[0].status, "sent");
      assert.equal(db.rows[0].attempt_count, 1);
      assert.equal(db.rows[0].meta_message_id, "wamid.once");
    });

    test("provider rejection becomes failed and timeout becomes unknown, with neither retried", async (t) => {
      const cases = [
        [
          "missing template",
          new WhatsAppError(`${ACCESS_TOKEN} ${ADMIN_PHONE} ${PRIVATE_ADDRESS}`, {
            status: 404,
            code: 132001
          }),
          "failed",
          "132001"
        ],
        [
          "provider rejection",
          new WhatsAppError(`${ACCESS_TOKEN} ${ADMIN_PHONE} ${PRIVATE_ADDRESS}`, {
            status: 400,
            code: 132000
          }),
          "failed",
          "132000"
        ],
        [
          "timeout",
          new WhatsAppError(`${ACCESS_TOKEN} ${ADMIN_PHONE} ${PRIVATE_ADDRESS}`, {
            timedOut: true,
            unknownDelivery: true
          }),
          "unknown",
          "delivery_unknown"
        ]
      ];

      for (const [name, error, expectedStatus, expectedCode] of cases) {
        await t.test(name, async () => {
          const whatsapp = validWhatsApp({
            async sendTemplate(request) {
              this.calls.push(request);
              throw error;
            }
          });
          const f = serviceFixture({ rows: [pendingEvent()], whatsapp });

          await f.service.processPending();
          await f.service.processPending();

          assert.equal(whatsapp.calls.length, 1);
          assert.equal(f.db.rows[0].status, expectedStatus);
          assert.equal(f.db.rows[0].last_error_code, expectedCode);
          assert.equal(f.db.rows[0].meta_message_id, null);
          assert.equal(f.db.rows[0].attempt_count, 1);
          assert.equal(f.db.rows[0].claim_token, null);
          assert.equal(f.logs.length, 1);
          assert.deepEqual(f.logs[0], [
            "WhatsApp order notification failed",
            {
              notificationId: "notification-1",
              status: expectedStatus,
              providerCode: error.code
            }
          ]);

          const visible = JSON.stringify(f.logs);
          const payload = pendingEvent().payload;
          for (const secret of [ACCESS_TOKEN, ADMIN_PHONE, CUSTOMER_PHONE, PRIVATE_ADDRESS, payload]) {
            assert.equal(visible.includes(secret), false, `log leaked ${secret}`);
          }
        });
      }
    });

    test("stale processing claims become unknown without being sent or retried", async () => {
      const f = serviceFixture({ rows: [pendingEvent({
        status: "processing",
        attempt_count: 1,
        claim_token: "abandoned-claim",
        claimed_at: new Date(NOW - 11 * 60 * 1000)
      })] });

      await f.service.processPending();
      await f.service.processPending();

      assert.equal(f.db.rows[0].status, "unknown");
      assert.equal(f.db.rows[0].last_error_code, "stale_claim");
      assert.equal(f.db.rows[0].attempt_count, 1);
      assert.equal(f.whatsapp.calls.length, 0);
      assert.equal(f.logs.length, 0);
      assert.deepEqual(f.db.calls[0].params, [10]);
    });

    test("worker database errors report safe diagnostics and allow a later pass to recover", async (t) => {
      for (const [code, errno, expectedCode] of [
        ["ER_NO_SUCH_TABLE", 1146, "ER_NO_SUCH_TABLE"],
        ["ER_BAD_FIELD_ERROR", 1054, "ER_BAD_FIELD_ERROR"],
        ["ECONNREFUSED", -4078, "ECONNREFUSED"],
        [ACCESS_TOKEN, undefined, undefined]
      ]) {
        await t.test(code, async () => {
          const db = new OutboxDatabase([pendingEvent()]);
          const query = db.query.bind(db);
          let fail = true;
          db.query = async (...args) => {
            if (fail) {
              fail = false;
              throw Object.assign(new Error(`${ACCESS_TOKEN} ${PRIVATE_ADDRESS}`), {
                code, errno, sql: pendingEvent().payload
              });
            }
            return query(...args);
          };
          const f = serviceFixture({ db });
          await f.service.processPending();
          assert.equal(f.whatsapp.calls.length, 0);
          assert.equal(f.db.rows[0].status, "pending");
          assert.equal(f.logs[0][0], "WhatsApp notification worker failed");
          assert.equal(f.logs[0][1].code, expectedCode);
          assert.equal(f.logs[0][1].errno, errno);
          if (code.startsWith("ER_")) assert.match(f.logs[0][1].hint, /migrations\/20261112_create_whatsapp_notification_outbox\.sql/);
          const visible = JSON.stringify(f.logs);
          for (const secret of [ACCESS_TOKEN, PRIVATE_ADDRESS, pendingEvent().payload]) {
            assert.equal(visible.includes(secret), false, `log leaked ${secret}`);
          }
          await f.service.processPending();
          assert.equal(f.db.rows[0].status, "sent");
          assert.equal(f.whatsapp.calls.length, 1);
        });
      }
    });

    test("failed status persistence logs safe database details and does not resend the claim", async () => {
      const db = new OutboxDatabase([pendingEvent()]);
      const query = db.query.bind(db);
      db.query = async (sql, params) => {
        if (sql.includes("SET status = ?")) {
          throw Object.assign(new Error(`${ACCESS_TOKEN} ${PRIVATE_ADDRESS}`), {
            code: "ER_BAD_FIELD_ERROR", errno: 1054, sql
          });
        }
        return query(sql, params);
      };
      const whatsapp = validWhatsApp({ async sendTemplate(request) {
        this.calls.push(request);
        throw new WhatsAppError("template missing", { status: 404, code: 132001 });
      } });
      const f = serviceFixture({ db, whatsapp });
      await f.service.processPending();
      await f.service.processPending();
      assert.equal(whatsapp.calls.length, 1);
      assert.equal(db.rows[0].status, "processing");
      assert.equal(f.logs[0][0], "Failed to update WhatsApp notification status");
      assert.equal(f.logs[0][1].code, "ER_BAD_FIELD_ERROR");
      assert.equal(f.logs[1][1].providerCode, 132001);
      const visible = JSON.stringify(f.logs);
      assert.equal(visible.includes(ACCESS_TOKEN), false);
      assert.equal(visible.includes(PRIVATE_ADDRESS), false);
    });

    test("missing admin configuration avoids enqueue and worker database processing", async () => {
      const db = {
        calls: [],
        async query(...args) {
          this.calls.push(args);
          throw new Error("database must not be touched");
        }
      };
      const whatsapp = validWhatsApp();
      const { logs, logger } = createLogger();
      const service = createOrderNotificationService({
        db,
        whatsapp,
        env: { ...BASE_ENV, WHATSAPP_ADMIN_PHONE: "" },
        logger,
        now: () => new Date(NOW)
      });
      const connection = new EnqueueConnection();

      assert.equal(service.isConfigured(), false);
      assert.deepEqual(await service.enqueueForOrder(connection, completeOrder()), {
        adminQueued: false,
        customerQueued: false
      });
      await service.processPending();

      assert.equal(connection.calls.length, 0);
      assert.equal(db.calls.length, 0);
      assert.equal(whatsapp.calls.length, 0);
      assert.deepEqual(logs, [[
        "WhatsApp admin order notification is not configured"
      ]]);
      const visible = JSON.stringify(logs);
      assert.equal(visible.includes(ACCESS_TOKEN), false);
      assert.equal(visible.includes(PRIVATE_ADDRESS), false);
    });

    test("migration enforces unique dedupe and the terminal unknown state", () => {
      const migration = fs.readFileSync(path.join(
        __dirname,
        "migrations",
        "20261112_create_whatsapp_notification_outbox.sql"
      ), "utf8");

      assert.match(migration, /UNIQUE KEY uq_whatsapp_notification_dedupe \(dedupe_key\)/);
      assert.match(migration, /status ENUM\('pending', 'processing', 'sent', 'failed', 'unknown'\)/);
      assert.match(migration, /UNIQUE KEY uq_whatsapp_notification_claim \(claim_token\)/);
    });

    test("checkout keeps writes transactional and notification processing after commit", () => {
      const source = fs.readFileSync(__filename, "utf8");
      assert.match(source, /const result = await work\(connection\);\s*await connection\.commit\(\);/);
      assert.match(source, /await orderNotifications\.enqueueForOrder\(connection/);
      assert.match(source, /res\.json\(completed\.result\);\s*if \(completed\.created\) orderNotifications\.kick\(\);/);
    });
  }

  {
    const assert = require('node:assert/strict');
    const { test } = require('node:test');
    const { getProduct, listProducts, parseProductPage } = storefrontProductSupport;

    test('product pagination is opt-in and rejects malformed or oversized query values', () => {
      assert.equal(parseProductPage({}), null);
      assert.deepEqual(parseProductPage({ limit: '24' }), [24, 0]);
      assert.deepEqual(parseProductPage({ limit: '10', offset: '20' }), [10, 20]);
      for (const params of [{ offset: '0' }, { limit: '101' }, { limit: ['1', '2'] }, { limit: '1', offset: '-1' }]) {
        assert.throws(() => parseProductPage(params), RangeError);
      }
    });

    test('a page retains stock and names for combo components beyond that page', async () => {
      const combo = { id: 'combo', category: 'Gift Combo', price: '99', stock: 20,
        images: '["/uploads/combo.png"]', combo_items: [{ product_id: 'mug', quantity: 2 }] };
      const mug = { id: 'mug', category: 'Mug', name: 'Test mug', stock: 5, is_active: 1 };
      const calls = [];
      const db = { query(sql, params) {
        calls.push({ sql, params });
        return Promise.resolve([calls.length === 1 ? [combo] : [mug]]);
      } };
      const [product] = await listProducts(db, [1, 2]);
      assert.match(calls[0].sql, /ORDER BY created_at DESC, id DESC LIMIT \? OFFSET \?/);
      assert.deepEqual(calls.map(({ params }) => params), [[1, 2], [['mug']]]);
      assert.equal(product.stock, 2);
      assert.deepEqual(product.combo_items, [{ product_id: 'mug', quantity: 2, name: 'Test mug' }]);
      assert.equal(product.price, 99);
      assert.deepEqual(product.images, ['/uploads/combo.png']);
      assert.equal('image_variants' in product, false);
    });

    test('a legacy product with malformed optional JSON still loads its original image', async () => {
      const row = { id: 'frame', category: 'frame', price: '50', tags: '{', image_url: '/uploads/frame.jpg' };
      const db = { query: async () => [[row]] };
      const product = await getProduct(db, 'frame', (images) => ({ image_variants: { [images[0]]: [{ width: 320, url: '/uploads/frame.webp' }] } }));
      assert.deepEqual(product.tags, []);
      assert.deepEqual(product.images, ['/uploads/frame.jpg']);
      assert.deepEqual(product.image_variants['/uploads/frame.jpg'], [{ width: 320, url: '/uploads/frame.webp' }]);
    });
  }

  {
    const assert = require("node:assert/strict");
    const express = require("express");
    const { test } = require("node:test");
    const { createPhoneCoverAdminRouter } = phoneCoverAdminSupport;

    test("phone-cover admin keeps its API shapes and rolls back incomplete catalog writes", async (t) => {
      const calls = [];
      let rejectCompatibility = false;
      let connections = 0;
      const query = async (sql, params) => {
        calls.push({ sql, params });
        if (rejectCompatibility && sql.includes("INSERT INTO phone_cover_product_models")) {
          throw Object.assign(new Error("Fixture write failed"), { code: "FIXTURE_WRITE_FAILED" });
        }
        return [{ affectedRows: 1 }];
      };
      const db = {
        query,
        async getConnection() {
          connections += 1;
          return {
            query,
            async beginTransaction() { calls.push("begin"); },
            async commit() { calls.push("commit"); },
            async rollback() { calls.push("rollback"); },
            release() { calls.push("release"); },
          };
        },
      };
      const defaultSettings = {
        hero_badge: "Phone Cover Studio",
        hero_title: "Design Your Phone Cover",
        max_upload_mb: 10,
        min_image_width: 1200,
        min_image_height: 1600,
        is_enabled: true,
      };
      const products = [{ id: "cover-1", supported_model_ids: ["model-1"] }];
      const app = express();
      app.use(express.json());
      app.use("/api/admin/phone-cover", (req, res, next) => {
        if (req.get("Authorization") !== "Bearer fixture") return res.sendStatus(401);
        next();
      }, createPhoneCoverAdminRouter({
        db,
        defaultSettings,
        readProducts: async () => products,
        readSettings: async () => defaultSettings,
      }));

      const server = await new Promise((resolve, reject) => {
        const listener = app.listen(0, "127.0.0.1", (error) => error ? reject(error) : resolve(listener));
      });
      t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      }));
      const base = `http://127.0.0.1:${server.address().port}/api/admin/phone-cover`;
      const request = (path, method = "GET", body) => fetch(base + path, {
        method,
        headers: { Authorization: "Bearer fixture", "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });

      const unauthorized = await fetch(base + "/products");
      assert.equal(unauthorized.status, 401);
      await unauthorized.text();
      assert.deepEqual(await (await request("/products")).json(), products);
      assert.deepEqual(await (await request("/settings")).json(), defaultSettings);
      assert.equal(calls.length, 0);

      const brandResponse = await request("/brands", "POST", { name: "  Phone Brand  ", is_active: false });
      const brand = await brandResponse.json();
      assert.equal(brandResponse.status, 200);
      assert.equal(brand.name, "Phone Brand");
      assert.equal(brand.slug, "phone-brand");
      assert.equal(brand.is_active, 0);
      assert.equal(calls.at(-1).params[0].id, brand.id);
      const update = await request("/brands/" + brand.id, "PUT", { name: "Phone Brand Updated", slug: "Ｐｈｏｎｅ Brand Updated" });
      assert.deepEqual(await update.json(), { success: true });
      assert.equal(calls.at(-1).params[0].slug, "phone-brand-updated");

      const invalid = await request("/products", "POST", { name: "Case", price: -1 });
      assert.equal(invalid.status, 400);
      assert.equal(connections, 0);
      await invalid.json();

      calls.length = 0;
      const createdResponse = await request("/products", "POST", {
        name: "Fixture Cover",
        price: 199,
        model_ids: ["model-1", { id: "model-2", sku: " OPTION ", stock_override: 2.9, is_active: false }, "model-1"],
      });
      const created = await createdResponse.json();
      assert.equal(createdResponse.status, 201);
      assert.equal(created.message, "Phone-cover product created");
      assert.equal(calls[0], "begin");
      assert.equal(calls[1].params[0].category, "phone-cover");
      assert.equal(calls[2].params[0].product_id, created.id);
      assert.deepEqual(calls[4].params[0].map((row) => row.slice(1)), [
        [created.id, "model-1", null, null, null, 1],
        [created.id, "model-2", "OPTION", null, 2, 0],
      ]);
      assert.deepEqual(calls.slice(-2), ["commit", "release"]);

      calls.length = 0;
      rejectCompatibility = true;
      const failure = await request("/products/cover-1/models", "PUT", { models: ["new-model"] });
      assert.equal(failure.status, 500);
      assert.deepEqual(await failure.json(), { message: "Failed to update product compatibility" });
      assert.deepEqual(calls.slice(-2), ["rollback", "release"]);
      assert.ok(!calls.includes("commit"));
    });
  }

  {
    const assert = require("node:assert/strict");
    const { test } = require("node:test");
    const { renderOrderInvoice } = invoiceSupport;

    test("invoice renders the order details and preserves zero shipping, tax, and total", () => {
      const html = renderOrderInvoice({
        id: "97b16f0e-fixture",
        created_at: "2026-11-30T10:00:00Z",
        address: JSON.stringify({ full_name: "Sample Customer", address_line1: "Sample Road", city: "Delhi" }),
        status: "processing",
        payment_method: "cod",
        subtotal: "299.00",
        shipping_charge: 0,
        tax: 0,
        discount: "299.00",
        final_amount: 0,
      }, [{
        product_name: "Custom Phone Cover",
        quantity: 1,
        price: "299",
        customization: { brand: "Apple", model: "iPhone 14", coverType: "Custom Print Cover" },
      }]);
      assert.match(html, /No\. 97B16F0E/);
      assert.match(html, /30 November 2026/);
      assert.match(html, /Sample Customer/);
      assert.match(html, /Apple iPhone 14 · Custom Print Cover/);
      assert.match(html, /Cash on Delivery/);
      assert.match(html, /<dt>Shipping<\/dt><dd>₹0<\/dd>/);
      assert.match(html, /<dt>Tax<\/dt><dd>₹0<\/dd>/);
      assert.match(html, /<dt>Discount<\/dt><dd>-₹299<\/dd>/);
      assert.match(html, /class="total-value">₹0<\/strong>/);
    });

    test("invoice escapes saved display text and keeps payment references for online orders", () => {
      const html = renderOrderInvoice({
        id: "fixture-2",
        address: { full_name: 'Receiver <Studio> & Co.' },
        payment_method: "online",
        payment_status: "paid",
        payment_id: "reference&01",
        shipping_charge: 0,
      }, [{
        product_name: "Print <Matte>",
        quantity: 2,
        price: 99,
        customization: '{"text":"Anna & Lee"}',
      }]);
      assert.match(html, /Receiver &lt;Studio&gt; &amp; Co\./);
      assert.match(html, /Print &lt;Matte&gt;/);
      assert.match(html, /Anna &amp; Lee/);
      assert.match(html, /Paid via Razorpay/);
      assert.match(html, /reference&amp;01/);
      assert.match(html, /class="total-value">₹198<\/strong>/);
    });
  }
}

if (require.main === module) {
  const [command, ...args] = process.argv.slice(2);
  switch (command) {
    case "--migrate-phone-covers":
      runPhoneCoverMigration();
      break;
    case "--generate-product-images":
      runImageGenerator(args);
      break;
    case "--test":
      registerTests();
      break;
    case undefined:
      startServer().catch((err) => {
        console.error(err instanceof StartupMigrationError ? err.message : "Server startup failed");
        process.exitCode = 1;
      });
      break;
    default:
      console.error("Unknown server command:", command);
      process.exitCode = 1;
  }
}

module.exports = { startServer };
