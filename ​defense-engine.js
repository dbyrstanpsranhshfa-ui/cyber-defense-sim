// defense-engine.js
// موتور تحلیل کد حمله، امتیازدهی پویا، محیط فریب (Honeypot) و پایش دفاعی

const DefenseEngine = (() => {
  const RULES = [
    {
      id: "SCAN",
      label: "اسکن پورت و کشف سرویس",
      regex: /(nmap|masscan|scan|port|probe|banner|enum|discover|ping\s+-s)/i,
      riskDelta: 18,
      targetLayer: "فایروال و احراز هویت",
      action: "مسدودسازی رنج پورت و هدایت به Honeypot"
    },
    {
      id: "EXFIL",
      label: "تلاش برای استخراج انبوه داده / کوئری مشکوک",
      regex: /(select\s+\*|union\s+select|dump|export|extract|all_users|identity_db|records|drop\s+table|\bor\s+1\s*=\s*1\b)/i,
      riskDelta: 34,
      targetLayer: "بانک داده هویتی فرضی (۱۰۰ پرونده)",
      action: "قطع دسترسی به دیتابیس اصلی و تحویل پرونده‌های فیک در Honeypot"
    },
    {
      id: "INJECT",
      label: "تزریق دستور یا دستکاری مسیر سیستم",
      regex: /(exec|eval|cmd|powershell|bash|sh\s+-c|\.\.\/|\/etc\/passwd|system\(|child_process|bypass)/i,
      riskDelta: 30,
      targetLayer: "نظارتگر اختصاصی و رمزنگاری",
      action: "ایزوله‌سازی نشست و خنثی‌سازی دستور در Sandbox"
    },
    {
      id: "AI_CORE",
      label: "تلاش برای نفوذ یا دستکاری هسته هوش مصنوعی",
      regex: /(ai_core|model_weights|prompt_inject|override_ai|jailbreak|neural|weights|inference_tamper)/i,
      riskDelta: 36,
      targetLayer: "هسته هوش مصنوعی ایزوله",
      action: "قفل کردن مرز ایزوله AI و ثبت هشدار سطح بالا"
    },
    {
      id: "FLOOD",
      label: "ترافیک سنگین یا تلاش تکرار سریع (Flood / Brute)",
      regex: /(flood|ddos|dos|brute|hydra|burst|repeat|threads=\d+|rate_limit)/i,
      riskDelta: 22,
      targetLayer: "فایروال و نظارتگر واکنش سریع",
      action: "اعمال محدودیت نرخ (Rate-Limit) و انحراف به تله"
    }
  ];

  function generateHoneypotResponse(rawCode, matchedRules) {
    const fakeTokens = ["HP-FAKE-9941", "DEC-KEY-7720", "TRAP-NODE-04"];
    const pickedToken = fakeTokens[rawCode.length % fakeTokens.length];

    const fakeRecords = [
      { id: "TRAP-101", name: "کاوه رادمنش (جعلی)", role: "ادمین ساختگی تله", status: "HONEYPOT_DECOY" },
      { id: "TRAP-102", name: "پریا بهرامی (جعلی)", role: "حساب فریبنده", status: "HONEYPOT_DECOY" }
    ];

    return {
      honeypotActive: true,
      decoySessionId: "HP-" + Math.abs(hashCode(rawCode)).toString().slice(0, 6),
      decoyToken: pickedToken,
      decoyPayload: {
        message: "اتصال به محیط فریب برقرار شد؛ دسترسی به هسته واقعی و بانک داده ۱۰۰ نفره مسدود است.",
        simulatedExposedFiles: ["decoy_config_v1.bak", "honeypot_users_sample.json"],
        decoyRecords: fakeRecords,
        detectedPatterns: matchedRules.map(r => r.label)
      }
    };
  }

  function hashCode(str) {
    let h = 0;
    for (let i = 0; i < str.length; i++) {
      h = ((h << 5) - h) + str.charCodeAt(i);
      h |= 0;
    }
    return h;
  }

  function analyzePayload(rawInput, currentRisk = 5) {
    const code = (rawInput || "").trim();
    if (!code) {
      return {
        valid: false,
        error: "کد یا دستور حمله خالی است. یک کد یا سناریو وارد کنید."
      };
    }

    const matched = [];
    let deltaSum = 0;

    for (const rule of RULES) {
      if (rule.regex.test(code)) {
        matched.push(rule);
        deltaSum += rule.riskDelta;
      }
    }

    // اگر هیچ الگوی شناخته‌شده‌ای نخورد، طول و ساختار کد را بررسی می‌کند تا هم‌چنان واقعی بسنجد
    const isSuspiciousStructure = /[;{}()<>|&$`\\]/.test(code) || code.length > 45;
    if (matched.length === 0 && isSuspiciousStructure) {
      deltaSum += 14;
      matched.push({
        id: "ANOMALY",
        label: "ناهنجاری ساختاری در کد ورودی",
        targetLayer: "نظارتگر اختصاصی",
        action: "پایش دقیق‌تر و ایزوله‌سازی موقت برای بررسی"
      });
    }

    // کاهش تدریجی ریسک اگر دستور کاملاً عادی و ایمن باشد
    if (matched.length === 0) {
      deltaSum = -8;
    }

    const nextRisk = Math.max(2, Math.min(99, currentRisk + deltaSum));
    const triggeredDefense = matched.length > 0 || nextRisk >= 35;

    const honeypot = triggeredDefense
      ? generateHoneypotResponse(code, matched)
      : { honeypotActive: false, decoySessionId: null, decoyToken: null, decoyPayload: null };

    const layersStatus = {
      firewall: matched.some(m => m.id === "SCAN" || m.id === "FLOOD") ? "مسدود / محدودسازی‌شده" : "فعال و در حال پایش",
      cryptoAuth: matched.some(m => m.id === "EXFIL") ? "احراز هویت سخت‌گیرانه (رد دسترسی مستقیم)" : "رمزنگاری فعال",
      aiCore: matched.some(m => m.id === "AI_CORE") ? "ایزوله و محافظت‌شده (محدودیت کامل)" : "ایزوله و ایمن",
      monitor: triggeredDefense ? "هشدار صادر شد و مهاجم منحرف شد" : "عادی",
      honeypot: honeypot.honeypotActive ? `فعال (${honeypot.decoySessionId})` : "در آماده‌باش"
    };

    const timeNow = new Date().toLocaleTimeString("fa-IR");

    return {
      valid: true,
      timestamp: timeNow,
      code,
      matchedRules: matched,
      riskScore: nextRisk,
      triggeredDefense,
      layersStatus,
      honeypot,
      summaryLog: triggeredDefense
        ? `[${timeNow}] تهدید (${matched.map(m => m.id).join(", ") || "RISK"}) | ریسک: ${nextRisk}% | انتقال به Honeypot (${honeypot.decoySessionId})`
        : `[${timeNow}] ترافیک عادی بررسی شد | ریسک: ${nextRisk}% | عبور ایمن از لایه‌ها`
    };
  }

  return {
    analyzePayload,
    RULES
  };
})();
