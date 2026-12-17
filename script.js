/* ==========================================================================
   Password Strength Analyzer - Client-Side Engine & UI Controller
   100% Local Processing | Zero Network Calls | Zero Storage Persistence
   ========================================================================== */

(() => {
  "use strict";

  // ------------------------------------------------------------------------
  // 1. Constants & Pattern Dictionaries
  // ------------------------------------------------------------------------
  const CHARSET = {
    uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lowercase: "abcdefghijklmnopqrstuvwxyz",
    numbers: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{};:,.<>?/\\|~`"
  };

  // Curated local dictionary of very common passwords and weak base words
  const COMMON_PASSWORDS = new Set([
    "password", "passw0rd", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "qwertyuiop", "abc123", "letmein", "welcome", "admin", "administrator",
    "root", "iloveyou", "monkey", "dragon", "sunshine", "princess", "football",
    "baseball", "master", "shadow", "superman", "trustno1", "111111", "000000",
    "654321", "zaq12wsx", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "login",
    "guest", "test", "secret", "changeme", "pass123", "p@ssword", "p@ssw0rd",
    "qwerty123", "password1", "password123", "admin123", "welcome1", "1q2w3e4r",
    "charlie", "donald", "michael", "ashley", "bailey", "batman", "starwars"
  ]);

  // Keyboard & character sequences used to detect predictable walks
  const SEQUENCES = [
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm"
  ];

  // Offline GPU cracking benchmark: 10 billion (10^10) guesses/second
  const GUESSES_PER_SECOND = 1e10;

  // ------------------------------------------------------------------------
  // 2. DOM Element References
  // ------------------------------------------------------------------------
  const dom = {
    // Navigation
    navToggle: document.getElementById("navToggle"),
    navMenu: document.getElementById("navMenu"),
    navLinks: document.querySelectorAll(".nav-link"),

    // Analyzer
    passwordInput: document.getElementById("passwordInput"),
    toggleVisibilityBtn: document.getElementById("toggleVisibilityBtn"),
    eyeOpenIcon: document.getElementById("eyeOpenIcon"),
    eyeClosedIcon: document.getElementById("eyeClosedIcon"),
    copyAnalyzerBtn: document.getElementById("copyAnalyzerBtn"),
    resetAnalyzerBtn: document.getElementById("resetAnalyzerBtn"),

    // Strength Meter & Metrics
    strengthMeterBlock: document.getElementById("strengthMeterBlock"),
    strengthBadge: document.getElementById("strengthBadge"),
    strengthProgressBar: document.getElementById("strengthProgressBar"),
    meterFill: document.getElementById("meterFill"),
    scoreValue: document.getElementById("scoreValue"),
    entropyValue: document.getElementById("entropyValue"),
    crackTimeValue: document.getElementById("crackTimeValue"),
    lengthUniqueValue: document.getElementById("lengthUniqueValue"),
    feedbackList: document.getElementById("feedbackList"),

    // Checklist & Counts
    checklistCounter: document.getElementById("checklistCounter"),
    checkItems: document.querySelectorAll("#securityChecklist .check-item"),
    countUpper: document.getElementById("countUpper"),
    countLower: document.getElementById("countLower"),
    countDigits: document.getElementById("countDigits"),
    countSymbols: document.getElementById("countSymbols"),

    // Generator
    generatedPasswordOutput: document.getElementById("generatedPasswordOutput"),
    copyGeneratedBtn: document.getElementById("copyGeneratedBtn"),
    regenerateBtn: document.getElementById("regenerateBtn"),
    analyzeGeneratedBtn: document.getElementById("analyzeGeneratedBtn"),
    genStrengthPreview: document.getElementById("genStrengthPreview"),
    genOptionWarning: document.getElementById("genOptionWarning"),
    lengthSlider: document.getElementById("lengthSlider"),
    lengthNumberInput: document.getElementById("lengthNumberInput"),
    decreaseLengthBtn: document.getElementById("decreaseLengthBtn"),
    increaseLengthBtn: document.getElementById("increaseLengthBtn"),
    optUppercase: document.getElementById("optUppercase"),
    optLowercase: document.getElementById("optLowercase"),
    optNumbers: document.getElementById("optNumbers"),
    optSymbols: document.getElementById("optSymbols"),

    // Toast
    toastNotification: document.getElementById("toastNotification")
  };

  let toastTimer = null;

  // ------------------------------------------------------------------------
  // 3. Utility Helpers
  // ------------------------------------------------------------------------

  /**
   * Displays a brief non-intrusive toast message at the bottom of the screen.
   */
  function showToast(message) {
    if (!dom.toastNotification) return;
    dom.toastNotification.textContent = message;
    dom.toastNotification.classList.add("is-visible");

    if (toastTimer) {
      clearTimeout(toastTimer);
    }

    toastTimer = setTimeout(() => {
      dom.toastNotification.classList.remove("is-visible");
    }, 2400);
  }

  /**
   * Copies text to clipboard using the modern Clipboard API, with a fallback
   * for file:// origins or older browser contexts.
   */
  async function copyToClipboard(text, triggerButton, defaultLabel) {
    if (!text) return false;

    let success = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        success = true;
      } else {
        throw new Error("Clipboard API unavailable in current context");
      }
    } catch {
      // Fallback textarea method
      const tempArea = document.createElement("textarea");
      tempArea.value = text;
      tempArea.setAttribute("readonly", "");
      tempArea.style.position = "fixed";
      tempArea.style.opacity = "0";
      tempArea.style.left = "-9999px";
      document.body.appendChild(tempArea);
      tempArea.select();
      try {
        success = document.execCommand("copy");
      } catch {
        success = false;
      }
      document.body.removeChild(tempArea);
    }

    if (success) {
      showToast("Copied to clipboard!");
      if (triggerButton) {
        const labelSpan = triggerButton.querySelector("span");
        if (labelSpan) {
          labelSpan.textContent = "Copied!";
          setTimeout(() => {
            labelSpan.textContent = defaultLabel;
          }, 1600);
        }
      }
    } else {
      showToast("Unable to copy automatically. Please copy manually.");
    }

    return success;
  }

  /**
   * Normalizes common leetspeak substitutions to catch disguised dictionary words.
   */
  function normalizeLeetspeak(str) {
    const map = {
      "0": "o",
      "1": "i",
      "!": "i",
      "3": "e",
      "4": "a",
      "@": "a",
      "5": "s",
      "$": "s",
      "7": "t",
      "8": "b"
    };
    return str
      .toLowerCase()
      .split("")
      .map((ch) => map[ch] || ch)
      .join("");
  }

  /**
   * Checks if a password contains predictable sequential characters (length >= 4)
   * such as "1234", "abcd", "dcba", or "qwerty".
   */
  function findSequentialMatches(password) {
    const lower = password.toLowerCase();
    const matches = [];

    for (const seq of SEQUENCES) {
      const reversed = seq.split("").reverse().join("");
      for (const candidate of [seq, reversed]) {
        for (let i = 0; i <= candidate.length - 4; i++) {
          const chunk = candidate.slice(i, i + 4);
          if (lower.includes(chunk)) {
            matches.push(chunk);
          }
        }
      }
    }

    return [...new Set(matches)];
  }

  /**
   * Detects common dictionary passwords, disguised leetspeak words,
   * predictable sequences, and common year patterns (1950-2039).
   */
  function detectCommonPatterns(password) {
    const lower = password.toLowerCase();
    const normalized = normalizeLeetspeak(password);
    const reasons = [];

    if (COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(normalized)) {
      reasons.push("Exact match to a widely known common password");
    } else {
      // Check if a known common word (>= 5 chars) makes up a large part of the password
      for (const word of COMMON_PASSWORDS) {
        if (word.length >= 5 && (lower.includes(word) || normalized.includes(word))) {
          reasons.push(`Contains common pattern "${word}"`);
          break;
        }
      }
    }

    const sequences = findSequentialMatches(password);
    if (sequences.length > 0) {
      reasons.push(`Contains sequential pattern ("${sequences[0]}")`);
    }

    // Check for standalone or appended 4-digit years (e.g. 1995, 2024) in short passwords
    if (password.length <= 14 && /(19[5-9]\d|20[0-3]\d)/.test(password)) {
      reasons.push("Contains a predictable 4-digit year");
    }

    return {
      hasCommonPattern: reasons.length > 0,
      isExactCommon: COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(normalized),
      reasons,
      sequenceCount: sequences.length
    };
  }

  /**
   * Detects repeated character runs (e.g. "aaa") or repeating blocks (e.g. "ababab")
   * and unusually low character diversity.
   */
  function detectRepetitions(password) {
    const hasConsecutiveRun = /(.)\1{2,}/.test(password);
    const hasRepeatedBlock = /(.{1,4})\1{2,}/.test(password);
    const uniqueCount = new Set(password).size;
    const lowDiversity = password.length >= 6 && uniqueCount <= Math.ceil(password.length * 0.4);

    return {
      hasRepeats: hasConsecutiveRun || hasRepeatedBlock || lowDiversity,
      hasConsecutiveRun,
      hasRepeatedBlock,
      lowDiversity,
      uniqueCount
    };
  }

  /**
   * Formats an estimated crack duration in seconds into human-readable units.
   */
  function formatCrackTime(seconds) {
    if (!Number.isFinite(seconds) || seconds > 3.15576e16) {
      return "Millions+ years";
    }
    if (seconds < 1) return "Instant (< 1 sec)";
    if (seconds < 60) return `${Math.round(seconds)} sec`;

    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} min`;

    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hr${Math.round(hours) === 1 ? "" : "s"}`;

    const days = hours / 24;
    if (days < 30) return `${Math.round(days)} day${Math.round(days) === 1 ? "" : "s"}`;

    const months = days / 30.4375;
    if (months < 12) return `${Math.round(months)} mo${Math.round(months) === 1 ? "" : "s"}`;

    const years = days / 365.25;
    if (years < 100) return `${Math.round(years)} yr${Math.round(years) === 1 ? "" : "s"}`;
    if (years < 1000) return `${Math.round(years / 100)} centuries`;
    if (years < 1e6) return `${Math.round(years / 1000)}k years`;

    return "Millions+ years";
  }

  // ------------------------------------------------------------------------
  // 4. Core Real-Time Password Analysis Engine
  // ------------------------------------------------------------------------

  /**
   * Evaluates a password locally and returns genuine entropy, crack time,
   * checklist statuses, score (0-100), strength level, and actionable insights.
   */
  function analyzePassword(password) {
    if (!password) {
      return {
        isEmpty: true,
        length: 0,
        uniqueCount: 0,
        counts: { upper: 0, lower: 0, digits: 0, symbols: 0 },
        checks: {
          min8: false,
          min12: false,
          uppercase: false,
          lowercase: false,
          numbers: false,
          special: false,
          noCommon: false,
          noRepeats: false
        },
        passedChecks: 0,
        entropy: 0,
        crackTime: "—",
        score: 0,
        level: { key: "none", label: "Awaiting Input" },
        feedback: ["Start typing a password to receive real-time diagnostic feedback."]
      };
    }

    const upperMatches = password.match(/[A-Z]/g) || [];
    const lowerMatches = password.match(/[a-z]/g) || [];
    const digitMatches = password.match(/[0-9]/g) || [];
    const symbolMatches = password.match(/[^A-Za-z0-9]/g) || [];

    const counts = {
      upper: upperMatches.length,
      lower: lowerMatches.length,
      digits: digitMatches.length,
      symbols: symbolMatches.length
    };

    const patternInfo = detectCommonPatterns(password);
    const repeatInfo = detectRepetitions(password);

    const checks = {
      min8: password.length >= 8,
      min12: password.length >= 12,
      uppercase: counts.upper > 0,
      lowercase: counts.lower > 0,
      numbers: counts.digits > 0,
      special: counts.symbols > 0,
      noCommon: !patternInfo.hasCommonPattern,
      noRepeats: !repeatInfo.hasRepeats
    };

    const passedChecks = Object.values(checks).filter(Boolean).length;

    // Determine effective character pool size
    let poolSize = 0;
    if (checks.lowercase) poolSize += 26;
    if (checks.uppercase) poolSize += 26;
    if (checks.numbers) poolSize += 10;
    if (checks.special) {
      // Check if non-ASCII symbols are used for a larger Unicode pool estimate
      const hasExtended = /[^\x20-\x7E]/.test(password);
      poolSize += hasExtended ? 96 : 32;
    }

    // Raw Shannon-style pool entropy: L * log2(N)
    const rawEntropy = poolSize > 0 ? password.length * Math.log2(poolSize) : 0;

    // Adjust entropy honestly for detected weaknesses
    const diversityRatio = Math.min(1, repeatInfo.uniqueCount / Math.max(1, Math.min(password.length, 16)));
    let effectiveEntropy = rawEntropy * (0.45 + 0.55 * diversityRatio);

    if (repeatInfo.hasConsecutiveRun) effectiveEntropy *= 0.72;
    if (repeatInfo.hasRepeatedBlock) effectiveEntropy *= 0.65;
    if (patternInfo.sequenceCount > 0) effectiveEntropy -= patternInfo.sequenceCount * 12;

    if (patternInfo.isExactCommon) {
      effectiveEntropy = Math.min(effectiveEntropy, 12);
    } else if (patternInfo.hasCommonPattern) {
      effectiveEntropy -= 22;
    }

    effectiveEntropy = Math.max(0, Math.round(effectiveEntropy));

    // Average brute-force crack time = (2^entropy / 2) / guessesPerSecond
    const combinationsHalf = Math.pow(2, Math.max(0, effectiveEntropy - 1));
    const crackSeconds = combinationsHalf / GUESSES_PER_SECOND;
    const crackTime = formatCrackTime(crackSeconds);

    // Calculate composite score (0 - 100) anchored primarily in effective entropy + variety
    let score = 0;
    if (effectiveEntropy > 0) {
      // 90+ bits maps cleanly toward 90-100
      score = Math.min(100, Math.round((effectiveEntropy / 92) * 85));
      const classCount = [checks.uppercase, checks.lowercase, checks.numbers, checks.special].filter(Boolean).length;
      score += classCount * 3;
      if (checks.min12) score += 4;
      if (patternInfo.hasCommonPattern) score -= 22;
      if (repeatInfo.hasRepeats) score -= 16;
      if (password.length < 8) score = Math.min(score, 32);
      if (patternInfo.isExactCommon) score = Math.min(score, 12);
      score = Math.max(4, Math.min(100, score));
    }

    // Five strength levels
    let level;
    if (score < 20) {
      level = { key: "very-weak", label: "Very Weak" };
    } else if (score < 40) {
      level = { key: "weak", label: "Weak" };
    } else if (score < 60) {
      level = { key: "medium", label: "Medium" };
    } else if (score < 80) {
      level = { key: "strong", label: "Strong" };
    } else {
      level = { key: "very-strong", label: "Very Strong" };
    }

    // Build real-time actionable diagnostic feedback
    const feedback = [];
    if (patternInfo.reasons.length > 0) {
      patternInfo.reasons.forEach((reason) => feedback.push(`${reason}. Replace with unpredictable characters.`));
    }
    if (repeatInfo.hasConsecutiveRun || repeatInfo.hasRepeatedBlock) {
      feedback.push("Avoid repeating the same character or short sequence multiple times.");
    } else if (repeatInfo.lowDiversity) {
      feedback.push("Very few unique characters detected; increase character variety.");
    }
    if (!checks.min8) {
      feedback.push("Too short: reach at least 8 characters (12+ strongly recommended).");
    } else if (!checks.min12) {
      feedback.push("Consider extending to 12+ characters to resist offline GPU cracking.");
    }
    if (!checks.uppercase) feedback.push("Add uppercase letters (A–Z) to expand the character pool.");
    if (!checks.lowercase) feedback.push("Add lowercase letters (a–z) for mixed-case complexity.");
    if (!checks.numbers) feedback.push("Add numeric digits (0–9) to break pure-word patterns.");
    if (!checks.special) feedback.push("Include special symbols (!@#$...) to boost entropy.");

    if (feedback.length === 0) {
      feedback.push("Excellent resilience: high entropy, diverse character classes, and no weak patterns detected.");
    }

    return {
      isEmpty: false,
      length: password.length,
      uniqueCount: repeatInfo.uniqueCount,
      counts,
      checks,
      passedChecks,
      entropy: effectiveEntropy,
      crackTime,
      score,
      level,
      feedback
    };
  }

  // ------------------------------------------------------------------------
  // 5. Analyzer UI Rendering
  // ------------------------------------------------------------------------

  function renderAnalysis(result) {
    // Update meter state and progress bar
    dom.strengthMeterBlock.setAttribute("data-level", result.level.key);
    dom.strengthBadge.textContent = result.level.label;
    dom.meterFill.style.width = `${result.score}%`;
    dom.strengthProgressBar.setAttribute("aria-valuenow", String(result.score));

    // Update metrics
    dom.scoreValue.textContent = `${result.score} / 100`;
    dom.entropyValue.textContent = `${result.entropy} bits`;
    dom.crackTimeValue.textContent = result.crackTime;
    dom.lengthUniqueValue.textContent = `${result.length} / ${result.uniqueCount}`;

    // Update character counts
    dom.countUpper.textContent = String(result.counts.upper);
    dom.countLower.textContent = String(result.counts.lower);
    dom.countDigits.textContent = String(result.counts.digits);
    dom.countSymbols.textContent = String(result.counts.symbols);

    // Update checklist items
    dom.checklistCounter.textContent = `${result.passedChecks} / 8 Passed`;
    dom.checkItems.forEach((item) => {
      const key = item.getAttribute("data-check");
      item.classList.remove("is-passed", "is-failed");
      if (!result.isEmpty && key in result.checks) {
        item.classList.add(result.checks[key] ? "is-passed" : "is-failed");
      }
    });

    // Update diagnostic feedback list safely using textContent
    dom.feedbackList.innerHTML = "";
    result.feedback.forEach((msg) => {
      const li = document.createElement("li");
      li.textContent = msg;
      dom.feedbackList.appendChild(li);
    });

    // Enable/disable toolbar buttons based on input presence
    const hasText = !result.isEmpty;
    dom.copyAnalyzerBtn.disabled = !hasText;
    dom.resetAnalyzerBtn.disabled = !hasText;
  }

  function handlePasswordInput() {
    const value = dom.passwordInput.value;
    const analysis = analyzePassword(value);
    renderAnalysis(analysis);
  }

  // ------------------------------------------------------------------------
  // 6. Cryptographically Secure Password Generator
  // ------------------------------------------------------------------------

  /**
   * Returns a uniform random integer in [0, max) using crypto.getRandomValues()
   * with rejection sampling to eliminate modulo bias.
   */
  function getSecureRandomInt(max) {
    if (max <= 0) return 0;
    const array = new Uint32Array(1);
    const maxUnbiased = Math.floor(0xffffffff / max) * max;
    let rand;
    do {
      window.crypto.getRandomValues(array);
      rand = array[0];
    } while (rand >= maxUnbiased);
    return rand % max;
  }

  /**
   * Shuffles an array of characters in place using Fisher-Yates + CSPRNG.
   */
  function secureShuffle(chars) {
    for (let i = chars.length - 1; i > 0; i--) {
      const j = getSecureRandomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars;
  }

  function getSelectedGeneratorSets() {
    const sets = [];
    if (dom.optUppercase.checked) sets.push(CHARSET.uppercase);
    if (dom.optLowercase.checked) sets.push(CHARSET.lowercase);
    if (dom.optNumbers.checked) sets.push(CHARSET.numbers);
    if (dom.optSymbols.checked) sets.push(CHARSET.symbols);
    return sets;
  }

  function clampLength(val) {
    const parsed = parseInt(val, 10);
    if (Number.isNaN(parsed)) return 16;
    return Math.min(64, Math.max(6, parsed));
  }

  function generatePassword() {
    const length = clampLength(dom.lengthSlider.value);
    dom.lengthSlider.value = String(length);
    dom.lengthNumberInput.value = String(length);

    const selectedSets = getSelectedGeneratorSets();
    if (selectedSets.length === 0) {
      dom.optLowercase.checked = true;
      selectedSets.push(CHARSET.lowercase);
    }

    const combinedPool = selectedSets.join("");
    const resultChars = [];

    // Guarantee at least one character from each enabled character set
    for (let i = 0; i < selectedSets.length && i < length; i++) {
      const set = selectedSets[i];
      resultChars.push(set[getSecureRandomInt(set.length)]);
    }

    // Fill remaining length from the combined pool
    while (resultChars.length < length) {
      resultChars.push(combinedPool[getSecureRandomInt(combinedPool.length)]);
    }

    const password = secureShuffle(resultChars).join("");
    dom.generatedPasswordOutput.value = password;

    // Show genuine local analysis preview for the generated password
    const preview = analyzePassword(password);
    dom.genStrengthPreview.textContent = `Strength: ${preview.level.label} • ${preview.entropy} bits`;
  }

  /**
   * Prevents unchecking the last active character set so generation always works.
   */
  function handleOptionChange(event) {
    const selectedSets = getSelectedGeneratorSets();
    if (selectedSets.length === 0) {
      event.target.checked = true;
      dom.genOptionWarning.textContent = "At least one character type must remain selected.";
      setTimeout(() => {
        dom.genOptionWarning.textContent = "";
      }, 2600);
      return;
    }

    dom.genOptionWarning.textContent = "";
    generatePassword();
  }

  // ------------------------------------------------------------------------
  // 7. Event Listeners & Initialization
  // ------------------------------------------------------------------------

  function initNavigation() {
    dom.navToggle.addEventListener("click", () => {
      const isExpanded = dom.navToggle.getAttribute("aria-expanded") === "true";
      dom.navToggle.setAttribute("aria-expanded", String(!isExpanded));
      dom.navMenu.classList.toggle("is-open", !isExpanded);
    });

    dom.navLinks.forEach((link) => {
      link.addEventListener("click", () => {
        dom.navToggle.setAttribute("aria-expanded", "false");
        dom.navMenu.classList.remove("is-open");
      });
    });

    window.addEventListener("resize", () => {
      if (window.innerWidth >= 768) {
        dom.navToggle.setAttribute("aria-expanded", "false");
        dom.navMenu.classList.remove("is-open");
      }
    });
  }

  function initAnalyzer() {
    dom.passwordInput.addEventListener("input", handlePasswordInput);

    // Show / Hide Password Toggle
    dom.toggleVisibilityBtn.addEventListener("click", () => {
      const isCurrentlyHidden = dom.passwordInput.type === "password";
      dom.passwordInput.type = isCurrentlyHidden ? "text" : "password";
      dom.toggleVisibilityBtn.setAttribute("aria-pressed", String(isCurrentlyHidden));
      dom.toggleVisibilityBtn.setAttribute(
        "aria-label",
        isCurrentlyHidden ? "Hide password" : "Show password"
      );
      dom.eyeOpenIcon.classList.toggle("hidden", isCurrentlyHidden);
      dom.eyeClosedIcon.classList.toggle("hidden", !isCurrentlyHidden);
    });

    // Copy Analyzer Password
    dom.copyAnalyzerBtn.addEventListener("click", () => {
      copyToClipboard(dom.passwordInput.value, dom.copyAnalyzerBtn, "Copy Password");
    });

    // Reset Analyzer
    dom.resetAnalyzerBtn.addEventListener("click", () => {
      dom.passwordInput.value = "";
      if (dom.passwordInput.type === "text") {
        dom.passwordInput.type = "password";
        dom.toggleVisibilityBtn.setAttribute("aria-pressed", "false");
        dom.toggleVisibilityBtn.setAttribute("aria-label", "Show password");
        dom.eyeOpenIcon.classList.remove("hidden");
        dom.eyeClosedIcon.classList.add("hidden");
      }
      renderAnalysis(analyzePassword(""));
      dom.passwordInput.focus();
      showToast("Analyzer reset.");
    });
  }

  function initGenerator() {
    dom.lengthSlider.addEventListener("input", () => {
      dom.lengthNumberInput.value = dom.lengthSlider.value;
      generatePassword();
    });

    dom.lengthNumberInput.addEventListener("change", () => {
      const clamped = clampLength(dom.lengthNumberInput.value);
      dom.lengthNumberInput.value = String(clamped);
      dom.lengthSlider.value = String(clamped);
      generatePassword();
    });

    dom.decreaseLengthBtn.addEventListener("click", () => {
      const next = clampLength(Number(dom.lengthSlider.value) - 1);
      dom.lengthSlider.value = String(next);
      dom.lengthNumberInput.value = String(next);
      generatePassword();
    });

    dom.increaseLengthBtn.addEventListener("click", () => {
      const next = clampLength(Number(dom.lengthSlider.value) + 1);
      dom.lengthSlider.value = String(next);
      dom.lengthNumberInput.value = String(next);
      generatePassword();
    });

    [dom.optUppercase, dom.optLowercase, dom.optNumbers, dom.optSymbols].forEach((checkbox) => {
      checkbox.addEventListener("change", handleOptionChange);
    });

    dom.regenerateBtn.addEventListener("click", generatePassword);

    dom.copyGeneratedBtn.addEventListener("click", () => {
      copyToClipboard(dom.generatedPasswordOutput.value, dom.copyGeneratedBtn, "Copy");
    });

    // Load generated password into Analyzer for full breakdown
    dom.analyzeGeneratedBtn.addEventListener("click", () => {
      const generated = dom.generatedPasswordOutput.value;
      if (!generated) return;
      dom.passwordInput.value = generated;
      handlePasswordInput();
      document.getElementById("analyzer").scrollIntoView({ behavior: "smooth" });
      showToast("Loaded into Password Analyzer.");
    });

    // Generate initial password on load
    generatePassword();
  }

  // Bootstrap application once DOM is ready
  document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initAnalyzer();
    initGenerator();
    renderAnalysis(analyzePassword(""));
  });
})();
